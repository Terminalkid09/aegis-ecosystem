package agent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/transport"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/update"
)

// SetUpdateBootResult records the result of BootRecover so the first
// successful heartbeat can confirm the update and clear the journal.
func (a *Agent) SetUpdateBootResult(result update.BootResult) {
	a.updateBoot = result
}

func (a *Agent) restartSignal() <-chan struct{} {
	a.restartMu.Lock()
	defer a.restartMu.Unlock()
	if a.restartCh == nil {
		a.restartCh = make(chan struct{})
	}
	return a.restartCh
}

func (a *Agent) requestRestart() {
	a.restartOnce.Do(func() {
		a.restartMu.Lock()
		if a.restartCh == nil {
			a.restartCh = make(chan struct{})
		}
		close(a.restartCh)
		a.restartMu.Unlock()
	})
}

func (a *Agent) confirmUpdateHealth(ctx context.Context) {
	if !a.updateBoot.Applied || a.updateHealthy {
		return
	}
	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		a.log.Warn("update health: executable path unavailable", "error", err)
		return
	}
	secret, err := update.SecretFromDeviceKey(a.cfg.IdentityDir)
	if err != nil {
		a.log.Error("update health: state key unavailable", "error", err)
		a.requestRestart()
		return
	}
	deliveryID, err := update.MarkHealthy(a.cfg.AgentHome, secret, exe, a.cfg.Version)
	if err != nil {
		a.log.Error("update health failed; rollback complete, restart required", "error", err)
		a.requestRestart()
		return
	}
	a.updateHealthy = true
	a.updateBoot.Applied = false
	if deliveryID != "" {
		if ackErr := a.ack(ctx, "UPDATE_AGENT", "success", "update healthy: "+a.cfg.Version, deliveryID); ackErr != nil {
			a.log.Warn("update success ack failed", "error", ackErr)
		}
	}
	a.log.Info("update healthy", "version", a.cfg.Version)
}

func (a *Agent) updateCapabilities(caps map[string]any) {
	if strings.TrimSpace(a.cfg.ManifestPubKey) == "" {
		caps["update_apply"] = false
		return
	}
	caps["update_apply"] = true
	secret, err := update.SecretFromDeviceKey(a.cfg.IdentityDir)
	if err != nil {
		caps["update_status"] = "state_key_unavailable"
		return
	}
	status, err := update.ReadStatus(a.cfg.AgentHome, secret)
	if err != nil {
		caps["update_status"] = "state_error"
		return
	}
	if status == nil {
		return
	}
	caps["update_status"] = status.State
	if status.Version != "" {
		caps["update_version"] = status.Version
	}
	if status.Error != "" {
		detail := status.Error
		if len(detail) > 160 {
			detail = detail[:160]
		}
		caps["update_error"] = detail
	}
}

func (a *Agent) handleUpdate(ctx context.Context, command transport.Command) error {
	platform, err := update.CurrentPlatform()
	if err != nil {
		return err
	}
	secret := ""
	fail := func(err error) error {
		if secret != "" {
			_ = update.RecordStatus(a.cfg.AgentHome, secret, update.Status{
				State:        "failed",
				Version:      strings.TrimSpace(command.Version),
				DeliveryID:   strings.TrimSpace(command.DeliveryID),
				ArtifactName: update.ArtifactName(command.URL),
				SHA256:       strings.TrimSpace(command.SHA256),
				Error:        err.Error(),
			})
		}
		return err
	}
	pubkey := strings.TrimSpace(a.cfg.ManifestPubKey)
	if pubkey == "" {
		return fail(fmt.Errorf("update rejected: manifest public key not configured"))
	}
	manifest := strings.TrimSpace(command.Manifest)
	if err := update.VerifyManifest([]byte(manifest), command.ManifestSig, pubkey); err != nil {
		return fail(fmt.Errorf("update rejected: %w", err))
	}
	if !update.AllowURL(a.cfg.ServerURL, command.URL) {
		return fail(fmt.Errorf("update rejected: artifact URL outside pinned Brain origin or path"))
	}
	artifactName := update.ArtifactName(command.URL)
	parsedVersion, err := update.ParseArtifactName(artifactName, platform)
	if err != nil {
		return fail(fmt.Errorf("update rejected: %w", err))
	}
	if strings.TrimSpace(command.Version) == "" || parsedVersion != strings.TrimSpace(command.Version) {
		return fail(fmt.Errorf("update rejected: command version %q does not match artifact version %q", command.Version, parsedVersion))
	}
	if !update.ManifestCovers([]byte(manifest), artifactName, command.SHA256) {
		return fail(fmt.Errorf("update rejected: signed manifest does not cover artifact %s with the requested SHA-256", artifactName))
	}
	deliveryID := strings.TrimSpace(command.DeliveryID)
	if deliveryID == "" {
		return fail(fmt.Errorf("update rejected: delivery_id missing"))
	}
	secret, err = update.SecretFromDeviceKey(a.cfg.IdentityDir)
	if err != nil {
		secret = ""
		return fail(err)
	}
	if err := update.CheckTargetAllowed(a.cfg.AgentHome, secret, a.cfg.Version, parsedVersion, deliveryID); err != nil {
		return fail(fmt.Errorf("update rejected: %w", err))
	}
	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		return fail(fmt.Errorf("update rejected: executable path unavailable: %w", err))
	}
	installDir := filepath.Dir(exe)
	if err := a.checkUpdatePathsAdjacent(installDir); err != nil {
		return fail(err)
	}
	downloadPath, err := update.TempDownloadPath(a.cfg.AgentHome)
	if err != nil {
		return fail(fmt.Errorf("update download temp file: %w", err))
	}
	defer func() { _ = os.Remove(downloadPath) }()
	if err := update.Download(ctx, a.client.HTTP, command.URL, downloadPath, a.client.Token, a.client.AgentID, a.client.ClientCert); err != nil {
		return fail(fmt.Errorf("update download failed: %w", err))
	}
	opts := update.ApplyOptions{
		BaseDir:        a.cfg.AgentHome,
		InstallDir:     installDir,
		ExePath:        exe,
		Platform:       platform,
		ArchivePath:    downloadPath,
		ArtifactName:   artifactName,
		Version:        parsedVersion,
		CurrentVersion: a.cfg.Version,
		DeliveryID:     deliveryID,
		SHA256:         command.SHA256,
		Secret:         secret,
	}
	if platform == "windows" {
		if _, err := update.StageForHelper(opts); err != nil {
			return fail(fmt.Errorf("update rejected: %w", err))
		}
		if err := update.SpawnHelper(a.cfg.AgentHome, a.cfg.ConfigFile, string(a.cfg.Profile), string(a.cfg.Mode)); err != nil {
			_ = update.CancelStaged(a.cfg.AgentHome, secret, "update helper spawn failed: "+err.Error())
			return fail(fmt.Errorf("update helper failed: %w", err))
		}
		return update.ErrRestartRequired
	}
	if _, err := update.Apply(opts); err != nil {
		return err
	}
	return update.ErrRestartRequired
}

func (a *Agent) checkUpdatePathsAdjacent(installDir string) error {
	checks := []struct{ configured, name string }{
		{a.cfg.EBPFCollector, "aegis-collector"},
		{a.cfg.EBPFObj, "aegis_exec.bpf.o"},
		{a.cfg.ETWPath, "aegis-etw.exe"},
	}
	for _, check := range checks {
		configured := strings.TrimSpace(check.configured)
		if configured == "" {
			continue
		}
		abs, err := filepath.Abs(configured)
		if err != nil {
			return fmt.Errorf("update rejected: component path invalid: %s", check.name)
		}
		adjacent := filepath.Join(installDir, check.name)
		if filepath.Clean(abs) == adjacent {
			continue
		}
		if _, err := os.Stat(abs); err == nil {
			return fmt.Errorf("update rejected: %s is configured outside the agent install directory", check.name)
		}
	}
	return nil
}
