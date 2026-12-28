package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/config"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/guard/spool"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/identity"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/repoint"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/transport"
)

// pendingRepoint holds the verified, staged re-point being applied across the
// restart. Until ensureIdentity succeeds, oldCfg and the archived identity are
// kept so Rollback can return the host to the old Brain.
type pendingRepoint struct {
	path       string
	record     repoint.Record
	payload    repoint.Payload
	oldCfg     config.Config
	backupDir  string
	moved      map[string]string // backup path -> original path
	oldAgentID string
	oldSecret  string
}

// rotateSpoolKey re-encrypts the queued encrypted spool when a signed repoint
// changes the device credential. A missing spool path or an unchanged secret is
// a no-op. Rotation failure is fail-closed at the spool level and makes the
// caller roll back the repoint, so the restored old identity still matches the
// queued records.
func (a *Agent) rotateSpoolKey(oldSecret, newSecret string) error {
	path := strings.TrimSpace(a.cfg.SpoolFile)
	if path == "" || oldSecret == newSecret {
		return nil
	}
	if strings.TrimSpace(oldSecret) == "" || strings.TrimSpace(newSecret) == "" {
		return fmt.Errorf("spool key rotation requires old and new credentials")
	}
	queued, err := spool.New(path, oldSecret, a.cfg.SpoolMaxBytes)
	if err != nil {
		return err
	}
	if err := queued.RotateKey(newSecret); err != nil {
		return fmt.Errorf("spool key rotation: %w", err)
	}
	return nil
}

func (a *Agent) activeIdentity() (agentID, secret, pin string, err error) {
	if a.cfg.Profile == config.ProfileEndpoint || a.cfg.Profile == config.ProfileUnified {
		sec, loadErr := a.secretStore.Load()
		if loadErr != nil {
			return "", "", "", loadErr
		}
		return sec.AgentID, sec.AgentSecret, sec.ServerURL, nil
	}
	tok, loadErr := a.store.Load()
	if loadErr != nil {
		return "", "", "", loadErr
	}
	return tok.DeviceID, tok.Token, tok.ServerURL, nil
}

func (a *Agent) currentEndpointBase() string {
	if strings.TrimSpace(a.cfg.GuardEnrollURL) != "" {
		return a.cfg.GuardEnrollURL
	}
	return a.cfg.ServerURL
}

func (a *Agent) checkRepointTarget(payload repoint.Payload, agentID, pin string) error {
	if !strings.EqualFold(payload.AgentID, agentID) {
		return fmt.Errorf("repoint agent_id mismatch")
	}
	current := pin
	if strings.TrimSpace(current) == "" {
		current = a.currentEndpointBase()
	}
	if err := identity.CheckServerPinBase(current, payload.CurrentBrainURL); err != nil {
		return fmt.Errorf("repoint current Brain mismatch: %w", err)
	}
	return nil
}

// handleRepoint verifies a REPOINT_BRAIN command and stages it for the next
// restart. Signature/URL/expiry/agent binding are enforced before staging.
func (a *Agent) handleRepoint(command transport.Command) error {
	if strings.TrimSpace(a.cfg.ManifestPubKey) == "" {
		return fmt.Errorf("manifest public key is not configured")
	}
	if strings.TrimSpace(command.RepointPayload) == "" || strings.TrimSpace(command.RepointSig) == "" {
		return fmt.Errorf("comando repoint incompleto")
	}
	payload, err := repoint.VerifyAndParse(
		command.RepointPayload, command.RepointSig, a.cfg.ManifestPubKey, time.Now().UTC(),
	)
	if err != nil {
		return err
	}
	agentID, _, pin, err := a.activeIdentity()
	if err != nil {
		return fmt.Errorf("repoint richiede un'identita' esistente: %w", err)
	}
	if err := a.checkRepointTarget(payload, agentID, pin); err != nil {
		return err
	}
	staged, err := repoint.Stage(a.cfg.AgentHome, command.RepointPayload, command.RepointSig, time.Now().UTC())
	if err != nil {
		return err
	}
	if staged {
		a.log.Info("repoint staged; restart required",
			"new_brain", payload.NewBrainURL, "request_id", payload.RequestID)
	} else {
		a.log.Info("repoint already staged", "request_id", payload.RequestID)
	}
	return nil
}

// preparePendingRepoint verifies repoint.pending.json against the currently
// pinned key, archives the old identity and switches the in-memory config to
// the new Brain. The caller must call Commit or Rollback.
func (a *Agent) preparePendingRepoint() (*pendingRepoint, error) {
	path := filepath.Join(a.cfg.AgentHome, repoint.PendingFile)
	rec, ok, err := repoint.LoadRecord(path)
	if err != nil || !ok {
		if err != nil {
			return nil, fmt.Errorf("repoint pending: %w", err)
		}
		return nil, nil
	}
	if strings.TrimSpace(a.cfg.ManifestPubKey) == "" {
		return nil, fmt.Errorf("repoint pending: manifest public key is not configured")
	}
	payload, err := repoint.VerifyAndParse(
		rec.Payload, rec.Signature, a.cfg.ManifestPubKey, time.Now().UTC(),
	)
	if err != nil {
		return nil, fmt.Errorf("repoint pending rejected: %w", err)
	}
	agentID, secret, pin, err := a.activeIdentity()
	if err != nil {
		return nil, fmt.Errorf("repoint pending: existing identity unavailable: %w", err)
	}
	if err := a.checkRepointTarget(payload, agentID, pin); err != nil {
		return nil, fmt.Errorf("repoint pending rejected: %w", err)
	}

	p := &pendingRepoint{
		path:       path,
		record:     rec,
		payload:    payload,
		oldCfg:     a.cfg,
		oldAgentID: agentID,
		oldSecret:  secret,
		moved:      map[string]string{},
	}
	backupDir := filepath.Join(a.cfg.IdentityDir, "repoint.backup")
	_ = os.RemoveAll(backupDir)
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return nil, fmt.Errorf("repoint backup directory: %w", err)
	}
	p.backupDir = backupDir
	keyPath, certPath := identity.DevicePaths(a.cfg.IdentityDir)
	for _, source := range []string{a.cfg.TokenFile, a.cfg.SecretFile, keyPath, certPath} {
		if strings.TrimSpace(source) == "" {
			continue
		}
		if _, statErr := os.Stat(source); statErr != nil {
			if os.IsNotExist(statErr) {
				continue
			}
			_ = p.restoreFiles()
			return nil, fmt.Errorf("repoint identity stat %s: %w", source, statErr)
		}
		target := filepath.Join(backupDir, filepath.Base(source))
		if err := os.Rename(source, target); err != nil {
			_ = p.restoreFiles()
			return nil, fmt.Errorf("repoint backup %s: %w", source, err)
		}
		p.moved[target] = source
	}
	if err := a.cfg.ApplyRepoint(payload.NewBrainURL, payload.NewManifestPubKey); err != nil {
		_ = p.restoreFiles()
		_ = os.RemoveAll(backupDir)
		return nil, fmt.Errorf("repoint apply config: %w", err)
	}
	a.log.Info("repoint applying on restart",
		"new_brain", payload.NewBrainURL, "request_id", payload.RequestID)
	return p, nil
}

func (p *pendingRepoint) restoreFiles() error {
	keyPath, certPath := identity.DevicePaths(p.oldCfg.IdentityDir)
	var firstErr error
	for _, active := range []string{p.oldCfg.TokenFile, p.oldCfg.SecretFile, keyPath, certPath} {
		if strings.TrimSpace(active) == "" {
			continue
		}
		if err := os.Remove(active); err != nil && !os.IsNotExist(err) && firstErr == nil {
			firstErr = err
		}
	}
	for backup, original := range p.moved {
		if err := os.Rename(backup, original); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if err := os.RemoveAll(p.backupDir); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

// Rollback restores the old config and identity after a failed enrollment.
func (p *pendingRepoint) Rollback(a *Agent) error {
	a.cfg = p.oldCfg
	restoreErr := p.restoreFiles()
	a.client.SetCredentials(p.oldSecret, p.oldAgentID, a.client.ClientCert)
	if restoreErr != nil {
		return fmt.Errorf("restore identity: %w", restoreErr)
	}
	return nil
}

// Commit persists the applied state for future boots and removes the pending
// file and archived old credential.
func (p *pendingRepoint) Commit(a *Agent) error {
	if err := repoint.WriteState(
		a.cfg.AgentHome, p.record.Payload, p.record.Signature,
		p.oldCfg.ManifestPubKey, time.Now().UTC(),
	); err != nil {
		return fmt.Errorf("write repoint state: %w", err)
	}
	if err := repoint.RemovePending(a.cfg.AgentHome); err != nil {
		return fmt.Errorf("remove pending repoint: %w", err)
	}
	if err := os.RemoveAll(p.backupDir); err != nil {
		return fmt.Errorf("remove repoint backup: %w", err)
	}
	a.log.Info("repoint applied", "new_brain", p.payload.NewBrainURL, "request_id", p.payload.RequestID)
	return nil
}
