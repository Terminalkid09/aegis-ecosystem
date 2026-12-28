package update

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

var ErrRestartRequired = errors.New("update applied: restart required")

const maxPreHealthBoots = 2

type ApplyOptions struct {
	BaseDir        string
	InstallDir     string
	ExePath        string
	Platform       string
	ArchivePath    string
	ArtifactName   string
	Version        string
	CurrentVersion string
	DeliveryID     string
	SHA256         string
	Secret         string
}

type BootResult struct {
	Applied           bool
	Version           string
	PendingDeliveryID string
	Warning           string
}

func cleanAbs(value string) (string, error) {
	if strings.TrimSpace(value) == "" {
		return "", fmt.Errorf("path is empty")
	}
	abs, err := filepath.Abs(value)
	if err != nil {
		return "", err
	}
	return filepath.Clean(abs), nil
}

func validateJournalPaths(j *Journal) error {
	installDir, err := cleanAbs(j.InstallDir)
	if err != nil {
		return err
	}
	if _, err := os.Stat(installDir); err != nil || !filepath.IsAbs(j.InstallDir) {
		return fmt.Errorf("journal install dir invalid")
	}
	stageDir, err := cleanAbs(j.StageDir)
	if err != nil || filepath.Dir(stageDir) != installDir || !strings.HasPrefix(filepath.Base(stageDir), StagePrefix) {
		return fmt.Errorf("journal staging directory invalid")
	}
	backupDir, err := cleanAbs(j.BackupDir)
	if err != nil || filepath.Dir(backupDir) != stageDir || filepath.Base(backupDir) != "backup" {
		return fmt.Errorf("journal backup directory invalid")
	}
	allowed := AllowedPackageFiles(j.Platform())
	if allowed == nil {
		return fmt.Errorf("journal platform invalid")
	}
	if len(j.Files) == 0 || len(j.Files) > len(allowed) {
		return fmt.Errorf("journal file list invalid")
	}
	seen := map[string]bool{}
	for _, record := range j.Files {
		if _, ok := allowed[record.Name]; !ok || seen[record.Name] {
			return fmt.Errorf("journal file not allowed: %s", record.Name)
		}
		seen[record.Name] = true
		target, err := cleanAbs(record.Target)
		if err != nil || filepath.Dir(target) != installDir || filepath.Base(target) != record.Name {
			return fmt.Errorf("journal target outside install dir: %s", record.Name)
		}
		staged, err := cleanAbs(record.Staged)
		if err != nil || filepath.Dir(staged) != filepath.Join(stageDir, "files") || filepath.Base(staged) != record.Name {
			return fmt.Errorf("journal staged path invalid: %s", record.Name)
		}
		if record.HadOld {
			backup, err := cleanAbs(record.Backup)
			if err != nil || filepath.Dir(backup) != backupDir || filepath.Base(backup) != record.Name {
				return fmt.Errorf("journal backup path invalid: %s", record.Name)
			}
			if record.OldSHA256 == "" {
				return fmt.Errorf("journal old hash missing: %s", record.Name)
			}
		}
		if record.NewSHA256 == "" {
			return fmt.Errorf("journal new hash missing: %s", record.Name)
		}
	}
	if !seen[requiredAgentFile(j.Platform())] {
		return fmt.Errorf("journal missing agent binary")
	}
	return nil
}

// Platform returns the platform encoded by the artifact name.
func (j *Journal) Platform() string {
	if strings.HasSuffix(j.ArtifactName, ".tar.gz") {
		return "linux"
	}
	if strings.HasSuffix(j.ArtifactName, ".zip") {
		return "windows"
	}
	return ""
}

func orderForSwap(files []FileRecord, platform string) []FileRecord {
	agentFile := requiredAgentFile(platform)
	var optional, agent []FileRecord
	for _, record := range files {
		if record.Name == agentFile {
			agent = append(agent, record)
		} else {
			optional = append(optional, record)
		}
	}
	sort.Slice(optional, func(i, j int) bool { return optional[i].Name < optional[j].Name })
	return append(optional, agent...)
}

func prepareStaged(opts ApplyOptions, state string) (*Journal, error) {
	baseDir, err := cleanAbs(opts.BaseDir)
	if err != nil {
		return nil, fmt.Errorf("update base dir: %w", err)
	}
	installDir, err := cleanAbs(opts.InstallDir)
	if err != nil {
		return nil, fmt.Errorf("update install dir: %w", err)
	}
	exePath, err := cleanAbs(opts.ExePath)
	if err != nil {
		return nil, fmt.Errorf("update executable path: %w", err)
	}
	archivePath, err := cleanAbs(opts.ArchivePath)
	if err != nil {
		return nil, fmt.Errorf("update archive path: %w", err)
	}
	platform := opts.Platform
	if platform == "" {
		platform, err = CurrentPlatform()
		if err != nil {
			return nil, err
		}
	}
	if _, err := PlatformForOS(platform); err != nil {
		return nil, err
	}
	artifactName := filepath.Base(strings.TrimSpace(opts.ArtifactName))
	if artifactName != opts.ArtifactName {
		return nil, fmt.Errorf("invalid artifact name")
	}
	parsedVersion, err := ParseArtifactName(artifactName, platform)
	if err != nil {
		return nil, err
	}
	if parsedVersion != opts.Version {
		return nil, fmt.Errorf("artifact version %q does not match command version %q", parsedVersion, opts.Version)
	}
	if filepath.Dir(exePath) != installDir || filepath.Base(exePath) != requiredAgentFile(platform) {
		return nil, fmt.Errorf("unsupported install layout for update")
	}
	if info, err := os.Stat(installDir); err != nil || !info.IsDir() {
		return nil, fmt.Errorf("install directory unavailable: %s", installDir)
	}
	if len(strings.TrimSpace(opts.Secret)) < 16 {
		return nil, fmt.Errorf("update state secret unavailable")
	}
	if err := CheckTargetAllowed(baseDir, opts.Secret, opts.CurrentVersion, opts.Version, opts.DeliveryID); err != nil {
		return nil, err
	}
	var existing Journal
	found, err := readSealed(baseDir, JournalFile, opts.Secret, &existing)
	if err != nil {
		return nil, err
	}
	if found {
		return nil, fmt.Errorf("another update is already in progress or pending reboot")
	}
	actual, err := SHA256File(archivePath)
	if err != nil {
		return nil, fmt.Errorf("update archive: %w", err)
	}
	if !strings.EqualFold(actual, strings.TrimSpace(opts.SHA256)) {
		return nil, fmt.Errorf("SHA-256 mismatch: expected=%s actual=%s", opts.SHA256, actual)
	}
	stageDir, err := os.MkdirTemp(installDir, StagePrefix)
	if err != nil {
		return nil, fmt.Errorf("create update staging dir: %w", err)
	}
	if err := os.Chmod(stageDir, 0o700); err != nil {
		_ = os.RemoveAll(stageDir)
		return nil, err
	}
	cleanup := func() { _ = os.RemoveAll(stageDir) }
	filesDir := filepath.Join(stageDir, "files")
	backupDir := filepath.Join(stageDir, "backup")
	if err := os.MkdirAll(filesDir, 0o700); err != nil {
		cleanup()
		return nil, err
	}
	names, err := ExtractPackage(archivePath, platform, filesDir)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("extract update: %w", err)
	}
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		cleanup()
		return nil, err
	}
	journal := &Journal{
		DeliveryID:      strings.TrimSpace(opts.DeliveryID),
		Version:         opts.Version,
		PreviousVersion: opts.CurrentVersion,
		ArtifactName:    artifactName,
		ArtifactSHA256:  strings.ToLower(actual),
		InstallDir:      installDir,
		StageDir:        stageDir,
		BackupDir:       backupDir,
		State:           state,
		CreatedAt:       nowUTC(),
	}
	for _, name := range names {
		staged := filepath.Join(filesDir, name)
		newSHA, err := SHA256File(staged)
		if err != nil {
			cleanup()
			return nil, err
		}
		info, err := os.Stat(staged)
		if err != nil || !info.Mode().IsRegular() {
			cleanup()
			return nil, fmt.Errorf("staged file invalid: %s", name)
		}
		target := filepath.Join(installDir, name)
		record := FileRecord{
			Name:      name,
			Target:    target,
			Staged:    staged,
			NewSHA256: newSHA,
			Mode:      uint32(AllowedPackageFiles(platform)[name].Perm()),
		}
		targetInfo, statErr := os.Lstat(target)
		if statErr == nil {
			if !targetInfo.Mode().IsRegular() || targetInfo.Mode()&os.ModeSymlink != 0 {
				cleanup()
				return nil, fmt.Errorf("refusing to replace non-regular target: %s", name)
			}
			oldSHA, err := SHA256File(target)
			if err != nil {
				cleanup()
				return nil, err
			}
			backup := filepath.Join(backupDir, name)
			if err := copyFileSynced(target, backup, 0o600); err != nil {
				cleanup()
				return nil, fmt.Errorf("backup %s: %w", name, err)
			}
			record.Backup = backup
			record.OldSHA256 = oldSHA
			record.HadOld = true
		} else if !os.IsNotExist(statErr) {
			cleanup()
			return nil, statErr
		} else if name == requiredAgentFile(platform) {
			cleanup()
			return nil, fmt.Errorf("installed agent binary missing: %s", target)
		}
		journal.Files = append(journal.Files, record)
	}
	if err := validateJournalPaths(journal); err != nil {
		cleanup()
		return nil, err
	}
	if err := writeSealed(baseDir, JournalFile, opts.Secret, journal); err != nil {
		cleanup()
		return nil, fmt.Errorf("write update journal: %w", err)
	}
	if err := RecordStatus(baseDir, opts.Secret, Status{
		State:           "applying",
		Version:         opts.Version,
		PreviousVersion: opts.CurrentVersion,
		DeliveryID:      journal.DeliveryID,
		ArtifactName:    artifactName,
		SHA256:          journal.ArtifactSHA256,
	}); err != nil {
		_ = os.Remove(filepath.Join(baseDir, JournalFile))
		cleanup()
		return nil, fmt.Errorf("write update status: %w", err)
	}
	return journal, nil
}

func copyFileSynced(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := out.ReadFrom(in); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(dst)
		return err
	}
	return nil
}

func validateStagedJournal(j *Journal) error {
	if err := validateJournalPaths(j); err != nil {
		return err
	}
	for _, record := range j.Files {
		stagedSHA, err := SHA256File(record.Staged)
		if err != nil {
			return fmt.Errorf("staged file unavailable: %s", record.Name)
		}
		if !strings.EqualFold(stagedSHA, record.NewSHA256) {
			return fmt.Errorf("staged file hash mismatch: %s", record.Name)
		}
		if record.HadOld {
			backupSHA, err := SHA256File(record.Backup)
			if err != nil {
				return fmt.Errorf("backup unavailable: %s", record.Name)
			}
			if !strings.EqualFold(backupSHA, record.OldSHA256) {
				return fmt.Errorf("backup hash mismatch: %s", record.Name)
			}
			currentSHA, err := SHA256File(record.Target)
			if err != nil || !strings.EqualFold(currentSHA, record.OldSHA256) {
				return fmt.Errorf("installed file changed after staging: %s", record.Name)
			}
		} else if _, err := os.Lstat(record.Target); err == nil {
			return fmt.Errorf("new target appeared after staging: %s", record.Name)
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func swapJournal(j *Journal) error {
	platform := j.Platform()
	for _, record := range orderForSwap(j.Files, platform) {
		if err := replaceFile(record.Staged, record.Target); err != nil {
			return fmt.Errorf("replace %s: %w", record.Name, err)
		}
	}
	return nil
}

func rollbackJournal(j *Journal) []string {
	var failures []string
	platform := j.Platform()
	ordered := orderForSwap(j.Files, platform)
	for i := len(ordered) - 1; i >= 0; i-- {
		record := ordered[i]
		if record.HadOld {
			if err := restoreFile(record.Backup, record.Target); err != nil {
				failures = append(failures, fmt.Sprintf("restore %s: %v", record.Name, err))
			}
		} else {
			if err := os.Remove(record.Target); err != nil && !os.IsNotExist(err) {
				if detachErr := detachRunning(record.Target); detachErr != nil {
					failures = append(failures, fmt.Sprintf("remove %s: %v", record.Name, err))
				}
			}
		}
	}
	return failures
}

func cleanupStage(j *Journal) {
	if err := validateJournalPaths(j); err != nil {
		return
	}
	_ = os.RemoveAll(j.StageDir)
	_ = os.RemoveAll(j.BackupDir)
}

func verifyJournalFiles(j *Journal, exePath string) error {
	installDir, err := cleanAbs(j.InstallDir)
	if err != nil {
		return err
	}
	if err := validateJournalPaths(j); err != nil {
		return err
	}
	agentRecordFound := false
	for _, record := range j.Files {
		sha, err := SHA256File(record.Target)
		if err != nil {
			return fmt.Errorf("updated file missing: %s", record.Name)
		}
		if !strings.EqualFold(sha, record.NewSHA256) {
			return fmt.Errorf("updated file hash mismatch: %s", record.Name)
		}
		if filepath.Join(installDir, record.Name) == filepath.Join(installDir, requiredAgentFile(j.Platform())) && record.Name == requiredAgentFile(j.Platform()) {
			agentRecordFound = true
			if exePath != "" {
				exeSHA, err := SHA256File(exePath)
				if err != nil || !strings.EqualFold(exeSHA, record.NewSHA256) {
					return fmt.Errorf("running executable does not match updated agent binary")
				}
			}
		}
	}
	if !agentRecordFound {
		return fmt.Errorf("updated agent record missing")
	}
	return nil
}

// Apply verifies, stages, swaps and journals an update in place. The caller
// must exit after ErrRestartRequired so the service manager starts the new
// binary and BootRecover/MarkHealthy can confirm or roll it back.
func Apply(opts ApplyOptions) (*Journal, error) {
	journal, err := prepareStaged(opts, "applying")
	if err != nil {
		return nil, err
	}
	fail := func(cause error, state string) (*Journal, error) {
		failures := rollbackJournal(journal)
		journal.State = "rolled-back"
		journal.Error = cause.Error()
		msg := cause.Error()
		if len(failures) > 0 {
			msg += "; rollback errors: " + strings.Join(failures, ", ")
			state = "rollback_failed"
		}
		_ = RecordStatus(opts.BaseDir, opts.Secret, Status{
			State:           state,
			Version:         journal.Version,
			PreviousVersion: journal.PreviousVersion,
			DeliveryID:      journal.DeliveryID,
			ArtifactName:    journal.ArtifactName,
			SHA256:          journal.ArtifactSHA256,
			Error:           msg,
		})
		_ = os.Remove(filepath.Join(opts.BaseDir, JournalFile))
		cleanupStage(journal)
		return nil, fmt.Errorf("update failed and rolled back: %s", msg)
	}
	if err := validateStagedJournal(journal); err != nil {
		return fail(err, "rolled_back")
	}
	if err := swapJournal(journal); err != nil {
		return fail(err, "rolled_back")
	}
	journal.State = "applied"
	if err := writeSealed(opts.BaseDir, JournalFile, opts.Secret, journal); err != nil {
		return fail(err, "rolled_back")
	}
	if err := RecordStatus(opts.BaseDir, opts.Secret, Status{
		State:           "applied_pending_health",
		Version:         journal.Version,
		PreviousVersion: journal.PreviousVersion,
		DeliveryID:      journal.DeliveryID,
		ArtifactName:    journal.ArtifactName,
		SHA256:          journal.ArtifactSHA256,
	}); err != nil {
		return fail(err, "rolled_back")
	}
	return journal, nil
}

// StageForHelper verifies and stages an archive without touching targets, for
// the Windows helper that applies it after the old service process exits.
func StageForHelper(opts ApplyOptions) (*Journal, error) {
	return prepareStaged(opts, "staged-helper")
}

// ApplyStaged is called by the Windows helper after the old agent exited.
func ApplyStaged(baseDir, secret string) (*Journal, error) {
	baseDir, err := cleanAbs(baseDir)
	if err != nil {
		return nil, err
	}
	var journal Journal
	found, err := readSealed(baseDir, JournalFile, secret, &journal)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("no staged update journal")
	}
	if journal.State != "staged-helper" && journal.State != "applying" {
		return nil, fmt.Errorf("update journal state %q cannot be applied", journal.State)
	}
	fail := func(cause error) (*Journal, error) {
		failures := rollbackJournal(&journal)
		msg := cause.Error()
		if len(failures) > 0 {
			msg += "; rollback errors: " + strings.Join(failures, ", ")
		}
		journal.State = "rolled-back"
		journal.Error = msg
		_ = RecordStatus(baseDir, secret, Status{
			State:           "rolled_back",
			Version:         journal.Version,
			PreviousVersion: journal.PreviousVersion,
			DeliveryID:      journal.DeliveryID,
			ArtifactName:    journal.ArtifactName,
			SHA256:          journal.ArtifactSHA256,
			Error:           msg,
		})
		_ = os.Remove(filepath.Join(baseDir, JournalFile))
		cleanupStage(&journal)
		return nil, fmt.Errorf("update helper failed and rolled back: %s", msg)
	}
	if err := validateStagedJournal(&journal); err != nil {
		return fail(err)
	}
	if err := swapJournal(&journal); err != nil {
		return fail(err)
	}
	journal.State = "applied"
	if err := writeSealed(baseDir, JournalFile, secret, &journal); err != nil {
		return fail(err)
	}
	if err := RecordStatus(baseDir, secret, Status{
		State:           "applied_pending_health",
		Version:         journal.Version,
		PreviousVersion: journal.PreviousVersion,
		DeliveryID:      journal.DeliveryID,
		ArtifactName:    journal.ArtifactName,
		SHA256:          journal.ArtifactSHA256,
	}); err != nil {
		return fail(err)
	}
	return &journal, nil
}

// CancelStaged discards a staged update that never touched target files.
func CancelStaged(baseDir, secret, reason string) error {
	baseDir, err := cleanAbs(baseDir)
	if err != nil {
		return err
	}
	var journal Journal
	found, err := readSealed(baseDir, JournalFile, secret, &journal)
	if err != nil || !found {
		return err
	}
	if journal.State != "staged-helper" {
		return fmt.Errorf("refusing to cancel journal in state %q", journal.State)
	}
	cleanupStage(&journal)
	if err := os.Remove(filepath.Join(baseDir, JournalFile)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return RecordStatus(baseDir, secret, Status{
		State:           "failed",
		Version:         journal.Version,
		PreviousVersion: journal.PreviousVersion,
		DeliveryID:      journal.DeliveryID,
		ArtifactName:    journal.ArtifactName,
		SHA256:          journal.ArtifactSHA256,
		Error:           reason,
	})
}

// RollbackApplied restores the previous files after an applied update failed
// to start (used by the Windows helper and by boot recovery).
func RollbackApplied(baseDir, secret, reason string) error {
	baseDir, err := cleanAbs(baseDir)
	if err != nil {
		return err
	}
	var journal Journal
	found, err := readSealed(baseDir, JournalFile, secret, &journal)
	if err != nil {
		return err
	}
	if !found {
		return nil
	}
	if journal.State != "applied" && journal.State != "applying" && journal.State != "staged-helper" {
		return fmt.Errorf("update journal state %q cannot be rolled back", journal.State)
	}
	if err := validateJournalPaths(&journal); err != nil {
		return err
	}
	failures := rollbackJournal(&journal)
	msg := reason
	if len(failures) > 0 {
		msg += "; rollback errors: " + strings.Join(failures, ", ")
	}
	_ = os.Remove(filepath.Join(baseDir, JournalFile))
	cleanupStage(&journal)
	cleanupReplacedArtifacts(journal.InstallDir)
	state := "rolled_back"
	if len(failures) > 0 {
		state = "rollback_failed"
	}
	statusErr := RecordStatus(baseDir, secret, Status{
		State:           state,
		Version:         journal.Version,
		PreviousVersion: journal.PreviousVersion,
		DeliveryID:      journal.DeliveryID,
		ArtifactName:    journal.ArtifactName,
		SHA256:          journal.ArtifactSHA256,
		Error:           msg,
	})
	if len(failures) > 0 {
		return fmt.Errorf("%s", msg)
	}
	return statusErr
}

// BootRecover runs before the agent opens network sessions. It completes an
// interrupted swap, verifies the new files, rolls back a failed update, and
// bounds pre-health restarts so a crashing build cannot loop forever.
func BootRecover(baseDir, secret, exePath string) (BootResult, error) {
	baseDir, err := cleanAbs(baseDir)
	if err != nil {
		return BootResult{}, err
	}
	journalPath := filepath.Join(baseDir, JournalFile)
	if _, err := os.Stat(journalPath); os.IsNotExist(err) {
		return BootResult{}, nil
	} else if err != nil {
		return BootResult{}, err
	}
	if strings.TrimSpace(secret) == "" {
		return BootResult{}, fmt.Errorf("update state key unavailable while an update journal exists")
	}
	var journal Journal
	found, err := readSealed(baseDir, JournalFile, secret, &journal)
	if err != nil {
		// A sealed journal cannot be forged without the device-derived key.
		// Quarantine the corrupt file and let the current files continue.
		quarantine := fmt.Sprintf("%s.invalid-%d", journalPath, os.Getpid())
		_ = replaceFile(journalPath, quarantine)
		_ = RecordStatus(baseDir, secret, Status{State: "failed", Error: "update journal corrupt or tampered: " + err.Error()})
		return BootResult{Warning: "update journal corrupt; quarantined: " + err.Error()}, nil
	}
	if !found {
		return BootResult{}, nil
	}
	if err := validateJournalPaths(&journal); err != nil {
		_ = RollbackApplied(baseDir, secret, "invalid journal paths at boot: "+err.Error())
		return BootResult{}, fmt.Errorf("update boot recovery rejected journal: %w", err)
	}
	installDir, err := cleanAbs(journal.InstallDir)
	if err != nil {
		return BootResult{}, err
	}
	exePath, err = cleanAbs(exePath)
	if err != nil {
		return BootResult{}, err
	}
	if filepath.Dir(exePath) != installDir || filepath.Base(exePath) != requiredAgentFile(journal.Platform()) {
		return BootResult{}, fmt.Errorf("running executable %s is outside update install dir", exePath)
	}
	if journal.State == "staged-helper" {
		// The previous agent is running again, so the old process did not exit
		// into the helper (the helper needs the agent PID lock). No target was
		// swapped; discard the staged update.
		_ = CancelStaged(baseDir, secret, "update helper did not complete; staged files discarded")
		return BootResult{Warning: "staged update was not applied before this start; discarded"}, nil
	}
	if journal.State != "applying" && journal.State != "applied" {
		_ = RollbackApplied(baseDir, secret, "unexpected journal state at boot: "+journal.State)
		return BootResult{}, fmt.Errorf("unexpected update journal state %q", journal.State)
	}
	if err := verifyJournalFiles(&journal, exePath); err != nil {
		_ = RollbackApplied(baseDir, secret, "update verification failed at boot: "+err.Error())
		return BootResult{}, fmt.Errorf("update verification failed at boot, rolled back: %w", err)
	}
	journal.Attempts++
	if journal.Attempts >= maxPreHealthBoots {
		_ = RollbackApplied(baseDir, secret, "new version did not report healthy before restart limit")
		return BootResult{}, fmt.Errorf("update rolled back: new version failed health check after restart")
	}
	journal.State = "applied"
	if err := writeSealed(baseDir, JournalFile, secret, &journal); err != nil {
		_ = RollbackApplied(baseDir, secret, "could not persist update journal at boot: "+err.Error())
		return BootResult{}, err
	}
	return BootResult{
		Applied:           true,
		Version:           journal.Version,
		PendingDeliveryID: journal.DeliveryID,
	}, nil
}

// MarkHealthy confirms an applied update after the new process sent its first
// heartbeat. It updates the anti-downgrade watermark and durable history only
// after verifying the running version and every installed file hash.
func MarkHealthy(baseDir, secret, exePath, runningVersion string) (string, error) {
	baseDir, err := cleanAbs(baseDir)
	if err != nil {
		return "", err
	}
	var journal Journal
	found, err := readSealed(baseDir, JournalFile, secret, &journal)
	if err != nil {
		return "", err
	}
	if !found {
		return "", nil
	}
	if journal.State != "applied" {
		return "", fmt.Errorf("update journal state %q not ready for health confirmation", journal.State)
	}
	if err := validateJournalPaths(&journal); err != nil {
		_ = RollbackApplied(baseDir, secret, "invalid journal at health confirmation: "+err.Error())
		return "", err
	}
	exePath, err = cleanAbs(exePath)
	if err != nil {
		return "", err
	}
	if filepath.Dir(exePath) != cleanPath(journal.InstallDir) {
		_ = RollbackApplied(baseDir, secret, "running executable outside install dir at health confirmation")
		return "", fmt.Errorf("running executable outside install dir")
	}
	if strings.TrimSpace(runningVersion) != journal.Version {
		reason := fmt.Sprintf("running version %q does not match update version %q", runningVersion, journal.Version)
		_ = RollbackApplied(baseDir, secret, reason)
		return "", fmt.Errorf("%s", reason)
	}
	if err := verifyJournalFiles(&journal, exePath); err != nil {
		reason := "update verification failed at health confirmation: " + err.Error()
		_ = RollbackApplied(baseDir, secret, reason)
		return "", fmt.Errorf("%s", reason)
	}
	history, err := readHistory(baseDir, secret)
	if err != nil {
		return "", err
	}
	alreadyRecorded := false
	for _, entry := range history.Entries {
		if entry.DeliveryID == journal.DeliveryID && entry.Version == journal.Version {
			alreadyRecorded = true
			break
		}
	}
	if !alreadyRecorded {
		history.Entries = append(history.Entries, HistoryEntry{
			DeliveryID: journal.DeliveryID,
			Version:    journal.Version,
			SHA256:     journal.ArtifactSHA256,
			Artifact:   journal.ArtifactName,
			State:      "success",
			At:         nowUTC(),
		})
		if len(history.Entries) > 64 {
			history.Entries = history.Entries[len(history.Entries)-64:]
		}
	}
	if strings.TrimSpace(history.HighestVersion) == "" || IsNewer(history.HighestVersion, journal.Version) {
		history.HighestVersion = journal.Version
	}
	if err := writeSealed(baseDir, HistoryFile, secret, history); err != nil {
		return "", fmt.Errorf("write update history: %w", err)
	}
	if err := RecordStatus(baseDir, secret, Status{
		State:           "success",
		Version:         journal.Version,
		PreviousVersion: journal.PreviousVersion,
		DeliveryID:      journal.DeliveryID,
		ArtifactName:    journal.ArtifactName,
		SHA256:          journal.ArtifactSHA256,
	}); err != nil {
		return "", fmt.Errorf("write update success status: %w", err)
	}
	_ = os.Remove(filepath.Join(baseDir, JournalFile))
	cleanupStage(&journal)
	cleanupReplacedArtifacts(journal.InstallDir)
	return journal.DeliveryID, nil
}

func cleanPath(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return filepath.Clean(p)
	}
	return filepath.Clean(abs)
}
