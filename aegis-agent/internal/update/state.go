package update

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const (
	JournalFile = "update.journal"
	StatusFile  = "update.status"
	HistoryFile = "update.history"
	StagePrefix = ".aegis-update-"
)

type FileRecord struct {
	Name      string `json:"name"`
	Target    string `json:"target"`
	Staged    string `json:"staged"`
	Backup    string `json:"backup,omitempty"`
	NewSHA256 string `json:"new_sha256"`
	OldSHA256 string `json:"old_sha256,omitempty"`
	HadOld    bool   `json:"had_old"`
	Mode      uint32 `json:"mode"`
}

type Journal struct {
	DeliveryID      string       `json:"delivery_id"`
	Version         string       `json:"version"`
	PreviousVersion string       `json:"previous_version"`
	ArtifactName    string       `json:"artifact_name"`
	ArtifactSHA256  string       `json:"artifact_sha256"`
	InstallDir      string       `json:"install_dir"`
	StageDir        string       `json:"stage_dir"`
	BackupDir       string       `json:"backup_dir"`
	State           string       `json:"state"` // staged-helper, applying, applied
	Attempts        int          `json:"attempts"`
	Files           []FileRecord `json:"files"`
	CreatedAt       string       `json:"created_at"`
	Error           string       `json:"error,omitempty"`
}

type Status struct {
	State           string `json:"state"`
	Version         string `json:"version,omitempty"`
	PreviousVersion string `json:"previous_version,omitempty"`
	DeliveryID      string `json:"delivery_id,omitempty"`
	ArtifactName    string `json:"artifact_name,omitempty"`
	SHA256          string `json:"sha256,omitempty"`
	Error           string `json:"error,omitempty"`
	UpdatedAt       string `json:"updated_at"`
}

type HistoryEntry struct {
	DeliveryID string `json:"delivery_id"`
	Version    string `json:"version"`
	SHA256     string `json:"sha256"`
	Artifact   string `json:"artifact"`
	State      string `json:"state"`
	At         string `json:"at"`
}

type History struct {
	HighestVersion string         `json:"highest_version"`
	Entries        []HistoryEntry `json:"entries"`
}

type sealedEnvelope struct {
	Payload json.RawMessage `json:"payload"`
	MAC     string          `json:"mac"`
}

func nowUTC() string { return time.Now().UTC().Format(time.RFC3339Nano) }

// SecretFromDeviceKey derives the HMAC key for update state from the device's
// private identity key. The raw key is never stored in update files.
func SecretFromDeviceKey(identityDir string) (string, error) {
	if strings.TrimSpace(identityDir) == "" {
		return "", fmt.Errorf("update state key: identity directory missing")
	}
	data, err := os.ReadFile(filepath.Join(identityDir, "device.key"))
	if err != nil {
		return "", fmt.Errorf("update state key: device key unavailable: %w", err)
	}
	if len(data) == 0 {
		return "", fmt.Errorf("update state key: device key is empty")
	}
	mac := hmac.New(sha256.New, []byte("aegis-update-state-v1"))
	_, _ = mac.Write(data)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

func writeSealed(baseDir, name, secret string, value any) error {
	if strings.TrimSpace(secret) == "" {
		return fmt.Errorf("update state secret missing")
	}
	payload, err := json.Marshal(value)
	if err != nil {
		return err
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(payload)
	envelope, err := json.Marshal(sealedEnvelope{Payload: payload, MAC: hex.EncodeToString(mac.Sum(nil))})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(baseDir, ".update-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(envelope); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := replaceFile(tmpName, filepath.Join(baseDir, name)); err != nil {
		return err
	}
	_ = syncDir(baseDir)
	return nil
}

func readSealed(baseDir, name, secret string, out any) (bool, error) {
	if strings.TrimSpace(secret) == "" {
		return false, fmt.Errorf("update state secret missing")
	}
	raw, err := os.ReadFile(filepath.Join(baseDir, name))
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	var envelope sealedEnvelope
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return false, fmt.Errorf("%s: invalid sealed state", name)
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(envelope.Payload)
	want, err := hex.DecodeString(envelope.MAC)
	if err != nil || !hmac.Equal(want, mac.Sum(nil)) {
		return false, fmt.Errorf("%s: invalid state MAC", name)
	}
	if err := json.Unmarshal(envelope.Payload, out); err != nil {
		return false, fmt.Errorf("%s: invalid state payload", name)
	}
	return true, nil
}

func PlatformForOS(goos string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(goos)) {
	case "windows":
		return "windows", nil
	case "linux":
		return "linux", nil
	default:
		return "", fmt.Errorf("unsupported update platform: %q", goos)
	}
}

func CurrentPlatform() (string, error) { return PlatformForOS(runtime.GOOS) }

var versionPattern = regexp.MustCompile(`^v?[0-9]+(\.[0-9]+){1,3}([.-][0-9A-Za-z]+)*$`)

// ValidateVersion accepts explicit comparable versions only. "latest" is
// rejected because it cannot be ordered for anti-downgrade checks.
func ValidateVersion(raw string) error {
	v := strings.TrimSpace(raw)
	if v == "" || len(v) > 60 || !versionPattern.MatchString(v) {
		return fmt.Errorf("invalid update version %q: explicit numeric version required", raw)
	}
	return nil
}

func ArtifactNameFor(version, platform string) (string, error) {
	if err := ValidateVersion(version); err != nil {
		return "", err
	}
	switch platform {
	case "windows":
		return "unified-" + strings.TrimSpace(version) + ".zip", nil
	case "linux":
		return "unified-" + strings.TrimSpace(version) + ".tar.gz", nil
	default:
		return "", fmt.Errorf("unsupported update platform: %q", platform)
	}
}

func ParseArtifactName(name, platform string) (string, error) {
	var suffix string
	switch platform {
	case "windows":
		suffix = ".zip"
	case "linux":
		suffix = ".tar.gz"
	default:
		return "", fmt.Errorf("unsupported update platform: %q", platform)
	}
	if !strings.HasPrefix(name, "unified-") || !strings.HasSuffix(name, suffix) {
		return "", fmt.Errorf("unexpected artifact name for %s: %s", platform, name)
	}
	version := strings.TrimSuffix(strings.TrimPrefix(name, "unified-"), suffix)
	if err := ValidateVersion(version); err != nil {
		return "", err
	}
	return version, nil
}

func readHistory(baseDir, secret string) (History, error) {
	var history History
	found, err := readSealed(baseDir, HistoryFile, secret, &history)
	if err != nil {
		return History{}, err
	}
	if !found {
		return History{}, nil
	}
	if history.Entries == nil {
		history.Entries = []HistoryEntry{}
	}
	return history, nil
}

// CheckTargetAllowed enforces anti-downgrade, anti-replay and delivery replay
// protection before any download or file change.
func CheckTargetAllowed(baseDir, secret, currentVersion, targetVersion, deliveryID string) error {
	if err := ValidateVersion(targetVersion); err != nil {
		return err
	}
	if strings.TrimSpace(currentVersion) != "" && ValidateVersion(currentVersion) == nil {
		if !IsNewer(currentVersion, targetVersion) {
			return fmt.Errorf("downgrade or same version rejected: current=%s target=%s", currentVersion, targetVersion)
		}
	}
	history, err := readHistory(baseDir, secret)
	if err != nil {
		return err
	}
	if strings.TrimSpace(history.HighestVersion) != "" && ValidateVersion(history.HighestVersion) == nil {
		if !IsNewer(history.HighestVersion, targetVersion) {
			return fmt.Errorf("replay or downgrade rejected: installed=%s target=%s", history.HighestVersion, targetVersion)
		}
	}
	for _, entry := range history.Entries {
		if deliveryID != "" && entry.DeliveryID == deliveryID {
			return fmt.Errorf("replay rejected: delivery %s already processed", deliveryID)
		}
		if entry.Version == targetVersion {
			return fmt.Errorf("replay rejected: version %s already processed", targetVersion)
		}
	}
	return nil
}

func RecordStatus(baseDir, secret string, status Status) error {
	status.UpdatedAt = nowUTC()
	return writeSealed(baseDir, StatusFile, secret, status)
}

func ReadStatus(baseDir, secret string) (*Status, error) {
	var status Status
	found, err := readSealed(baseDir, StatusFile, secret, &status)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, nil
	}
	return &status, nil
}
