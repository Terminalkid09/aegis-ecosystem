package update

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func buildTarGz(t *testing.T, path string, members map[string]string) {
	t.Helper()
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(file)
	tw := tar.NewWriter(gz)
	for name, content := range members {
		header := &tar.Header{Name: name, Mode: 0o755, Size: int64(len(content)), Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

func buildZip(t *testing.T, path string, members map[string]string) {
	t.Helper()
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(file)
	for name, content := range members {
		header := &zip.FileHeader{Name: name, Method: zip.Deflate}
		header.SetMode(0o755)
		writer, err := zw.CreateHeader(header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

func testManifest(t *testing.T, name, sha string) (string, string, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	manifest := `{"key_id":"aegis-manifest-v1","artifacts":[{"name":"` + name + `","sha256":"` + sha + `"}]}`
	sig := hex.EncodeToString(ed25519.Sign(priv, []byte(manifest)))
	return manifest, sig, base64.StdEncoding.EncodeToString(pub)
}

func TestVerifyManifestBindsArtifactAndSHA(t *testing.T) {
	manifest, sig, pub := testManifest(t, "unified-5.0.1.tar.gz", strings.Repeat("a", 64))
	if err := VerifyManifest([]byte(manifest), sig, pub); err != nil {
		t.Fatalf("valid manifest rejected: %v", err)
	}
	if ManifestCovers([]byte(manifest), "unified-5.0.1.tar.gz", strings.Repeat("b", 64)) {
		t.Fatal("manifest accepted wrong SHA")
	}
	if ManifestCovers([]byte(manifest), "unified-5.0.2.tar.gz", strings.Repeat("a", 64)) {
		t.Fatal("manifest accepted wrong version")
	}
	_, otherPriv, otherErr := ed25519.GenerateKey(rand.Reader)
	if otherErr != nil {
		t.Fatal(otherErr)
	}
	otherSig := hex.EncodeToString(ed25519.Sign(otherPriv, []byte(manifest)))
	if VerifyManifest([]byte(manifest), otherSig, pub) == nil {
		t.Fatal("accepted signature from another key")
	}
	otherPub := base64.StdEncoding.EncodeToString(otherPriv.Public().(ed25519.PublicKey))
	if VerifyManifest([]byte(manifest), sig, otherPub) == nil {
		t.Fatal("accepted manifest with wrong pinned key")
	}
}

func TestExtractPackageAllowlistAndTraversal(t *testing.T) {
	dir := t.TempDir()
	goodTar := filepath.Join(dir, "good.tar.gz")
	buildTarGz(t, goodTar, map[string]string{
		"aegis-agent":      "new-agent",
		"aegis-collector":  "new-collector",
		"aegis_exec.bpf.o": "new-bpf",
	})
	names, err := ExtractPackage(goodTar, "linux", filepath.Join(dir, "out"))
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 3 {
		t.Fatalf("names = %v", names)
	}
	badTar := filepath.Join(dir, "bad.tar.gz")
	buildTarGz(t, badTar, map[string]string{"aegis-agent": "x", "../evil": "bad"})
	if _, err := ExtractPackage(badTar, "linux", filepath.Join(dir, "badout")); err == nil {
		t.Fatal("accepted traversal member")
	}
	unknownTar := filepath.Join(dir, "unknown.tar.gz")
	buildTarGz(t, unknownTar, map[string]string{"aegis-agent": "x", "helper.sh": "bad"})
	if _, err := ExtractPackage(unknownTar, "linux", filepath.Join(dir, "unknownout")); err == nil {
		t.Fatal("accepted unknown member")
	}
	missingAgentTar := filepath.Join(dir, "missing.tar.gz")
	buildTarGz(t, missingAgentTar, map[string]string{"aegis-collector": "x"})
	if _, err := ExtractPackage(missingAgentTar, "linux", filepath.Join(dir, "missingout")); err == nil {
		t.Fatal("accepted archive without aegis-agent")
	}
	goodZip := filepath.Join(dir, "good.zip")
	buildZip(t, goodZip, map[string]string{"aegis-agent.exe": "new", "aegis-etw.exe": "etw"})
	if _, err := ExtractPackage(goodZip, "windows", filepath.Join(dir, "zipout")); err != nil {
		t.Fatal(err)
	}
	badZip := filepath.Join(dir, "bad.zip")
	buildZip(t, badZip, map[string]string{"aegis-agent.exe": "new", "unexpected.exe": "bad"})
	if _, err := ExtractPackage(badZip, "windows", filepath.Join(dir, "badzipout")); err == nil {
		t.Fatal("zip accepted unknown member")
	}
}

func TestCheckTargetAllowedRejectsDowngradeAndReplay(t *testing.T) {
	base := t.TempDir()
	secret := "0123456789abcdef0123456789abcdef"
	if err := CheckTargetAllowed(base, secret, "5.0.0", "5.0.1", "d1"); err != nil {
		t.Fatalf("valid upgrade rejected: %v", err)
	}
	for _, target := range []string{"latest", "5.0.0", "4.9.9", "", "5.0.1/../../x"} {
		if err := CheckTargetAllowed(base, secret, "5.0.0", target, "d1"); err == nil {
			t.Fatalf("target %q accepted", target)
		}
	}
	history := History{HighestVersion: "5.0.1", Entries: []HistoryEntry{{DeliveryID: "d1", Version: "5.0.1", State: "success"}}}
	if err := writeSealed(base, HistoryFile, secret, history); err != nil {
		t.Fatal(err)
	}
	if err := CheckTargetAllowed(base, secret, "5.0.0", "5.0.1", "d2"); err == nil {
		t.Fatal("downgrade/replay against highest version accepted")
	}
	if err := CheckTargetAllowed(base, secret, "5.0.1", "5.0.2", "d1"); err == nil {
		t.Fatal("replayed delivery accepted")
	}
	if err := CheckTargetAllowed(base, secret, "5.0.1", "5.0.2", "d2"); err != nil {
		t.Fatalf("new valid delivery rejected: %v", err)
	}
}

func linuxOptions(t *testing.T, archivePath, version, deliveryID string) ApplyOptions {
	t.Helper()
	secret := "0123456789abcdef0123456789abcdef"
	installDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(installDir, "aegis-agent"), []byte("old-agent"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(installDir, "aegis-collector"), []byte("old-collector"), 0o755); err != nil {
		t.Fatal(err)
	}
	sha, err := SHA256File(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	return ApplyOptions{
		BaseDir:        t.TempDir(),
		InstallDir:     installDir,
		ExePath:        filepath.Join(installDir, "aegis-agent"),
		Platform:       "linux",
		ArchivePath:    archivePath,
		ArtifactName:   "unified-" + version + ".tar.gz",
		Version:        version,
		CurrentVersion: "5.0.0",
		DeliveryID:     deliveryID,
		SHA256:         sha,
		Secret:         secret,
	}
}

func TestApplyBootRecoverMarkHealthyAndReplay(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "unified-5.0.1.tar.gz")
	buildTarGz(t, archive, map[string]string{
		"aegis-agent":      "new-agent",
		"aegis-collector":  "new-collector",
		"aegis_exec.bpf.o": "new-bpf",
	})
	opts := linuxOptions(t, archive, "5.0.1", "delivery-1")
	if _, err := Apply(opts); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(opts.InstallDir, "aegis-agent")); string(got) != "new-agent" {
		t.Fatalf("agent not replaced: %q", got)
	}
	if _, err := os.Stat(filepath.Join(opts.InstallDir, "aegis_exec.bpf.o")); err != nil {
		t.Fatalf("bpf not installed: %v", err)
	}
	status, err := ReadStatus(opts.BaseDir, opts.Secret)
	if err != nil || status == nil || status.State != "applied_pending_health" {
		t.Fatalf("status = %#v err=%v", status, err)
	}
	boot, err := BootRecover(opts.BaseDir, opts.Secret, opts.ExePath)
	if err != nil || !boot.Applied || boot.Version != "5.0.1" || boot.PendingDeliveryID != "delivery-1" {
		t.Fatalf("BootRecover = %#v err=%v", boot, err)
	}
	deliveryID, err := MarkHealthy(opts.BaseDir, opts.Secret, opts.ExePath, "5.0.1")
	if err != nil || deliveryID != "delivery-1" {
		t.Fatalf("MarkHealthy = %q err=%v", deliveryID, err)
	}
	status, _ = ReadStatus(opts.BaseDir, opts.Secret)
	if status == nil || status.State != "success" || status.Version != "5.0.1" {
		t.Fatalf("final status = %#v", status)
	}
	if _, err := os.Stat(filepath.Join(opts.BaseDir, JournalFile)); !os.IsNotExist(err) {
		t.Fatal("journal not removed after healthy confirmation")
	}
	history, err := readHistory(opts.BaseDir, opts.Secret)
	if err != nil || history.HighestVersion != "5.0.1" || len(history.Entries) != 1 {
		t.Fatalf("history = %#v err=%v", history, err)
	}
	// Replay of the same signed version must fail before any file changes.
	opts2 := opts
	opts2.DeliveryID = "delivery-2"
	if _, err := Apply(opts2); err == nil {
		t.Fatal("same version replay accepted")
	}
}

func TestBootRecoverRollsBackTamperedUpdate(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "unified-5.0.1.tar.gz")
	buildTarGz(t, archive, map[string]string{"aegis-agent": "new-agent", "aegis-collector": "new-collector"})
	opts := linuxOptions(t, archive, "5.0.1", "delivery-1")
	if _, err := Apply(opts); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(opts.InstallDir, "aegis-collector"), []byte("tampered"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := BootRecover(opts.BaseDir, opts.Secret, opts.ExePath); err == nil {
		t.Fatal("BootRecover accepted tampered file")
	}
	if got, _ := os.ReadFile(filepath.Join(opts.InstallDir, "aegis-agent")); string(got) != "old-agent" {
		t.Fatalf("agent not rolled back: %q", got)
	}
	if got, _ := os.ReadFile(filepath.Join(opts.InstallDir, "aegis-collector")); string(got) != "old-collector" {
		t.Fatalf("collector not rolled back: %q", got)
	}
	status, _ := ReadStatus(opts.BaseDir, opts.Secret)
	if status == nil || status.State != "rolled_back" {
		t.Fatalf("status = %#v", status)
	}
}

func TestBootRecoverHealthAttemptLimit(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "unified-5.0.1.tar.gz")
	buildTarGz(t, archive, map[string]string{"aegis-agent": "new-agent"})
	opts := linuxOptions(t, archive, "5.0.1", "delivery-1")
	if _, err := Apply(opts); err != nil {
		t.Fatal(err)
	}
	boot, err := BootRecover(opts.BaseDir, opts.Secret, opts.ExePath)
	if err != nil || !boot.Applied {
		t.Fatalf("first boot = %#v err=%v", boot, err)
	}
	// Simulate a crash before the new version reported healthy: the next boot
	// must roll back instead of looping forever.
	if _, err := BootRecover(opts.BaseDir, opts.Secret, opts.ExePath); err == nil {
		t.Fatal("second unhealthy boot was not rolled back")
	}
	if got, _ := os.ReadFile(filepath.Join(opts.InstallDir, "aegis-agent")); string(got) != "old-agent" {
		t.Fatalf("agent not rolled back: %q", got)
	}
	status, _ := ReadStatus(opts.BaseDir, opts.Secret)
	if status == nil || status.State != "rolled_back" {
		t.Fatalf("status = %#v", status)
	}
}

func TestMarkHealthyRejectsWrongRunningVersionAndRollsBack(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "unified-5.0.1.tar.gz")
	buildTarGz(t, archive, map[string]string{"aegis-agent": "new-agent"})
	opts := linuxOptions(t, archive, "5.0.1", "delivery-1")
	if _, err := Apply(opts); err != nil {
		t.Fatal(err)
	}
	if _, err := MarkHealthy(opts.BaseDir, opts.Secret, opts.ExePath, "5.0.0"); err == nil {
		t.Fatal("MarkHealthy accepted the old running version")
	}
	if got, _ := os.ReadFile(filepath.Join(opts.InstallDir, "aegis-agent")); string(got) != "old-agent" {
		t.Fatalf("agent not rolled back after version mismatch: %q", got)
	}
}

func TestStageForHelperApplyStagedAndCancel(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "unified-5.0.1.zip")
	buildZip(t, archive, map[string]string{"aegis-agent.exe": "new-agent", "aegis-etw.exe": "new-etw"})
	installDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(installDir, "aegis-agent.exe"), []byte("old-agent"), 0o755); err != nil {
		t.Fatal(err)
	}
	sha, _ := SHA256File(archive)
	opts := ApplyOptions{
		BaseDir: t.TempDir(), InstallDir: installDir, ExePath: filepath.Join(installDir, "aegis-agent.exe"),
		Platform: "windows", ArchivePath: archive, ArtifactName: "unified-5.0.1.zip",
		Version: "5.0.1", CurrentVersion: "5.0.0", DeliveryID: "delivery-win", SHA256: sha,
		Secret: "0123456789abcdef0123456789abcdef",
	}
	journal, err := StageForHelper(opts)
	if err != nil {
		t.Fatalf("StageForHelper: %v", err)
	}
	if journal.State != "staged-helper" {
		t.Fatalf("state = %s", journal.State)
	}
	if got, _ := os.ReadFile(filepath.Join(installDir, "aegis-agent.exe")); string(got) != "old-agent" {
		t.Fatal("staging modified target files")
	}
	// A fresh agent start discards staged-helper without touching targets.
	boot, err := BootRecover(opts.BaseDir, opts.Secret, opts.ExePath)
	if err != nil || boot.Applied {
		t.Fatalf("staged-helper boot = %#v err=%v", boot, err)
	}
	if got, _ := os.ReadFile(filepath.Join(installDir, "aegis-agent.exe")); string(got) != "old-agent" {
		t.Fatal("discarding staged-helper changed target")
	}
	// Stage again and run the helper path.
	if _, err := StageForHelper(opts); err != nil {
		t.Fatal(err)
	}
	applied, err := ApplyStaged(opts.BaseDir, opts.Secret)
	if err != nil || applied.State != "applied" {
		t.Fatalf("ApplyStaged = %#v err=%v", applied, err)
	}
	if got, _ := os.ReadFile(filepath.Join(installDir, "aegis-agent.exe")); string(got) != "new-agent" {
		t.Fatalf("agent not replaced by helper: %q", got)
	}
	if got, _ := os.ReadFile(filepath.Join(installDir, "aegis-etw.exe")); string(got) != "new-etw" {
		t.Fatalf("etw not installed by helper: %q", got)
	}
}
