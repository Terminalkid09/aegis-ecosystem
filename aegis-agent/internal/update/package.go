package update

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

const (
	maxPackageFileBytes  = 128 << 20
	maxPackageTotalBytes = 256 << 20
)

// AllowedPackageFiles is the closed allowlist of members an update archive
// may contain. Unknown members are rejected, never ignored.
func AllowedPackageFiles(platform string) map[string]os.FileMode {
	switch platform {
	case "windows":
		return map[string]os.FileMode{
			"aegis-agent.exe": 0o755,
			"aegis-etw.exe":   0o755,
		}
	case "linux":
		return map[string]os.FileMode{
			"aegis-agent":      0o755,
			"aegis-collector":  0o755,
			"aegis_exec.bpf.o": 0o644,
		}
	default:
		return nil
	}
}

func requiredAgentFile(platform string) string {
	if platform == "windows" {
		return "aegis-agent.exe"
	}
	return "aegis-agent"
}

func validateMemberName(name string, allowed map[string]os.FileMode) (string, bool) {
	if name == "" || path.IsAbs(name) || strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
		return "", false
	}
	_, ok := allowed[name]
	return name, ok
}

func writeLimitedFile(dst string, r io.Reader, mode os.FileMode, remaining *int64) (int64, error) {
	limit := int64(maxPackageFileBytes)
	if *remaining < limit {
		limit = *remaining
	}
	if limit <= 0 {
		return 0, fmt.Errorf("update archive exceeds total size limit")
	}
	file, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	written, copyErr := io.Copy(file, io.LimitReader(r, limit+1))
	if copyErr == nil && written > limit {
		copyErr = fmt.Errorf("update archive member exceeds size limit: %s", filepath.Base(dst))
	}
	if copyErr == nil {
		copyErr = file.Sync()
	}
	closeErr := file.Close()
	if copyErr != nil {
		_ = os.Remove(dst)
		return 0, copyErr
	}
	if closeErr != nil {
		return 0, closeErr
	}
	if err := os.Chmod(dst, mode); err != nil {
		return 0, err
	}
	*remaining -= written
	return written, nil
}

// ExtractPackage extracts only allowlisted regular files into destDir.
func ExtractPackage(archivePath, platform, destDir string) ([]string, error) {
	allowed := AllowedPackageFiles(platform)
	if allowed == nil {
		return nil, fmt.Errorf("unsupported update platform: %q", platform)
	}
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return nil, err
	}
	var names []string
	var err error
	switch platform {
	case "windows":
		names, err = extractZip(archivePath, allowed, destDir)
	case "linux":
		names, err = extractTarGz(archivePath, allowed, destDir)
	}
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, name := range names {
		seen[name] = true
	}
	if !seen[requiredAgentFile(platform)] {
		return nil, fmt.Errorf("update archive is missing %s", requiredAgentFile(platform))
	}
	sort.Strings(names)
	return names, nil
}

func extractZip(archivePath string, allowed map[string]os.FileMode, destDir string) ([]string, error) {
	reader, err := zip.OpenReader(archivePath)
	if err != nil {
		return nil, fmt.Errorf("open update zip: %w", err)
	}
	defer reader.Close()
	if len(reader.File) > len(allowed) {
		return nil, fmt.Errorf("update zip has unexpected members")
	}
	remaining := int64(maxPackageTotalBytes)
	seen := map[string]bool{}
	var names []string
	for _, entry := range reader.File {
		name, ok := validateMemberName(entry.Name, allowed)
		if !ok {
			return nil, fmt.Errorf("update zip member rejected: %q", entry.Name)
		}
		if seen[name] {
			return nil, fmt.Errorf("duplicate update zip member: %s", name)
		}
		mode := entry.Mode()
		if mode.IsDir() || mode&os.ModeSymlink != 0 || !mode.IsRegular() {
			return nil, fmt.Errorf("update zip member is not a regular file: %s", name)
		}
		if entry.UncompressedSize64 > uint64(maxPackageFileBytes) {
			return nil, fmt.Errorf("update zip member too large: %s", name)
		}
		body, err := entry.Open()
		if err != nil {
			return nil, err
		}
		_, copyErr := writeLimitedFile(filepath.Join(destDir, name), body, allowed[name], &remaining)
		_ = body.Close()
		if copyErr != nil {
			return nil, copyErr
		}
		seen[name] = true
		names = append(names, name)
	}
	return names, nil
}

func extractTarGz(archivePath string, allowed map[string]os.FileMode, destDir string) ([]string, error) {
	file, err := os.Open(archivePath)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	gz, err := gzip.NewReader(file)
	if err != nil {
		return nil, fmt.Errorf("open update tar.gz: %w", err)
	}
	defer gz.Close()
	tarReader := tar.NewReader(gz)
	remaining := int64(maxPackageTotalBytes)
	seen := map[string]bool{}
	var names []string
	count := 0
	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read update tar.gz: %w", err)
		}
		count++
		if count > len(allowed) {
			return nil, fmt.Errorf("update tar.gz has unexpected members")
		}
		name, ok := validateMemberName(header.Name, allowed)
		if !ok {
			return nil, fmt.Errorf("update tar.gz member rejected: %q", header.Name)
		}
		if header.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("update tar.gz member is not a regular file: %s", name)
		}
		if seen[name] {
			return nil, fmt.Errorf("duplicate update tar.gz member: %s", name)
		}
		if header.Size < 0 || header.Size > maxPackageFileBytes {
			return nil, fmt.Errorf("update tar.gz member too large: %s", name)
		}
		if _, err := writeLimitedFile(filepath.Join(destDir, name), tarReader, allowed[name], &remaining); err != nil {
			return nil, err
		}
		seen[name] = true
		names = append(names, name)
	}
	return names, nil
}
