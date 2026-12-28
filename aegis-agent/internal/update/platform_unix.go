//go:build !windows

package update

import (
	"os"
	"path/filepath"
)

// replaceFile is an atomic same-filesystem rename on Unix. Renaming over a
// running executable is permitted: the old inode stays mapped until exit.
func replaceFile(src, dst string) error {
	if err := os.Rename(src, dst); err != nil {
		return err
	}
	_ = syncDir(filepath.Dir(dst))
	return nil
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// restoreFile overwrites dst with src during rollback.
func restoreFile(src, dst string) error {
	return os.Rename(src, dst)
}

func detachRunning(_ string) error { return nil }

// cleanupReplacedArtifacts removes stray rollback files (none on Unix).
func cleanupReplacedArtifacts(dir string) {
	for _, pattern := range []string{"*.aegis-replaced", "*.aegis.failed-*"} {
		matches, _ := filepath.Glob(filepath.Join(dir, pattern))
		for _, match := range matches {
			_ = os.Remove(match)
		}
	}
}
