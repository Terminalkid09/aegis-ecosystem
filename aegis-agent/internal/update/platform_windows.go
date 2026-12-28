//go:build windows

package update

import (
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
)

// replaceFile uses MoveFileEx with REPLACE_EXISTING and WRITE_THROUGH so the
// replacement is durable and does not leave a missing target on success.
func replaceFile(src, dst string) error {
	from, err := windows.UTF16PtrFromString(src)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(dst)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(from, to, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}

func syncDir(string) error { return nil }

// restoreFile overwrites dst with src. If dst is the running executable (for
// example during a boot rollback), Windows refuses to replace it in place; it
// can still be renamed aside, after which the backup is put in its place.
func restoreFile(src, dst string) error {
	if err := replaceFile(src, dst); err == nil {
		return nil
	}
	oldName := dst + ".aegis-replaced"
	_ = os.Remove(oldName)
	if err := replaceFile(dst, oldName); err != nil {
		return err
	}
	if err := replaceFile(src, dst); err != nil {
		// Try to leave the original file in place if restoring failed.
		_ = replaceFile(oldName, dst)
		return err
	}
	return nil
}

// detachRunning renames the current executable aside so a failed boot can
// leave the previous binary at the target path.
func detachRunning(target string) error {
	oldName := target + ".aegis.failed-" + time.Now().UTC().Format("20060102150405")
	return replaceFile(target, oldName)
}

func cleanupReplacedArtifacts(dir string) {
	for _, pattern := range []string{"*.aegis-replaced", "*.aegis.failed-*"} {
		matches, _ := filepath.Glob(filepath.Join(dir, pattern))
		for _, match := range matches {
			_ = os.Remove(match)
		}
	}
}
