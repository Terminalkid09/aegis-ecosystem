//go:build !windows

package update

import (
	"fmt"
	"time"
)

func SpawnHelper(home, configFile, profile, mode string) error {
	return fmt.Errorf("update helper is only used on Windows")
}

func ServiceExists(name string) bool { return false }

func StartServiceAndWait(name string, timeout time.Duration) error {
	return fmt.Errorf("service start helper is only used on Windows")
}
