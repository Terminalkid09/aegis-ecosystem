//go:build windows

package update

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// SpawnHelper copies the running agent to the state directory and starts it
// detached with --apply-update. The copy waits for the old agent to exit,
// swaps the staged files (a running .exe cannot be replaced on Windows), then
// starts the Windows service again.
func SpawnHelper(home, configFile, profile, mode string) error {
	current, err := os.Executable()
	if err != nil {
		return err
	}
	current, err = filepath.EvalSymlinks(current)
	if err != nil {
		return err
	}
	helper := filepath.Join(home, "update-helper.exe")
	_ = os.Remove(helper)
	if err := copyFileSynced(current, helper, 0o700); err != nil {
		return fmt.Errorf("copy update helper: %w", err)
	}
	args := []string{"--apply-update", "--home", home}
	if strings.TrimSpace(configFile) != "" {
		args = append(args, "--config", configFile)
	}
	if strings.TrimSpace(profile) != "" {
		args = append(args, "--profile", profile)
	}
	if strings.TrimSpace(mode) != "" {
		args = append(args, "--mode", mode)
	}
	cmd := exec.Command(helper, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP,
	}
	if err := cmd.Start(); err != nil {
		_ = os.Remove(helper)
		return fmt.Errorf("start update helper: %w", err)
	}
	_ = cmd.Process.Release()
	return nil
}

func ServiceExists(name string) bool {
	if strings.TrimSpace(name) == "" {
		return false
	}
	return exec.Command("sc.exe", "query", name).Run() == nil
}

func StartServiceAndWait(name string, timeout time.Duration) error {
	if strings.TrimSpace(name) == "" {
		return fmt.Errorf("service name missing")
	}
	if out, err := exec.Command("sc.exe", "start", name).CombinedOutput(); err != nil {
		// A service already starting returns a non-zero code on some versions;
		// the query loop below is authoritative.
		_ = out
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		out, err := exec.Command("sc.exe", "query", name).CombinedOutput()
		if err == nil && strings.Contains(strings.ToUpper(string(out)), "RUNNING") {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("service %s did not reach RUNNING within %s", name, timeout)
}
