package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/agent"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/config"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/update"
)

func helperLog(identityDir, msg string) {
	line := time.Now().UTC().Format(time.RFC3339) + " update-helper: " + msg + "\n"
	path := filepath.Join(identityDir, "update-helper.log")
	if file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		_, _ = file.WriteString(line)
		_ = file.Close()
	}
}

// runUpdateHelper is the Windows helper started by SpawnHelper. It waits for
// the previous agent to exit, applies the staged journal, then starts the
// service. If the new service does not reach RUNNING, it rolls back and
// starts the previous version again.
func runUpdateHelper() error {
	cfg, err := config.Load(config.Options{
		Profile:    flagProfile,
		Mode:       flagMode,
		AgentHome:  flagHome,
		ConfigFile: flagConfig,
		Version:    buildVersion,
	})
	if err != nil {
		return fmt.Errorf("update helper configuration: %w", err)
	}
	secret, err := update.SecretFromDeviceKey(cfg.IdentityDir)
	if err != nil {
		return fmt.Errorf("update helper state key: %w", err)
	}
	pidPath := filepath.Join(cfg.AgentHome, "agent.pid")
	deadline := time.Now().Add(90 * time.Second)
	var lock *agent.PIDLock
	for {
		lock, err = agent.AcquirePID(pidPath)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			helperLog(cfg.IdentityDir, "previous agent did not exit: "+err.Error())
			return fmt.Errorf("update helper: previous agent did not exit: %w", err)
		}
		time.Sleep(250 * time.Millisecond)
	}
	_, applyErr := update.ApplyStaged(cfg.AgentHome, secret)
	lock.Release()

	serviceName := strings.TrimSpace(os.Getenv("AEGIS_SERVICE_NAME"))
	if serviceName == "" {
		serviceName = "AegisAgent"
	}
	serviceExists := update.ServiceExists(serviceName)
	if applyErr != nil {
		helperLog(cfg.IdentityDir, "apply failed: "+applyErr.Error())
		if serviceExists {
			_ = update.StartServiceAndWait(serviceName, 20*time.Second)
		}
		return applyErr
	}
	if !serviceExists {
		helperLog(cfg.IdentityDir, "files applied; service not found, operator start required")
		return nil
	}
	if startErr := update.StartServiceAndWait(serviceName, 20*time.Second); startErr != nil {
		reason := "updated agent service failed to start: " + startErr.Error()
		helperLog(cfg.IdentityDir, reason+"; rolling back")
		rollbackErr := update.RollbackApplied(cfg.AgentHome, secret, reason)
		restartErr := update.StartServiceAndWait(serviceName, 20*time.Second)
		if rollbackErr != nil {
			return fmt.Errorf("%s; rollback: %v; restart: %v", reason, rollbackErr, restartErr)
		}
		if restartErr != nil {
			return fmt.Errorf("%s; rolled back but previous service restart failed: %v", reason, restartErr)
		}
		return fmt.Errorf("%s; rolled back to previous version", reason)
	}
	helperLog(cfg.IdentityDir, "update applied and service started")
	return nil
}
