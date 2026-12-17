package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/guard/honeytoken"
)

// runCleanupDecoys is the uninstall hook: it reads the manifest written by the
// honeytoken manager, removes only files that still carry the canary marker,
// and removes their Windows Search policy exclusions.
func runCleanupDecoys() error {
	stateDir := strings.TrimSpace(flagHome)
	if stateDir == "" {
		stateDir = strings.TrimSpace(os.Getenv("AEGIS_IDENTITY_DIR"))
	}
	if stateDir == "" {
		stateDir = strings.TrimSpace(os.Getenv("AEGIS_AGENT_HOME"))
	}
	if stateDir == "" {
		home, err := os.UserHomeDir()
		if err != nil || strings.TrimSpace(home) == "" {
			return fmt.Errorf("no state directory: pass -home or set AEGIS_IDENTITY_DIR")
		}
		stateDir = home
	}
	results, err := honeytoken.CleanupInstalled(stateDir)
	if err != nil {
		return err
	}
	removed, missing, kept, failed := 0, 0, 0, 0
	for _, r := range results {
		fmt.Printf("decoy canary=%s path=%s state=%s%s\n", r.CanaryID, r.Path, r.State, errorSuffix(r.Error))
		switch r.State {
		case "removed":
			removed++
		case "missing":
			missing++
		case "kept":
			kept++
		default:
			failed++
		}
	}
	fmt.Printf("cleanup-decoys removed=%d missing=%d kept=%d failed=%d\n", removed, missing, kept, failed)
	if kept > 0 {
		fmt.Fprintln(os.Stderr, "warning: non-decoy files were kept; review decoy paths before deleting them")
	}
	return nil
}

func errorSuffix(msg string) string {
	if msg == "" {
		return ""
	}
	return " error=" + msg
}
