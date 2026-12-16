package agent

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/config"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/event"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/guard/honeytoken"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/transport"
)

func decoyFilesFromCommand(command transport.Command) []honeytoken.File {
	files := make([]honeytoken.File, 0, len(command.Decoys))
	for _, d := range command.Decoys {
		files = append(files, honeytoken.File{
			CanaryID: d.CanaryID,
			Path:     d.Path,
			Kind:     d.Kind,
			Content:  d.Content,
			SHA256:   d.SHA256,
		})
	}
	return files
}

func (a *Agent) handleDecoyCommand(command transport.Command) (string, error) {
	if a.guardHoneytoken == nil {
		return "", fmt.Errorf("honeytoken runtime not initialized")
	}
	files := decoyFilesFromCommand(command)
	if len(files) == 0 && command.Command != "DECOY_INVENTORY" {
		return "", fmt.Errorf("DECOY command has no decoys")
	}
	detail := map[string]any{"mechanism": a.guardHoneytoken.Mechanism()}
	var failures []string
	switch command.Command {
	case "DECOY_INSTALL":
		results := a.guardHoneytoken.Install(files)
		for _, r := range results {
			if r.Error != "" {
				failures = append(failures, fmt.Sprintf("%s: %s", r.CanaryID, r.Error))
			}
		}
		detail["installed"] = results
	case "DECOY_REMOVE":
		results := a.guardHoneytoken.Remove(files)
		for _, r := range results {
			if r.Error != "" {
				failures = append(failures, fmt.Sprintf("%s: %s", r.CanaryID, r.Error))
			}
		}
		detail["removed"] = results
	case "DECOY_INVENTORY":
		results := a.guardHoneytoken.Inventory(files)
		detail["inventory"] = results
	default:
		return "", fmt.Errorf("unsupported honeytoken command: %s", command.Command)
	}
	raw, err := json.Marshal(detail)
	if err != nil {
		return "", fmt.Errorf("encode honeytoken ack: %w", err)
	}
	if len(failures) > 0 {
		return string(raw), fmt.Errorf("honeytoken command failed for %d file(s): %s", len(failures), failures[0])
	}
	return string(raw), nil
}

// handleDecoyAccess turns a detector hit into a DECOY_ACCESS event (C9).
// It only observes; the decoy file is never modified by a hit.
func (a *Agent) handleDecoyAccess(access honeytoken.AccessEvent) {
	ev := event.Event{
		AgentID:         a.client.AgentID,
		Timestamp:       time.Now().UTC(),
		EventType:       "DECOY_ACCESS",
		Hostname:        a.cfg.DeviceName,
		OS:              config.OSName(),
		AgentVersion:    a.cfg.Version,
		SchemaVersion:   event.SchemaVersion,
		CanaryID:        access.CanaryID,
		DecoyPath:       access.DecoyPath,
		AccessMechanism: access.AccessMechanism,
		AccessProcess:   access.AccessProcess,
	}
	if id, err := event.NewID(); err == nil {
		ev.EventID = id
	}
	a.emitGuardEvent(ev)
}
