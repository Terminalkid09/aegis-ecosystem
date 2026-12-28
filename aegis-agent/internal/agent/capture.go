package agent

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/capture"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/config"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/transport"
)

// ensureCaptureManager lazily creates the capture manager and its lifecycle
// loop (duration enforcement, retention sweeps and uploads of finished pcaps).
func (a *Agent) ensureCaptureManager(ctx context.Context) (*capture.Manager, error) {
	a.captureMu.Lock()
	defer a.captureMu.Unlock()
	if a.captureMgr != nil {
		return a.captureMgr, nil
	}
	base := a.cfg.AgentHome
	if base == "" {
		base = filepath.Dir(a.cfg.SpoolFile)
	}
	if base == "" || base == "." {
		base = "."
	}
	mgr, err := capture.NewManager(filepath.Join(base, "capture"))
	if err != nil {
		return nil, err
	}
	a.captureMgr = mgr
	go func() {
		ticker := time.NewTicker(time.Second)
		uploadTicker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		defer uploadTicker.Stop()
		nextTry := make(map[string]time.Time)
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				mgr.Tick(now)
				mgr.Sweep(now)
			case now := <-uploadTicker.C:
				for _, session := range mgr.PendingUpload() {
					if retryAt, ok := nextTry[session.ID]; ok && now.Before(retryAt) {
						continue
					}
					if err := a.uploadCaptureSession(ctx, session); err != nil {
						a.log.Warn("capture upload failed; retrying", "session", session.ID, "error", err)
						nextTry[session.ID] = now.Add(30 * time.Second)
						continue
					}
					delete(nextTry, session.ID)
					mgr.MarkUploaded(session.ID)
					a.log.Info("capture uploaded", "session", session.ID, "bytes", session.BytesWritten())
				}
			}
		}
	}()
	return mgr, nil
}

// captureUploadEndpoint derives the canonical capture upload URL from any
// configured Brain endpoint. The legacy config only carries HeartbeatURL or
// CommandsURL; both share the /api/v1 base.
func captureUploadEndpoint(cfg config.Config, sessionID string) string {
	id := strings.TrimSpace(sessionID)
	if id == "" {
		return ""
	}
	base := ""
	for _, raw := range []string{cfg.CommandsURL, cfg.GuardCommandsURL, cfg.HeartbeatURL} {
		u := strings.TrimRight(strings.TrimSpace(raw), "/")
		if u == "" {
			continue
		}
		for _, suffix := range []string{"/telemetry/commands", "/telemetry/heartbeat", "/heartbeat"} {
			if strings.HasSuffix(u, suffix) {
				base = strings.TrimSuffix(u, suffix)
				break
			}
		}
		if base != "" {
			break
		}
	}
	if base == "" {
		return ""
	}
	return base + "/capture/sessions/" + url.PathEscape(id) + "/upload"
}

func (a *Agent) uploadCaptureSession(ctx context.Context, session *capture.Session) error {
	if a.client == nil {
		return fmt.Errorf("capture upload client is not configured")
	}
	endpoint := captureUploadEndpoint(a.cfg, session.ID)
	if endpoint == "" {
		return fmt.Errorf("capture upload endpoint unavailable: no Brain API base configured")
	}
	path := session.Path()
	content, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read capture file: %w", err)
	}
	return a.client.UploadFile(ctx, endpoint, filepath.Base(path), content)
}

// handleCaptureCommand is the device half of WS-R R5. Caps are
// clamped at the device to the design maxima; attribution (actor +
// reason) is mandatory and enforced here as well as in the package.
func (a *Agent) handleCaptureCommand(ctx context.Context, command transport.Command) (string, error) {
	mgr, err := a.ensureCaptureManager(ctx)
	if err != nil {
		return "", err
	}
	switch command.Command {
	case "CAPTURE_START":
		cfg := capture.ClampConfig(capture.Config{
			Duration:   time.Duration(command.DurationSeconds) * time.Second,
			MaxBytes:   command.MaxBytes,
			MaxPackets: command.MaxPackets,
		})
		session, err := mgr.Start(command.SessionID, command.Iface, command.Actor, command.Reason, cfg)
		if err != nil {
			return "", err
		}
		if err := a.startCaptureTap(ctx, session); err != nil {
			session.Stop()
			return "", err
		}
		return fmt.Sprintf("session=%s state=running duration_s=%d max_bytes=%d max_packets=%d",
			session.ID, int(cfg.Duration/time.Second), cfg.MaxBytes, cfg.MaxPackets), nil
	case "CAPTURE_STOP":
		session, err := mgr.StopActive(command.SessionID)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("session=%s state=%s packets=%d bytes=%d cap_hit=%s file=%s",
			session.ID, session.State(), session.Packets(), session.BytesWritten(),
			session.CapHit(), filepath.Base(session.Path())), nil
	default:
		return "", fmt.Errorf("unsupported capture command %q", command.Command)
	}
}
