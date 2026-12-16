package agent

import (
	"context"
	"fmt"
	"path/filepath"
	"time"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/capture"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/transport"
)

// ensureCaptureManager lazily creates the capture manager and its
// lifecycle loop (duration enforcement + retention sweeps).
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
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				mgr.Tick(now)
				mgr.Sweep(now)
			}
		}
	}()
	return mgr, nil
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
