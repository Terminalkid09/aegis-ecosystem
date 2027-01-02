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

// ringConfigFromConfig maps operator settings to the bounded continuous pcap
// ring configuration. ClampRingConfig enforces the hard caps.
func ringConfigFromConfig(cfg config.Config) capture.RingConfig {
	return capture.RingConfig{
		Iface:           strings.TrimSpace(cfg.CaptureIface),
		SegmentDuration: cfg.CaptureSegmentDuration,
		SegmentBytes:    cfg.CaptureSegmentBytes,
		MaxBytes:        cfg.CaptureMaxBytes,
		KeepSegments:    cfg.CaptureKeepSegments,
	}
}

func continuousCaptureReason(err error) string {
	if err == nil {
		return ""
	}
	if strings.Contains(err.Error(), "storage watermark") {
		return "storage_guard"
	}
	return "init_error"
}

// startContinuousCapture starts the opt-in bounded pcap ring. Defaults stay
// off; failures are reported in the heartbeat as degraded, never hidden.
func (a *Agent) startContinuousCapture(ctx context.Context) {
	if !a.cfg.CaptureContinuous || a.captureRing.Load() != nil {
		return
	}
	base := a.cfg.AgentHome
	if base == "" || base == "." {
		base = filepath.Dir(a.cfg.SpoolFile)
	}
	if base == "" || base == "." {
		base = "."
	}
	ring, err := capture.NewRing(filepath.Join(base, "capture", "continuous"), ringConfigFromConfig(a.cfg))
	if err != nil {
		a.log.Warn("continuous capture unavailable", "error", err)
		a.setSensorField("capture_continuous", true)
		a.setSensorField("capture_continuous_state", capture.RingStateError)
		a.setSensorField("capture_continuous_reason", continuousCaptureReason(err))
		return
	}
	if err := a.startContinuousCaptureTap(ctx, ring); err != nil {
		ring.Fail("tap_unavailable")
		a.log.Warn("continuous capture tap unavailable", "error", err)
	}
	a.captureRing.Store(ring)
	a.setSensorField("capture_continuous", true)
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				ring.Stop("shutdown")
				return
			case now := <-ticker.C:
				ring.Tick(now)
			}
		}
	}()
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

// captureFailureDetail prefixes the session id so the Brain can attach a
// failed capture ACK to the matching session without an extra field.
func captureFailureDetail(command transport.Command, err error) string {
	detail := err.Error()
	if id := strings.TrimSpace(command.SessionID); id != "" && !strings.HasPrefix(detail, "session=") {
		detail = "session=" + id + " " + detail
	}
	return detail
}

// handleCaptureCommand is the device half of WS-R R5. Caps are
// clamped at the device to the design maxima; attribution (actor +
// reason) is mandatory and enforced here as well as in the package.
func (a *Agent) handleCaptureCommand(ctx context.Context, command transport.Command) (string, error) {
	switch command.Command {
	case "CAPTURE_START":
		mgr, err := a.ensureCaptureManager(ctx)
		if err != nil {
			return "", err
		}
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
		mgr, err := a.ensureCaptureManager(ctx)
		if err != nil {
			return "", err
		}
		session, err := mgr.StopActive(command.SessionID)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("session=%s state=%s packets=%d bytes=%d cap_hit=%s file=%s",
			session.ID, session.State(), session.Packets(), session.BytesWritten(),
			session.CapHit(), filepath.Base(session.Path())), nil
	case "CAPTURE_RING_UPLOAD":
		return a.handleCaptureRingUpload(ctx, command)
	default:
		return "", fmt.Errorf("unsupported capture command %q", command.Command)
	}
}

// handleCaptureRingUpload uploads the newest local ring segment to an existing
// capture session. It is on-demand only, bounded by max_bytes and leaves the
// local ring file untouched for local forensic review.
func (a *Agent) handleCaptureRingUpload(ctx context.Context, command transport.Command) (string, error) {
	sessionID := strings.TrimSpace(command.SessionID)
	if sessionID == "" {
		return "", fmt.Errorf("ring upload requires session_id")
	}
	if strings.TrimSpace(command.Actor) == "" {
		return "", fmt.Errorf("ring upload requires actor")
	}
	if len(strings.TrimSpace(command.Reason)) < 8 {
		return "", fmt.Errorf("ring upload requires reason (min 8 characters)")
	}
	if command.MaxBytes <= 0 {
		return "", fmt.Errorf("ring upload requires a positive max_bytes")
	}
	ring := a.captureRing.Load()
	if ring == nil {
		return "", fmt.Errorf("continuous capture ring is not enabled")
	}
	stats := ring.Stats()
	if stats.State != capture.RingStateRunning {
		return "", fmt.Errorf("continuous capture ring is %s: %s", stats.State, stats.Reason)
	}
	maxBytes := int64(command.MaxBytes)
	if maxBytes > capture.MaxBytes {
		maxBytes = capture.MaxBytes
	}
	segment, content, err := ring.ReadLatestSegment(maxBytes)
	if err != nil {
		return "", err
	}
	if a.client == nil {
		return "", fmt.Errorf("capture upload client is not configured")
	}
	endpoint := captureUploadEndpoint(a.cfg, sessionID)
	if endpoint == "" {
		return "", fmt.Errorf("capture upload endpoint unavailable: no Brain API base configured")
	}
	if err := a.client.UploadFile(ctx, endpoint, segment.Name, content); err != nil {
		return "", fmt.Errorf("upload ring segment %s: %w", segment.Name, err)
	}
	return fmt.Sprintf("session=%s source=ring segment=%s bytes=%d uploaded=true",
		sessionID, segment.Name, segment.Bytes), nil
}
