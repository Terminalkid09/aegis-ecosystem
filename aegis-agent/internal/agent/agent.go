package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/capture"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/config"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/event"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/flow"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/guard/actions"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/guard/budget"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/guard/etw"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/guard/fim"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/guard/honeytoken"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/guard/monitor"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/guard/outbox"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/guard/spool"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/guard/yara"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/identity"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/kernel"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/networkscan"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/telemetry"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/transport"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/update"
)

var commandPollInterval = 5 * time.Second

type Agent struct {
	cfg           config.Config
	store         *identity.Store
	secretStore   *identity.SecretStore
	client        *transport.Client
	collector     telemetry.Collector
	log           *slog.Logger
	sensorMu      sync.RWMutex
	sensorSummary map[string]any
	streamsReady  bool
	auditMu       sync.Mutex
	auditStarted  bool

	guardOutbox     *outbox.Outbox
	guardActions    *actions.Executor
	guardFIM        *fim.Monitor
	guardHoneytoken *honeytoken.Manager
	guardMonitor    *monitor.Monitor
	guardETW        *etw.Supervisor
	guardCaps       map[string]any
	// guardBudget is the S6 per-host volume ceiling. It is created in New before
	// any collector starts and shared by every event source (guard, eBPF,
	// auditd, module diff and NETWORK_FLOW).
	guardBudget *budget.Limiter

	// WS-R flow producer: one table fed by the platform source,
	// emitting NETWORK_FLOW records through flowCh to a sender loop.
	// flowMu protects the startup assignment of flowTable/flowCh against
	// guard collector goroutines that already call emitGuardEvent.
	flowMu          sync.RWMutex
	flowTable       *flow.Table
	flowCh          chan flow.Record
	flowDropped     atomic.Int64
	flowETWConsumer atomic.Pointer[flow.ETWLineConsumer]
	flowDNSState    flow.ResolverLogState
	captureMu       sync.Mutex
	captureMgr      *capture.Manager
	captureRing     atomic.Pointer[capture.Ring]

	updateBoot    update.BootResult
	updateHealthy bool
	restartMu     sync.Mutex
	restartCh     chan struct{}
	restartOnce   sync.Once

	// delivery tracks the last heartbeat/telemetry outcome so a Brain outage
	// is visible in the next heartbeat's capabilities instead of only in a
	// local log line. Errors are sanitized and bounded before exposure.
	deliveryMu          sync.Mutex
	heartbeatFailures   int64
	lastHeartbeatError  string
	lastHeartbeatOKUnix int64
	telemetryFailures   int64
	lastTelemetryError  string
	lastTelemetryOKUnix int64
}

func New(cfg config.Config, store *identity.Store, client *transport.Client, collector telemetry.Collector, logger *slog.Logger) *Agent {
	if logger == nil {
		logger = slog.Default()
	}
	return &Agent{
		cfg: cfg, store: store, client: client, collector: collector, log: logger,
		secretStore: identity.NewSecretStore(cfg.SecretFile),
		guardBudget: budget.New(budget.DefaultEventsPerMinute, budget.DefaultBytesPerMinute),
		restartCh:   make(chan struct{}),
	}
}

// EnsureIdentity applies a staged signed repoint (if any) and then loads
// token.json or enrolls the host for the first time. The record type is
// always the unified one: one binary, one identity.
func (a *Agent) EnsureIdentity(ctx context.Context) error {
	pending, err := a.preparePendingRepoint()
	if err != nil {
		return err
	}
	if pending == nil {
		return a.ensureIdentity(ctx)
	}
	if err := a.ensureIdentity(ctx); err != nil {
		if rbErr := pending.Rollback(a); rbErr != nil {
			return fmt.Errorf("repoint failed (%v); restore failed: %w", err, rbErr)
		}
		return fmt.Errorf("repoint: enrollment on new Brain failed; old identity restored: %w", err)
	}
	if err := a.rotateSpoolKey(pending.oldSecret, a.client.Token); err != nil {
		if rbErr := pending.Rollback(a); rbErr != nil {
			return fmt.Errorf("repoint: spool key rotation failed (%v); restore failed: %w", err, rbErr)
		}
		return fmt.Errorf("repoint: spool key rotation failed; old identity restored: %w", err)
	}
	if err := pending.Commit(a); err != nil {
		// The spool now uses the new key; restore the old key before rolling
		// back the identity so the restored host can still decrypt its queue.
		if keyErr := a.rotateSpoolKey(a.client.Token, pending.oldSecret); keyErr != nil {
			return fmt.Errorf("repoint commit failed (%v); spool key rollback failed: %w", err, keyErr)
		}
		if rbErr := pending.Rollback(a); rbErr != nil {
			return fmt.Errorf("repoint commit failed (%v); restore failed: %w", err, rbErr)
		}
		return fmt.Errorf("repoint commit failed; old identity restored: %w", err)
	}
	return nil
}

func (a *Agent) ensureIdentity(ctx context.Context) error {
	// Il profilo sensor/router usava la vecchia /api/v1/register, rimossa
	// nella 5.0 (Wave 1/L3): su un host nuovo l'enrollment rispondeva 404 e
	// l'agente non partiva. Tutti i profili passano ora dalla stessa
	// /enroll/enroll moderna e mantengono una sola identita'.
	if a.cfg.Profile == config.ProfileEndpoint || a.cfg.Profile == config.ProfileUnified {
		return a.ensureGuardIdentity(ctx)
	}
	if a.cfg.Profile == config.ProfileSensor || a.cfg.Profile == config.ProfileRouter {
		return a.ensureSensorIdentity(ctx)
	}
	token, err := a.store.Load()
	if err == nil {
		if a.cfg.RegisterURL != "" {
			if err := identity.CheckServerPin(token.ServerURL, a.cfg.RegisterURL); err != nil {
				return err
			}
		}
		a.client.SetCredentials(token.Token, token.DeviceID, a.client.ClientCert)
		if err := a.ensureDeviceIdentity(ctx); err != nil {
			a.log.Warn("device identity unavailable", "error", err)
		}
		a.log.Info("identità caricata", "device_id", token.DeviceID)
		return nil
	}
	if !errors.Is(err, identity.ErrNotFound) {
		return err
	}
	if a.cfg.RegisterURL == "" {
		return fmt.Errorf("register URL is not configured")
	}
	enrollToken, err := a.cfg.ReadEnrollToken()
	if err != nil {
		return err
	}
	systemInfo := telemetry.SystemInfo()
	resp, err := a.client.Register(ctx, a.cfg.RegisterURL, transport.RegisterRequest{
		Hostname:  a.cfg.DeviceName,
		OS:        config.OSName(),
		AgentType: a.cfg.AgentType(),
		EnrollKey: enrollToken,
		MachineID: identity.MachineID(),
		OSVersion: mapString(systemInfo["os_version"]),
		CPUModel:  mapString(systemInfo["cpu_model"]),
		TotalRAM:  mapInt64(systemInfo["total_ram"]),
		MAC:       telemetry.LocalMAC(),
	})
	if err != nil {
		return fmt.Errorf("enrollment: %w", err)
	}
	token = identity.Token{
		Token:     resp.DeviceToken,
		DeviceID:  resp.DeviceID,
		ServerURL: a.cfg.RegisterURL,
	}
	if err := a.store.Save(token); err != nil {
		return fmt.Errorf("salvataggio identità: %w", err)
	}
	a.client.SetCredentials(token.Token, token.DeviceID, a.client.ClientCert)
	if err := a.ensureDeviceIdentity(ctx); err != nil {
		a.log.Warn("CSR/mTLS not completed", "error", err)
	}
	a.log.Info("enrollment completato", "device_id", token.DeviceID, "status", resp.Status)
	return nil
}

// ensureSensorIdentity enrolls a sensor/router host through the modern
// /enroll/enroll endpoint. It stores the agent secret in the same token file
// the rest of the sensor path already uses, so one binary keeps one identity
// without requiring the legacy secret.json.
func (a *Agent) ensureSensorIdentity(ctx context.Context) error {
	token, err := a.store.Load()
	if err == nil {
		if a.cfg.GuardEnrollURL != "" {
			if err := identity.CheckServerPinBase(token.ServerURL, a.cfg.GuardEnrollURL); err != nil {
				return err
			}
		}
		a.client.SetCredentials(token.Token, token.DeviceID, a.client.ClientCert)
		if err := a.ensureDeviceIdentity(ctx); err != nil {
			a.log.Warn("device identity unavailable", "error", err)
		}
		a.log.Info("identità caricata", "device_id", token.DeviceID)
		return nil
	}
	if !errors.Is(err, identity.ErrNotFound) {
		return err
	}
	if a.cfg.GuardEnrollURL == "" {
		return fmt.Errorf("enrollment URL is not configured")
	}
	enrollToken, err := a.cfg.ReadEnrollToken()
	if err != nil {
		return err
	}
	resp, err := a.client.EnrollGuard(ctx, a.cfg.GuardEnrollURL, transport.EnrollGuardRequest{
		Hostname:  a.cfg.DeviceName,
		OS:        config.OSName(),
		AgentType: a.cfg.AgentType(),
		MachineID: identity.MachineID(),
		EnrollKey: enrollToken,
	})
	if err != nil {
		return fmt.Errorf("enrollment: %w", err)
	}
	token = identity.Token{
		Token:     resp.AgentSecret,
		DeviceID:  resp.AgentID,
		ServerURL: strings.TrimSuffix(a.cfg.GuardEnrollURL, "/enroll/enroll"),
	}
	if err := a.store.Save(token); err != nil {
		return fmt.Errorf("salvataggio identità: %w", err)
	}
	a.client.SetCredentials(token.Token, token.DeviceID, a.client.ClientCert)
	if err := a.ensureDeviceIdentity(ctx); err != nil {
		a.log.Warn("CSR/mTLS not completed", "error", err)
	}
	a.log.Info("enrollment completato", "device_id", token.DeviceID, "status", "enrolled")
	return nil
}

func (a *Agent) ensureGuardIdentity(ctx context.Context) error {
	if err := a.cfg.ResolveGuardSecret(); err != nil {
		return err
	}
	secret, err := a.secretStore.Load()
	if err == nil {
		if a.cfg.GuardEnrollURL != "" {
			if err := identity.CheckServerPinBase(secret.ServerURL, a.cfg.GuardEnrollURL); err != nil {
				return err
			}
		}
		a.client.SetCredentials(secret.AgentSecret, secret.AgentID, a.client.ClientCert)
		if err := a.ensureDeviceIdentity(ctx); err != nil {
			a.log.Warn("Guard device identity unavailable", "error", err)
		}
		a.log.Info("identità Guard caricata", "agent_id", secret.AgentID)
		return nil
	}
	if !errors.Is(err, identity.ErrNotFound) {
		return err
	}
	if a.cfg.GuardEnrollURL == "" {
		return fmt.Errorf("Guard enrollment URL is not configured")
	}
	enrollToken, err := a.cfg.ReadEnrollToken()
	if err != nil {
		return err
	}
	resp, err := a.client.EnrollGuard(ctx, a.cfg.GuardEnrollURL, transport.EnrollGuardRequest{
		Hostname:  a.cfg.DeviceName,
		OS:        config.OSName(),
		AgentType: a.cfg.AgentType(),
		MachineID: identity.MachineID(),
		EnrollKey: enrollToken,
	})
	if err != nil {
		return fmt.Errorf("enrollment Guard: %w", err)
	}
	secret = identity.Secret{
		AgentID:     resp.AgentID,
		AgentSecret: resp.AgentSecret,
		ServerURL:   strings.TrimSuffix(a.cfg.GuardEnrollURL, "/enroll/enroll"),
	}
	if err := a.secretStore.Save(secret); err != nil {
		return fmt.Errorf("salvataggio segreto Guard: %w", err)
	}
	a.client.SetCredentials(secret.AgentSecret, secret.AgentID, a.client.ClientCert)
	if err := a.ensureDeviceIdentity(ctx); err != nil {
		a.log.Warn("Guard CSR/mTLS not completed", "error", err)
	}
	a.log.Info("enrollment Guard completato", "agent_id", secret.AgentID)
	return nil
}

func (a *Agent) ensureDeviceIdentity(ctx context.Context) error {
	_, cert, err := identity.LoadDeviceIdentity(a.cfg.IdentityDir)
	if err == nil && !identity.NeedsRenewal(cert, time.Now().UTC()) {
		return a.installDeviceCert(cert)
	}
	if err != nil && !errors.Is(err, identity.ErrNoDeviceIdentity) {
		return err
	}
	if a.cfg.CSRURL == "" {
		return fmt.Errorf("CSR URL is not configured")
	}
	keyPEM, csrPEM, err := identity.BuildCSR(a.client.AgentID)
	if err != nil {
		return err
	}
	var response struct {
		CertificatePEM string `json:"certificate_pem"`
	}
	if err := a.client.PostJSON(ctx, a.cfg.CSRURL, map[string]string{"csr_pem": string(csrPEM)}, &response); err != nil {
		return fmt.Errorf("richiesta certificato: %w", err)
	}
	if strings.TrimSpace(response.CertificatePEM) == "" {
		return fmt.Errorf("CSR response without certificate_pem")
	}
	if _, _, err := identity.SaveDeviceIdentity(a.cfg.IdentityDir, keyPEM, []byte(response.CertificatePEM)); err != nil {
		return err
	}
	if err := a.installDeviceCert([]byte(response.CertificatePEM)); err != nil {
		return err
	}
	a.log.Info("identità device rinnovata", "dir", a.cfg.IdentityDir)
	return nil
}

func (a *Agent) installDeviceCert(certPEM []byte) error {
	fingerprint, err := identity.CertFingerprint(certPEM)
	if err != nil {
		return err
	}
	a.client.ClientCert = fingerprint
	return nil
}

func (a *Agent) RunOnce(ctx context.Context) error {
	if a.client.AgentID == "" || a.client.Token == "" {
		return fmt.Errorf("identity not initialized")
	}
	if a.cfg.Profile == config.ProfileEndpoint || a.cfg.Profile == config.ProfileUnified {
		a.bootstrapSensors(ctx)
	}
	return errors.Join(a.deliverHeartbeat(ctx), a.deliverTelemetry(ctx))
}

// deliverHeartbeat sends one heartbeat and records the outcome for the
// capabilities payload. A success confirms a pending update health check,
// matching the pre-existing restart contract.
func (a *Agent) deliverHeartbeat(ctx context.Context) error {
	err := a.sendHeartbeat(ctx)
	a.noteHeartbeat(err)
	if err == nil {
		a.confirmUpdateHealth(ctx)
	}
	return err
}

// deliverTelemetry collects and enqueues one telemetry snapshot and records
// the outcome. Delivery retries and spool counters stay in the outbox.
func (a *Agent) deliverTelemetry(ctx context.Context) error {
	err := a.sendTelemetry(ctx)
	a.noteTelemetry(err)
	return err
}

func positiveInterval(value, fallback time.Duration) time.Duration {
	if value > 0 {
		return value
	}
	return fallback
}

// runLoop executes fn immediately when requested and then on interval until
// the context ends. Each loop is independent so a slow or unreachable Brain
// cannot stall command polling or telemetry behind heartbeat retries.
func (a *Agent) runLoop(ctx context.Context, wg *sync.WaitGroup, interval time.Duration, immediate bool,
	warn string, restartOnUpdate bool, fn func(context.Context) error) {
	wg.Add(1)
	go func() {
		defer wg.Done()
		run := func() bool {
			if err := fn(ctx); err != nil {
				if errors.Is(err, update.ErrRestartRequired) {
					if restartOnUpdate {
						a.log.Info("restart required after update")
						a.requestRestart()
						return false
					}
				}
				a.log.Warn(warn, "error", err)
			}
			return true
		}
		if immediate && !run() {
			return
		}
		ticker := time.NewTicker(positiveInterval(interval, time.Second))
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if !run() {
					return
				}
			}
		}
	}()
}

func (a *Agent) Run(ctx context.Context) error {
	if err := a.EnsureIdentity(ctx); err != nil {
		return err
	}
	a.bootstrapSensors(ctx)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	a.runLoop(runCtx, &wg, a.cfg.HeartbeatInterval, true, "heartbeat fallito", false,
		func(ctx context.Context) error { return a.deliverHeartbeat(ctx) })
	a.runLoop(runCtx, &wg, a.cfg.TelemetryInterval, true, "telemetria fallita", false,
		func(ctx context.Context) error { return a.deliverTelemetry(ctx) })
	a.runLoop(runCtx, &wg, commandPollInterval, false, "poll comandi fallito", true,
		func(ctx context.Context) error { return a.PollCommands(ctx) })
	select {
	case <-runCtx.Done():
	case <-a.restartSignal():
		a.log.Info("restart required after update")
	}
	cancel()
	wg.Wait()
	return nil
}

// sanitizeAgentText keeps an error summary single-line, bounded and free of
// the agent token. It is used for fields that leave the host or are stored
// in the Brain capabilities map.
func sanitizeAgentText(text string, secrets ...string) string {
	for _, secret := range secrets {
		if len(secret) >= 8 {
			text = strings.ReplaceAll(text, secret, "[redacted]")
		}
	}
	var b strings.Builder
	b.Grow(len(text))
	space := false
	for _, r := range text {
		if r == '\n' || r == '\r' || r == '\t' || unicode.IsControl(r) || unicode.IsSpace(r) {
			if !space && b.Len() > 0 {
				b.WriteByte(' ')
				space = true
			}
			continue
		}
		b.WriteRune(r)
		space = false
	}
	out := strings.TrimSpace(b.String())
	const maxRunes = 240
	if utf8.RuneCountInString(out) > maxRunes {
		runes := []rune(out)
		out = strings.TrimSpace(string(runes[:maxRunes])) + "..."
	}
	return out
}

func (a *Agent) clientSecret() string {
	if a.client == nil {
		return ""
	}
	return a.client.Token
}

func (a *Agent) noteHeartbeat(err error) {
	now := time.Now().UTC().Unix()
	a.deliveryMu.Lock()
	defer a.deliveryMu.Unlock()
	if err != nil {
		a.heartbeatFailures++
		a.lastHeartbeatError = sanitizeAgentText(err.Error(), a.clientSecret())
		return
	}
	a.lastHeartbeatOKUnix = now
	a.lastHeartbeatError = ""
}

func (a *Agent) noteTelemetry(err error) {
	now := time.Now().UTC().Unix()
	a.deliveryMu.Lock()
	defer a.deliveryMu.Unlock()
	if err != nil {
		a.telemetryFailures++
		a.lastTelemetryError = sanitizeAgentText(err.Error(), a.clientSecret())
		return
	}
	a.lastTelemetryOKUnix = now
	a.lastTelemetryError = ""
}

// deliveryFields returns a copy of the delivery health for capabilities and
// sensor state. It never includes credentials or payload bodies.
func (a *Agent) deliveryFields() map[string]any {
	a.deliveryMu.Lock()
	defer a.deliveryMu.Unlock()
	return map[string]any{
		"heartbeat_failures":     a.heartbeatFailures,
		"last_heartbeat_error":   a.lastHeartbeatError,
		"last_heartbeat_ok_unix": a.lastHeartbeatOKUnix,
		"telemetry_failures":     a.telemetryFailures,
		"last_telemetry_error":   a.lastTelemetryError,
		"last_telemetry_ok_unix": a.lastTelemetryOKUnix,
	}
}

func (a *Agent) bootstrapSensors(ctx context.Context) {
	if a.streamsReady {
		return
	}
	a.streamsReady = true
	// A unified agent in "sensor" mode must not start the endpoint monitor,
	// FIM, actions or ETW. The reverse is true for "endpoint" mode: no host
	// telemetry stream and no network scan command.
	if a.cfg.EndpointEnabled() {
		a.bootstrapGuard(ctx)
	}
	if a.cfg.SensorEnabled() {
		a.bootstrapSensorStreams(ctx)
	}
}

func (a *Agent) sensorSnapshot() map[string]any {
	a.sensorMu.RLock()
	summary := a.sensorSummary
	if summary == nil && a.guardETW == nil && a.guardFIM == nil {
		a.sensorMu.RUnlock()
		return nil
	}
	out := make(map[string]any, len(summary)+4)
	for key, value := range summary {
		out[key] = value
	}
	a.sensorMu.RUnlock()
	if a.guardETW != nil {
		out["etw_start_failures"] = a.guardETW.StartFailures()
	}
	if a.guardFIM != nil {
		// Counts only: LastError can contain local paths and stays out of the
		// heartbeat wire payload.
		out["fim"] = a.guardFIM.Available()
		out["fim_watcher_errors"] = a.guardFIM.Errors()
	}
	return out
}

func (a *Agent) setSensorSummary(summary map[string]any) {
	a.sensorMu.Lock()
	a.sensorSummary = summary
	a.sensorMu.Unlock()
}

// setSensorField updates one summary key without replacing fields written
// concurrently by another sensor goroutine (for example a collector failure).
func (a *Agent) setSensorField(key string, value any) {
	a.sensorMu.Lock()
	if a.sensorSummary == nil {
		a.sensorSummary = map[string]any{}
	}
	a.sensorSummary[key] = value
	a.sensorMu.Unlock()
}

func (a *Agent) flowTableRef() *flow.Table {
	a.flowMu.RLock()
	defer a.flowMu.RUnlock()
	return a.flowTable
}

// declareSensorFailure is the S3 failure path: one warning, one counter
// increment and an honest sensor_mode. A collector that died must never keep
// the host looking like a healthy eBPF/ETW sensor with zero events.
func (a *Agent) declareSensorFailure(sensor string, err error) {
	detail := sanitizeAgentText(fmt.Sprintf("%s: %v", sensor, err), a.clientSecret())
	a.sensorMu.Lock()
	if a.sensorSummary == nil {
		a.sensorSummary = map[string]any{}
	}
	failures, _ := a.sensorSummary["sensor_start_failures"].(int)
	a.sensorSummary["sensor_start_failures"] = failures + 1
	a.sensorSummary["last_error"] = detail
	a.sensorSummary["mode"] = kernel.SensorFallback
	if sensor == "ebpf" {
		a.sensorSummary["ebpf"] = false
	}
	a.sensorMu.Unlock()
	a.log.Warn("sensor unavailable; declaring fallback",
		"sensor", sensor, "sensor_mode", kernel.SensorFallback, "error", err)
}

func (a *Agent) bootstrapSensorStreams(ctx context.Context) {
	// S6 + G6: the budget and the spool-backed outbox exist before any sensor
	// goroutine starts, including the sensor-only profile. A collector cannot
	// emit a single event outside the limiter or the shared delivery path.
	a.ensureGuardBudget()
	if a.guardOutbox == nil {
		a.initGuardOutbox(ctx)
	}
	probe := kernel.Probe()
	auditPath := strings.TrimSpace(a.cfg.AuditLog)
	if auditPath == "" {
		auditPath = kernel.AuditdAvailable()
	}
	ebpfActive := runtime.GOOS == "linux" && a.cfg.EBPFEnabled && a.cfg.EBPFCollector != "" && probe["profile"] != kernel.Absent
	auditActive := runtime.GOOS == "linux" && a.cfg.AuditdEnabled && auditPath != "" && !ebpfActive
	etwActive := runtime.GOOS == "windows" && a.guardETW != nil && a.guardETW.Running()
	mode := kernel.SensorMode(config.OSName(), ebpfActive, auditActive, etwActive)

	summary := a.sensorSnapshot()
	if summary == nil {
		summary = map[string]any{}
	}
	summary["mode"] = mode
	summary["kernel_profile"] = probe["profile"]
	summary["kernel_reason"] = probe["reason"]
	summary["auditd"] = auditActive
	summary["ebpf"] = ebpfActive
	if runtime.GOOS == "linux" {
		for key, value := range kernel.EvidenceSummary() {
			summary[key] = value
		}
	}
	a.setSensorSummary(summary)

	if ebpfActive {
		go a.streamEBPF(ctx)
	}
	if auditActive {
		a.startAuditd(ctx, auditPath, false)
	}
	// S3: /proc/modules is cheap, and a module load is a kernel trust-boundary
	// change. Polling it is the honest way to see a change on a host where the
	// eBPF object does not trace module loads.
	if runtime.GOOS == "linux" {
		go a.pollKernelModules(ctx)
	}
	// WS-R: the single NETWORK_FLOW producer. Started last so the
	// sensor summary it annotates (flow_sensor) already exists.
	a.startFlowProducer(ctx)
	// Optional bounded continuous pcap ring (disabled by default; local
	// forensic artifact, no automatic upload).
	a.startContinuousCapture(ctx)
}

const kernelModulePollInterval = 30 * time.Second

func (a *Agent) pollKernelModules(ctx context.Context) {
	previous, err := kernel.ReadModuleSnapshot("/proc/modules")
	initialized := err == nil
	if err != nil {
		a.log.Warn("lettura /proc/modules fallita; il diff moduli partira' al prossimo giro", "error", err)
	}
	ticker := time.NewTicker(kernelModulePollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		current, err := kernel.ReadModuleSnapshot("/proc/modules")
		if err != nil {
			a.log.Warn("lettura /proc/modules fallita", "error", err)
			continue
		}
		if !initialized {
			// The first successful read is the baseline. Emitting every
			// module as "added" because the first read failed would be noise,
			// not telemetry.
			previous = current
			initialized = true
			continue
		}
		changes := kernel.DiffModules(previous, current)
		previous = current
		if len(changes) == 0 {
			continue
		}
		a.emitKernelModuleChanges(changes, len(current))
	}
}

func (a *Agent) emitKernelModuleChanges(changes []kernel.ModuleChange, count int) {
	now := time.Now().UTC()
	for _, change := range changes {
		ev := event.Event{
			AgentID:        a.client.AgentID,
			Timestamp:      now,
			EventType:      event.EventTypeKernelModuleChange,
			Hostname:       a.cfg.DeviceName,
			OS:             config.OSName(),
			AgentVersion:   a.cfg.Version,
			SchemaVersion:  event.SchemaVersion,
			ModuleName:     change.Name,
			ModuleAction:   change.Action,
			ModuleLoadPath: change.LoadPath,
			ModuleCount:    count,
			Provenance:     "proc-modules",
		}
		if id, err := event.NewID(); err == nil {
			ev.EventID = id
		}
		a.emitSensorEvent(ev)
	}
}

func (a *Agent) PollCommands(ctx context.Context) error {
	commandEndpoint := a.cfg.CommandsURL
	if a.cfg.Profile == config.ProfileEndpoint || a.cfg.Profile == config.ProfileUnified {
		commandEndpoint = a.cfg.GuardCommandsURL
	}
	commands, err := a.client.CommandsBatch(ctx, commandEndpoint, a.client.AgentID)
	if err != nil {
		commands, err = a.client.Commands(ctx, commandEndpoint, a.client.AgentID)
		if err != nil {
			return err
		}
	}
	for _, command := range commands {
		if err := a.execute(ctx, command); err != nil {
			a.log.Warn("comando fallito", "command", command.Command, "error", err)
			if errors.Is(err, update.ErrRestartRequired) {
				return err
			}
		}
	}
	return nil
}

func (a *Agent) execute(ctx context.Context, command transport.Command) error {
	if a.cfg.EndpointEnabled() {
		return a.executeGuard(ctx, command)
	}
	switch command.Command {
	case "GET_TELEMETRY":
		if err := a.sendTelemetry(ctx); err != nil {
			_ = a.ack(ctx, command.Command, "failed", err.Error(), command.DeliveryID)
			return err
		}
		return a.ack(ctx, command.Command, "ok", "", command.DeliveryID)
	case "POLICY_APPLY", "POLICY_ROLLBACK", "POLICY_STATE":
		detail, err := a.handlePolicyCommand(ctx, command)
		if err != nil {
			_ = a.ack(ctx, command.Command, "failed", policyFailureDetail(command, err.Error()), command.DeliveryID)
			return err
		}
		return a.ack(ctx, command.Command, "ok", detail, command.DeliveryID)
	case "CAPTURE_START", "CAPTURE_STOP", "CAPTURE_RING_UPLOAD":
		detail, err := a.handleCaptureCommand(ctx, command)
		if err != nil {
			_ = a.ack(ctx, command.Command, "failed", captureFailureDetail(command, err), command.DeliveryID)
			return err
		}
		return a.ack(ctx, command.Command, "ok", detail, command.DeliveryID)
	case "NETWORK_SCAN":
		go a.runNetworkScan(context.Background(), command)
		return a.ack(ctx, command.Command, "ok", "scan started", command.DeliveryID)
	case "UPDATE_AGENT":
		if err := a.handleUpdate(ctx, command); err != nil {
			if errors.Is(err, update.ErrRestartRequired) {
				_ = a.ack(ctx, command.Command, "restarting", "update applied; restarting into new version", command.DeliveryID)
				a.requestRestart()
				return err
			}
			_ = a.ack(ctx, command.Command, "failed", err.Error(), command.DeliveryID)
			return err
		}
		return a.ack(ctx, command.Command, "ok", "update applied", command.DeliveryID)
	case "REPOINT_BRAIN":
		if err := a.handleRepoint(command); err != nil {
			_ = a.ack(ctx, command.Command, "failed", err.Error(), command.DeliveryID)
			return err
		}
		return a.ack(ctx, command.Command, "ok", "repoint staged; restart required", command.DeliveryID)
	case "DECOY_INSTALL", "DECOY_REMOVE", "DECOY_INVENTORY":
		detail, err := a.handleDecoyCommand(command)
		if err != nil {
			if detail == "" {
				detail = err.Error()
			}
			_ = a.ack(ctx, command.Command, "failed", detail, command.DeliveryID)
			return err
		}
		return a.ack(ctx, command.Command, "ok", detail, command.DeliveryID)
	default:
		detail := "unsupported command"
		if err := a.ack(ctx, command.Command, "failed", detail, command.DeliveryID); err != nil {
			return err
		}
		return fmt.Errorf("%s: %s", command.Command, detail)
	}
}

func (a *Agent) runNetworkScan(ctx context.Context, command transport.Command) {
	cidr := strings.TrimSpace(command.CIDR)
	if cidr == "" {
		cidr = "192.168.1.0/24"
	}
	timeout := time.Duration(command.ProbeTimeout * float64(time.Second))
	if timeout == 0 {
		timeout = 100 * time.Millisecond
	}
	hosts, err := networkscan.New().ScanResult(ctx, cidr, command.Ports, timeout)
	if err != nil {
		a.log.Warn("network scan fallito", "cidr", cidr, "error", err)
		return
	}
	payload, err := networkscan.BuildPayload(cidr, hosts, networkscan.MaxPayloadBytes)
	if err != nil {
		a.log.Warn("payload scan non costruibile", "cidr", cidr, "error", err)
		return
	}
	if err := a.client.PostJSON(ctx, a.cfg.ScanResultURL, payload, nil); err != nil {
		a.log.Warn("invio scan fallito, provo fallback update", "error", err)
		fallback := map[string]any{"device_id": a.client.AgentID, "scan_result": payload}
		if fallbackErr := a.client.PostJSON(ctx, a.cfg.UpdateURL, fallback, nil); fallbackErr != nil {
			a.log.Warn("fallback scan fallito", "error", fallbackErr)
			return
		}
	}
	a.log.Info("network scan completato", "cidr", cidr, "hosts", len(hosts.Hosts),
		"hosts_total", hosts.HostsTotal, "truncated", payload["truncated"])
}

func (a *Agent) ack(ctx context.Context, command, status, details string, deliveryID ...string) error {
	return a.ackWithAlert(ctx, command, status, details, nil, deliveryID...)
}

func (a *Agent) ackWithAlert(ctx context.Context, command, status, details string, alertID *int64, deliveryID ...string) error {
	ack := transport.Ack{
		Command: command,
		Status:  status,
		Details: details,
		AlertID: alertID,
	}
	if len(deliveryID) > 0 {
		ack.DeliveryID = deliveryID[0]
	}
	return a.client.Ack(ctx, a.cfg.AckURL, ack)
}

func (a *Agent) sendHeartbeat(ctx context.Context) error {
	if a.cfg.Profile == config.ProfileEndpoint || a.cfg.Profile == config.ProfileUnified {
		return a.sendGuardHeartbeat(ctx)
	}
	payload := map[string]any{
		"agent_id":      a.client.AgentID,
		"device_id":     a.client.AgentID,
		"agent_version": a.cfg.Version,
		"capabilities":  a.capabilities(),
	}
	sensor := a.sensorState()
	if _, ok := sensor["mode"]; !ok {
		sensor["mode"] = kernel.SensorFallback
	}
	// L'heartbeat NON raccoglie un secondo campione host: il tick di
	// telemetria ne fa gia' uno completo, e la doppia raccolta (heartbeat +
	// report) era meta' del costo periodico dell'agente. Il brain usa
	// l'heartbeat per last_seen/capabilities, non per cpu/ram.
	payload["sensor"] = sensor
	if err := a.client.PostJSON(ctx, a.cfg.HeartbeatURL, payload, nil); err != nil {
		return fmt.Errorf("heartbeat: %w", err)
	}
	return nil
}

func (a *Agent) sendTelemetry(ctx context.Context) error {
	if a.cfg.Profile == config.ProfileEndpoint || a.cfg.Profile == config.ProfileUnified {
		return a.sendGuardTelemetry(ctx)
	}
	snapshot, err := a.collector.Collect(ctx)
	if err != nil {
		return fmt.Errorf("raccolta telemetria: %w", err)
	}
	// Il contratto moderno (/telemetry/report, EventSchema) vuole agent_id,
	// event_type e timestamp: lo snapshot legacy con `device_id` rispondeva
	// 422 e la telemetria del profilo sensor non arrivava mai.
	payload := map[string]any{
		"agent_id":         a.client.AgentID,
		"device_id":        a.client.AgentID,
		"event_id":         newEventID(),
		"event_type":       "METRICS_REPORT",
		"schema_version":   2,
		"timestamp":        time.Now().UTC().Format(time.RFC3339Nano),
		"hostname":         a.cfg.DeviceName,
		"os":               config.OSName(),
		"agent_version":    a.cfg.Version,
		"capabilities":     a.capabilities(),
		"cpu_usage":        snapshot.CPUUsage,
		"ram_usage":        snapshot.RAMUsage,
		"disk_free":        snapshot.DiskFree,
		"disk_total":       snapshot.DiskTotal,
		"network_sent":     snapshot.NetworkSent,
		"network_received": snapshot.NetworkReceived,
		"ip_local":         snapshot.IPLocal,
		"processes":        snapshot.Processes,
		"users":            snapshot.Users,
		"network_flows":    snapshot.NetworkFlows,
		"anomalies":        snapshot.Anomalies,
	}
	// G6: sensor snapshots ride the same spool-backed outbox as guard
	// events. A Brain outage then spools instead of losing every
	// snapshot produced while it is down; the declared cap is the
	// spool size (cfg.SpoolMaxBytes) with counted drops in Stats.
	if a.guardOutbox != nil {
		if err := a.enqueueGuard(payload); err != nil {
			return fmt.Errorf("telemetria (spool): %w", err)
		}
		return nil
	}
	if err := a.client.PostJSON(ctx, a.cfg.UpdateURL, payload, nil); err != nil {
		return fmt.Errorf("telemetria: %w", err)
	}
	return nil
}

func mapString(value any) string {
	if text, ok := value.(string); ok {
		return text
	}
	return ""
}

func mapInt64(value any) int64 {
	switch number := value.(type) {
	case int64:
		return number
	case int:
		return int64(number)
	case float64:
		return int64(number)
	default:
		return 0
	}
}

func (a *Agent) sensorState() map[string]any {
	snapshot := a.sensorSnapshot()
	out := make(map[string]any, len(snapshot)+20)
	for key, value := range snapshot {
		out[key] = value
	}
	if a.guardETW != nil {
		out["etw"] = a.guardETW.Running()
		out["etw_watchdog"] = true
		out["etw_restarts"] = a.guardETW.Restarts()
		out["etw_start_failures"] = a.guardETW.StartFailures()
		if reason := a.guardETW.LastReason(); reason != "" {
			out["etw_last_reason"] = reason
		}
		if a.cfg.SensorEnabled() && runtime.GOOS == "windows" {
			// The bootstrap summary samples ETW once; this field is sent on
			// every heartbeat and must not outlive the collector it names.
			out["mode"] = kernel.ReconcileETWMode(
				mapString(out["mode"]), a.guardETW.Running())
		}
	}
	if a.guardFIM != nil {
		out["fim"] = a.guardFIM.Available()
		out["fim_watcher_errors"] = a.guardFIM.Errors()
	}
	budgetStats := a.ensureGuardBudget().Snapshot()
	out["budget_events"] = budgetStats.Events
	out["budget_bytes"] = budgetStats.Bytes
	out["budget_dropped"] = budgetStats.Dropped
	out["budget_max_events"] = budgetStats.Max
	out["budget_max_bytes"] = budgetStats.MaxBytes
	if table := a.flowTableRef(); table != nil {
		stats := table.Stats()
		out["flow_sensor"] = stats.Sensor
		out["flow_active"] = stats.Active
		out["flow_emitted"] = stats.Emitted
		out["flow_admitted"] = stats.Admitted
		out["flow_evicted"] = stats.Evicted
		out["flow_sampled"] = stats.Sampled
		out["flow_sample_factor"] = stats.SampleFactor
		out["flow_bad_record"] = stats.BadRecord
		out["flow_dns_orphan"] = stats.DNSOrphan
		out["flow_dns_sampled"] = stats.DNSSampled
		out["flow_dns_correlated"] = stats.DNSCorrelated
		out["flow_dns_ambiguous"] = stats.DNSAmbiguous
		out["flow_source_health"] = stats.SourceHealth
		out["flow_source_reason"] = stats.SourceReason
		out["flow_source_fallback"] = stats.SourceFallback
		out["flow_counters"] = stats.Counters
		out["flow_source_dropped"] = stats.SourceDropped
		out["flow_owner_enriched"] = stats.OwnerEnriched
		out["flow_open_emitted"] = stats.OpenEmitted
		out["flow_update_emitted"] = stats.UpdateEmitted
		out["flow_dropped"] = a.flowDropped.Load()
	}
	if a.cfg.CaptureContinuous {
		out["capture_continuous"] = true
		if ring := a.captureRing.Load(); ring != nil {
			stats := ring.Stats()
			out["capture_continuous_state"] = stats.State
			out["capture_continuous_reason"] = stats.Reason
			out["capture_continuous_segments"] = stats.Segments
			out["capture_continuous_bytes"] = stats.Bytes
			out["capture_continuous_packets"] = stats.Packets
			out["capture_continuous_dropped"] = stats.Dropped
		} else if _, ok := out["capture_continuous_state"]; !ok {
			out["capture_continuous_state"] = "starting"
		}
	}
	if consumer := a.flowETWConsumer.Load(); consumer != nil {
		stats := consumer.Stats()
		out["flow_etw_lines"] = stats.Lines
		out["flow_etw_mapped"] = stats.Mapped
		out["flow_etw_rejected"] = stats.Rejected
	}
	if a.guardOutbox != nil {
		stats := a.guardOutbox.Stats()
		out["outbox_received"] = stats.Received
		out["outbox_sent"] = stats.Sent
		out["outbox_spooled"] = stats.Spooled
		out["outbox_replayed"] = stats.Replayed
		out["outbox_dropped"] = stats.Dropped
		out["outbox_corrupted"] = stats.Corrupted
		out["outbox_failed"] = stats.Failed
	}
	for key, value := range a.deliveryFields() {
		out[key] = value
	}
	return out
}

func (a *Agent) sendGuardHeartbeat(ctx context.Context) error {
	payload := map[string]any{
		"agent_id":      a.client.AgentID,
		"event_id":      newEventID(),
		"timestamp":     time.Now().UTC().Format(time.RFC3339Nano),
		"event_type":    "AGENT_HEARTBEAT",
		"hostname":      a.cfg.DeviceName,
		"agent_version": a.cfg.Version,
		"capabilities":  a.capabilities(),
		"sensor":        a.sensorState(),
	}
	if err := a.enqueueGuard(payload); err != nil {
		return fmt.Errorf("heartbeat Guard: %w", err)
	}
	return nil
}

func (a *Agent) sendGuardTelemetry(ctx context.Context) error {
	snapshot, err := a.collector.Collect(ctx)
	if err != nil {
		return fmt.Errorf("raccolta telemetria Guard: %w", err)
	}
	payload := map[string]any{
		"agent_id":      a.client.AgentID,
		"event_id":      newEventID(),
		"timestamp":     time.Now().UTC().Format(time.RFC3339Nano),
		"event_type":    "METRICS_REPORT",
		"cpu_usage":     snapshot.CPUUsage,
		"ram_usage":     snapshot.RAMUsage,
		"disk_free":     snapshot.DiskFree,
		"disk_total":    snapshot.DiskTotal,
		"agent_version": a.cfg.Version,
		"capabilities":  a.capabilities(),
	}
	if a.cfg.SensorEnabled() {
		payload["network_sent"] = snapshot.NetworkSent
		payload["network_received"] = snapshot.NetworkReceived
		payload["sensor"] = a.sensorState()
	}
	if a.cfg.EndpointEnabled() {
		payload["processes"] = snapshot.Processes
		payload["users"] = snapshot.Users
		payload["network_flows"] = snapshot.NetworkFlows
		payload["anomalies"] = snapshot.Anomalies
	}
	if err := a.enqueueGuard(payload); err != nil {
		return fmt.Errorf("telemetria Guard: %w", err)
	}
	return nil
}

func (a *Agent) capabilities() map[string]any {
	caps := map[string]any{
		"agent_type":   a.cfg.AgentType(),
		"profile":      string(a.cfg.Profile),
		"mode":         string(a.cfg.Mode),
		"telemetry":    a.cfg.SensorEnabled(),
		"network_scan": a.cfg.SensorEnabled(),
	}
	if a.cfg.EndpointEnabled() {
		for key, value := range a.guardCaps {
			caps[key] = value
		}
		if a.guardCaps == nil {
			caps["process_monitor"] = a.guardMonitor != nil
			caps["response_actions"] = a.guardActions != nil
			caps["fim"] = a.guardFIM != nil && a.guardFIM.Available()
			caps["yara_scan"] = false
			caps["etw_kernel_telemetry"] = false
		}
		caps["device_identity_mtls"] = true
		if a.guardFIM != nil {
			caps["fim"] = a.guardFIM.Available()
			caps["fim_watcher_errors"] = a.guardFIM.Errors()
		}
		if a.guardETW != nil {
			caps["etw_kernel_telemetry"] = a.guardETW.Running()
			caps["etw_watchdog"] = true
			caps["etw_restarts"] = a.guardETW.Restarts()
			caps["etw_start_failures"] = a.guardETW.StartFailures()
			if reason := a.guardETW.LastReason(); reason != "" {
				caps["etw_last_reason"] = reason
			}
			if a.guardETW.Running() {
				caps["process_provenance"] = "etw+toolhelp"
			}
		}
	}
	if a.cfg.SensorEnabled() {
		sensor := a.sensorSnapshot()
		mode := kernel.SensorFallback
		if value, ok := sensor["mode"].(string); ok && value != "" {
			mode = value
		}
		if runtime.GOOS == "windows" {
			// ETW starts asynchronously in its supervisor. The bootstrap
			// sample can be one beat early; liveness at send time wins.
			mode = kernel.ReconcileETWMode(mode, a.guardETW != nil && a.guardETW.Running())
		}
		caps["sensor_mode"] = mode
		caps["kernel_profile"] = sensor["kernel_profile"]
		caps["kernel_reason"] = sensor["kernel_reason"]
		caps["auditd"] = sensor["auditd"]
		caps["ebpf"] = sensor["ebpf"]
		if table := a.flowTableRef(); table != nil {
			stats := table.Stats()
			caps["flow_sensor"] = stats.Sensor
			caps["flow_source_health"] = stats.SourceHealth
			caps["flow_source_reason"] = stats.SourceReason
			caps["flow_source_fallback"] = stats.SourceFallback
			caps["flow_counters"] = stats.Counters
			caps["flow_source_dropped"] = stats.SourceDropped
			caps["flow_active"] = stats.Active
			caps["flow_emitted"] = stats.Emitted
			caps["flow_admitted"] = stats.Admitted
			caps["flow_dropped"] = a.flowDropped.Load()
			caps["flow_evicted"] = stats.Evicted
			caps["flow_sampled"] = stats.Sampled
		}
		if a.cfg.CaptureContinuous {
			caps["capture_continuous"] = true
			if ring := a.captureRing.Load(); ring != nil {
				stats := ring.Stats()
				caps["capture_continuous_state"] = stats.State
				caps["capture_continuous_reason"] = stats.Reason
				caps["capture_continuous_segments"] = stats.Segments
				caps["capture_continuous_bytes"] = stats.Bytes
				caps["capture_continuous_packets"] = stats.Packets
				caps["capture_continuous_dropped"] = stats.Dropped
			} else {
				caps["capture_continuous_state"] = "starting"
			}
		}
	} else {
		caps["sensor_mode"] = kernel.SensorNone
	}
	if a.guardHoneytoken != nil {
		caps["honeytoken"] = a.guardHoneytoken.Mechanism()
	} else if _, ok := caps["honeytoken"]; !ok {
		caps["honeytoken"] = "none"
	}
	if sensor := a.sensorSnapshot(); sensor != nil {
		if failures, ok := sensor["sensor_start_failures"]; ok {
			caps["sensor_start_failures"] = failures
		}
		if detail, ok := sensor["last_error"].(string); ok && detail != "" {
			caps["last_error"] = sanitizeAgentText(detail, a.clientSecret())
		}
	}
	for key, value := range a.deliveryFields() {
		caps[key] = value
	}
	caps["update"] = a.cfg.ManifestPubKey != ""
	a.updateCapabilities(caps)
	return caps
}

func (a *Agent) runAuditd(ctx context.Context, tailer *kernel.AuditdTailer) {
	cache := kernel.NewSeenCache(5*time.Second, 10000)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.handleAuditdEvents(tailer.Poll(), cache, time.Now())
		}
	}
}

// auditFallbackPath returns the configured audit log only when auditd is
// enabled. The fallback must not activate auditd behind the operator's back.
func (a *Agent) auditFallbackPath() string {
	if !a.cfg.AuditdEnabled {
		return ""
	}
	path := strings.TrimSpace(a.cfg.AuditLog)
	if path == "" {
		path = kernel.AuditdAvailable()
	}
	return path
}

// startAuditd starts the auditd tailer at most once per run and marks the
// summary accordingly. fromEnd is true for a runtime fallback so the existing
// audit log is not replayed as new events.
func (a *Agent) startAuditd(ctx context.Context, path string, fromEnd bool) bool {
	path = strings.TrimSpace(path)
	if path == "" || ctx.Err() != nil {
		return false
	}
	a.auditMu.Lock()
	if a.auditStarted {
		a.auditMu.Unlock()
		return false
	}
	a.auditStarted = true
	a.auditMu.Unlock()
	tailer := kernel.NewAuditdTailer(path)
	if fromEnd {
		// Resolve the offset before returning so events written right after the
		// fallback decision are not skipped by a delayed goroutine start.
		if err := tailer.SeekEnd(); err != nil {
			a.log.Warn("auditd fallback senza offset iniziale", "error", err)
		}
	}
	a.setSensorField("auditd", true)
	go a.runAuditd(ctx, tailer)
	return true
}

// handleEBPFFailure declares the honest fallback and, when auditd is enabled
// and available, starts the auditd tailer in the same run instead of leaving
// the host without a kernel source until restart.
func (a *Agent) handleEBPFFailure(ctx context.Context, err error) {
	a.declareSensorFailure("ebpf", err)
	if ctx.Err() != nil {
		return
	}
	path := a.auditFallbackPath()
	if path == "" {
		return
	}
	if a.startAuditd(ctx, path, true) {
		a.log.Warn("eBPF collector unavailable; auditd fallback started", "path", path)
	}
}

func (a *Agent) handleAuditdEvents(events []map[string]any, cache *kernel.SeenCache, now time.Time) {
	for _, event := range events {
		if cache.Check(event, now) {
			continue
		}
		report := kernel.EventToReport(event, a.client.AgentID, a.cfg.DeviceName, "", a.cfg.Version, "auditd")
		a.emitSensorReport(report)
	}
}

// initGuardOutbox creates the single spool-backed delivery path
// (encrypted spool + batching outbox). Shared by the endpoint runtime
// and the sensor-only profile (G6) so both have exactly one mechanism.
func (a *Agent) initGuardOutbox(ctx context.Context) {
	if a.guardOutbox != nil {
		return
	}
	spoolPath := a.cfg.SpoolFile
	var encrypted *spool.Spool
	if created, err := spool.New(spoolPath, a.client.Token, a.cfg.SpoolMaxBytes); err == nil {
		encrypted = created
	} else {
		a.log.Warn("Guard spool not active", "error", err)
	}
	batchURL := a.cfg.ReportBatchURL
	if batchURL == "" {
		batchURL = strings.TrimRight(a.cfg.ReportURL, "/") + "/batch"
	}
	a.guardOutbox = outbox.New(&guardSender{
		client: a.client, reportURL: a.cfg.ReportURL, batchURL: batchURL,
	}, encrypted, a.log)
	go a.guardOutbox.Run(ctx)
}

// bootstrapGuard starts the endpoint runtime once. The outbox is created
// before sensors so process/FIM/ETW events have exactly one delivery path and
// one encrypted spool. A failure in an optional sensor degrades a capability;
// it never prevents identity/report/commands from working.
func (a *Agent) bootstrapGuard(ctx context.Context) {
	// S6: the volume ceiling exists before any sensor starts, so no collector
	// can emit a single event outside it.
	a.ensureGuardBudget()

	a.initGuardOutbox(ctx)

	guardHome, _ := os.UserHomeDir()
	a.guardHoneytoken = honeytoken.NewManagerWithState(a.client.AgentID, guardHome, a.cfg.IdentityDir, a.handleDecoyAccess, a.log)

	if monitorFIM, err := fim.New(a.client.AgentID, config.OSName(), a.cfg.Version,
		a.cfg.DeviceName, a.emitGuardEvent, a.log); err == nil {
		monitorFIM.SetExclude(a.guardHoneytoken.IsDecoyPath)
		a.guardFIM = monitorFIM
		monitorFIM.Start(ctx)
	} else {
		a.log.Warn("FIM unavailable", "error", err)
	}

	yaraScanner := yara.New(a.cfg.YaraPath)
	a.guardActions = actions.New(a.client.AgentID, a.cfg.ServerURL, a.cfg.AgentHome,
		yaraScanner, a.guardFIM, a.log)
	a.guardActions.HostsFile = a.cfg.HostsFile
	a.guardActions.QuarantineDir = a.cfg.QuarantineDir

	a.guardMonitor = monitor.New(a.client.AgentID, a.cfg.DeviceName, config.OSName(),
		a.cfg.Version, a.cfg.ScanInterval, a.emitGuardEvent, a.log)
	a.guardMonitor.Start(ctx)

	etwSource := etw.New(a.client.AgentID, config.OSName(), a.cfg.Version,
		a.cfg.ETWEnabled, a.cfg.ETWPath, a.cfg.ETWAllowUnsigned, a.cfg.ETWSHA256)
	if a.cfg.ETWEnabled {
		// NETWORK_DATA lines feed the flow table only after the flow producer
		// has created its table; the callback resolves the consumer lazily so
		// the ETW stream does not have to start after the producer.
		etwSource.NetworkData = a.handleETWNetworkData
		// The supervisor restarts the helper if its ETW session or process
		// disappears. It does not make the user-mode agent unkillable; it
		// closes the silent "ETW died once, polling forever" gap.
		a.guardETW = etw.NewSupervisor(etwSource, a.emitGuardEvent, a.log)
		a.guardETW.Start(ctx)
	} else {
		a.log.Info("ETW not active; process polling as the declared fallback", "reason", "disabled")
	}

	a.guardCaps = map[string]any{
		"agent_type":           a.cfg.AgentType(),
		"process_monitor":      true,
		"response_actions":     a.guardActions != nil,
		"fim":                  a.guardFIM != nil && a.guardFIM.Available(),
		"yara_scan":            yaraScanner.Available(),
		"etw_kernel_telemetry": a.guardETW != nil && a.guardETW.Running(),
		"etw_watchdog":         a.guardETW != nil,
		"device_identity_mtls": true,
		"registry_snapshot":    runtime.GOOS == "windows",
		"services_snapshot":    runtime.GOOS == "windows",
		"persistence_snapshot": runtime.GOOS == "windows",
		"defender_snapshot":    runtime.GOOS == "windows",
		"authenticode":         runtime.GOOS == "windows",
		"process_provenance":   "toolhelp",
		"profile":              string(a.cfg.Profile),
		"honeytoken":           a.guardHoneytoken.Mechanism(),
	}
	if a.guardETW != nil && a.guardETW.Running() {
		a.guardCaps["process_provenance"] = "etw+toolhelp"
	}
	a.setSensorSummary(map[string]any{
		"mode": "endpoint", "fim": a.guardCaps["fim"],
		"yara": a.guardCaps["yara_scan"], "etw": a.guardCaps["etw_kernel_telemetry"],
	})
}

func (a *Agent) emitGuardEvent(ev event.Event) {
	// WS-R R3: an ETW connection event names the owner of a remote
	// endpoint but no local tuple. Enrich the matching live flow
	// entry instead of inventing a tuple the helper never sent.
	if table := a.flowTableRef(); table != nil && ev.EventType == "CONNECTION_ESTABLISHED" && len(ev.NetworkFlows) > 0 {
		if remote, ok := ev.NetworkFlows[0]["remote"].(string); ok && remote != "" {
			if host, portStr, splitOK := strings.Cut(remote, ":"); splitOK {
				var port int
				for _, ch := range portStr {
					if ch < '0' || ch > '9' {
						break
					}
					port = port*10 + int(ch-'0')
				}
				if port > 0 {
					table.EnrichByDst(host, port, ev.PID, ev.ProcessName)
				}
			}
		}
	}
	a.emitSensorEvent(ev)
}

func (a *Agent) ensureGuardBudget() *budget.Limiter {
	if a.guardBudget == nil {
		a.guardBudget = budget.New(budget.DefaultEventsPerMinute, budget.DefaultBytesPerMinute)
	}
	return a.guardBudget
}

// admitSensorEvent is the single S6 decision point for every event source.
// Under budget the event goes out whole; over budget it is either kept as a
// declared sample or refused with a reason that reaches the log. Nothing is
// ever dropped silently, and the `sampling` field is the only place a consumer
// learns an event was reduced.
func (a *Agent) admitSensorEvent(eventType string, size int) (bool, string) {
	limiter := a.ensureGuardBudget()
	decision := limiter.Admit(size)
	if !decision.Allow {
		a.log.Warn("event over the volume budget, dropped",
			"event", eventType,
			"reason", decision.Reason,
			"dropped_this_window", limiter.Dropped())
		return false, ""
	}
	if decision.Sampled != "" {
		a.log.Warn("event over the volume budget, sampling",
			"event", eventType,
			"sampling", decision.Sampled,
			"dropped_this_window", limiter.Dropped())
		return true, decision.Sampled
	}
	return true, ""
}

func sensorEventSize(ev event.Event) int {
	return len(ev.CommandLine) + len(ev.ProcessPath) + len(ev.ProcessName) + 128
}

func (a *Agent) emitSensorEvent(ev event.Event) {
	allowed, sampling := a.admitSensorEvent(ev.EventType, sensorEventSize(ev))
	if !allowed {
		return
	}
	if sampling != "" {
		ev.Sampling = sampling
	}
	if err := a.enqueueGuard(ev); err != nil {
		a.log.Warn("sensor event not queued", "event", ev.EventType, "error", err)
	}
}

func (a *Agent) emitSensorReport(report map[string]any) {
	if report == nil {
		return
	}
	eventType := mapString(report["event_type"])
	if eventType == "" {
		eventType = "sensor"
	}
	raw, err := json.Marshal(report)
	if err != nil {
		a.log.Warn("sensor report not queued", "event", eventType, "error", err)
		return
	}
	allowed, sampling := a.admitSensorEvent(eventType, len(raw))
	if !allowed {
		return
	}
	if sampling != "" {
		report["sampling"] = sampling
	}
	if err := a.enqueueGuard(report); err != nil {
		a.log.Warn("sensor report not queued", "event", eventType, "error", err)
	}
}

// newEventID gives the Guard payloads an idempotency key. Without one, a
// replay from the outbox looked like a brand-new event to the Brain.
func newEventID() string {
	id, err := event.NewID()
	if err != nil {
		return ""
	}
	return id
}

func (a *Agent) enqueueGuard(value any) error {
	if a.guardOutbox != nil {
		return a.guardOutbox.Add(value)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return a.client.PostJSON(ctx, a.cfg.ReportURL, value, nil)
}

func (a *Agent) executeGuard(ctx context.Context, command transport.Command) error {
	switch command.Command {
	case "GET_TELEMETRY":
		if err := a.sendGuardTelemetry(ctx); err != nil {
			_ = a.ackWithAlert(ctx, command.Command, "failed", err.Error(), command.AlertID, command.DeliveryID)
			return err
		}
		return a.ackWithAlert(ctx, command.Command, "ok", "telemetry queued", command.AlertID, command.DeliveryID)
	case "POLICY_APPLY", "POLICY_ROLLBACK", "POLICY_STATE":
		detail, err := a.handlePolicyCommand(ctx, command)
		if err != nil {
			_ = a.ackWithAlert(ctx, command.Command, "failed", policyFailureDetail(command, err.Error()), command.AlertID, command.DeliveryID)
			return err
		}
		return a.ackWithAlert(ctx, command.Command, "ok", detail, command.AlertID, command.DeliveryID)
	case "CAPTURE_START", "CAPTURE_STOP", "CAPTURE_RING_UPLOAD":
		detail, err := a.handleCaptureCommand(ctx, command)
		if err != nil {
			_ = a.ackWithAlert(ctx, command.Command, "failed", captureFailureDetail(command, err), command.AlertID, command.DeliveryID)
			return err
		}
		return a.ackWithAlert(ctx, command.Command, "ok", detail, command.AlertID, command.DeliveryID)
	case "DECOY_INSTALL", "DECOY_REMOVE", "DECOY_INVENTORY":
		detail, err := a.handleDecoyCommand(command)
		if err != nil {
			if detail == "" {
				detail = err.Error()
			}
			_ = a.ackWithAlert(ctx, command.Command, "failed", detail, command.AlertID, command.DeliveryID)
			return err
		}
		return a.ackWithAlert(ctx, command.Command, "ok", detail, command.AlertID, command.DeliveryID)
	case "NETWORK_SCAN":
		go a.runNetworkScan(context.Background(), command)
		return a.ackWithAlert(ctx, command.Command, "ok", "scan started", command.AlertID, command.DeliveryID)
	case "UPDATE_AGENT":
		if err := a.handleUpdate(ctx, command); err != nil {
			if errors.Is(err, update.ErrRestartRequired) {
				_ = a.ackWithAlert(ctx, command.Command, "restarting", "update applied; restarting into new version", command.AlertID, command.DeliveryID)
				a.requestRestart()
				return err
			}
			_ = a.ackWithAlert(ctx, command.Command, "failed", err.Error(), command.AlertID, command.DeliveryID)
			return err
		}
		return a.ackWithAlert(ctx, command.Command, "ok", "update applied", command.AlertID, command.DeliveryID)
	case "REPOINT_BRAIN":
		if err := a.handleRepoint(command); err != nil {
			_ = a.ackWithAlert(ctx, command.Command, "failed", err.Error(), command.AlertID, command.DeliveryID)
			return err
		}
		return a.ackWithAlert(ctx, command.Command, "ok", "repoint staged; restart required", command.AlertID, command.DeliveryID)
	}
	if a.guardActions == nil {
		err := fmt.Errorf("Guard runtime not initialized")
		_ = a.ackWithAlert(ctx, command.Command, "failed", err.Error(), command.AlertID, command.DeliveryID)
		return err
	}
	result, err := a.guardActions.Execute(ctx, command)
	if errors.Is(err, actions.ErrAgentHandled) {
		return a.executeGuard(ctx, transport.Command{
			Command: "UPDATE_AGENT", AlertID: command.AlertID, DeliveryID: command.DeliveryID,
			URL: command.URL, SHA256: command.SHA256, Manifest: command.Manifest,
			ManifestSig: command.ManifestSig, Version: command.Version,
		})
	}
	if err != nil {
		_ = a.ackWithAlert(ctx, command.Command, "failed", err.Error(), command.AlertID, command.DeliveryID)
		return err
	}
	for _, ev := range result.Events {
		a.emitGuardEvent(ev)
	}
	return a.ackWithAlert(ctx, command.Command, "ok", result.Details, command.AlertID, command.DeliveryID)
}

type guardSender struct {
	client    *transport.Client
	reportURL string
	batchURL  string
}

func (s *guardSender) SendBatch(ctx context.Context, events [][]byte) error {
	raw := make([]json.RawMessage, 0, len(events))
	for _, payload := range events {
		raw = append(raw, json.RawMessage(payload))
	}
	return s.client.PostJSON(ctx, s.batchURL, raw, nil)
}

func (s *guardSender) SendOne(ctx context.Context, payload []byte) error {
	return s.client.PostJSON(ctx, s.reportURL, json.RawMessage(payload), nil)
}

func (a *Agent) handleEBPFLine(line string, cache *kernel.SeenCache, now time.Time) {
	event, err := kernel.ParseLine(line)
	if err != nil || cache.Check(event, now) {
		return
	}
	report := kernel.EventToReport(event, a.client.AgentID, a.cfg.DeviceName, "", a.cfg.Version, "ebpf")
	a.emitSensorReport(report)
}

func (a *Agent) streamEBPF(ctx context.Context) {
	args := kernel.ExcludeSelfCommand(a.cfg.EBPFCollector, a.cfg.EBPFObj)
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Stderr = os.Stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		a.handleEBPFFailure(ctx, err)
		return
	}
	if err := cmd.Start(); err != nil {
		a.handleEBPFFailure(ctx, err)
		return
	}
	lines := make(chan string, 256)
	go func() {
		defer close(lines)
		scanner := bufio.NewScanner(stdout)
		scanner.Buffer(make([]byte, 64*1024), 1<<20)
		for scanner.Scan() {
			select {
			case lines <- scanner.Text():
			case <-ctx.Done():
				return
			}
		}
		if err := scanner.Err(); err != nil {
			a.log.Warn("lettura collector eBPF", "error", err)
		}
	}()

	cache := kernel.NewSeenCache(5*time.Second, 10000)
	for {
		select {
		case <-ctx.Done():
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			return
		case line, ok := <-lines:
			if !ok {
				// If the scanner stopped on an error while the collector is still
				// alive (for example an oversized line), its stdout pipe is no
				// longer drained: kill it before Wait or the sensor goroutine blocks
				// forever and never declares the failure.
				if ctx.Err() == nil {
					_ = cmd.Process.Kill()
				}
				waitErr := cmd.Wait()
				if ctx.Err() == nil {
					if waitErr == nil {
						waitErr = fmt.Errorf("collector terminato senza errore")
					}
					a.handleEBPFFailure(ctx, waitErr)
				}
				return
			}
			a.handleEBPFLine(line, cache, time.Now())
		}
	}
}
