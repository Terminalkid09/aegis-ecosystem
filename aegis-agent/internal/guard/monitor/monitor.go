// Package monitor implements Guard's process telemetry without JNA or a
// kernel driver. Polling is the safety net; the optional ETW source feeds the
// same event channel with lower latency. New processes are identified by PID
// plus start time so PID reuse cannot hide a short-lived child.
package monitor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/process"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/event"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/guard/platform"
)

const DefaultInterval = time.Second

type Emitter func(event.Event)

type Monitor struct {
	agentID      string
	hostname     string
	osName       string
	agentVersion string
	interval     time.Duration
	emit         Emitter
	log          *slog.Logger

	mu     sync.Mutex
	cancel context.CancelFunc
	known  map[string]string // key -> process name
	start  map[int]int64
	// Nome/PPID/start di un PID cambiano solo quando il PID viene riusato.
	// Rileggerli per ~300 processi ogni secondo era la parte periodica del
	// costo del monitor; la cache li tiene per 30 s (un riuso piu' rapido e'
	// irrilevante e il processo nuovo viene comunque visto al tick dopo).
	meta map[int32]processInfoCache
}

type processInfoCache struct {
	name    string
	ppid    int32
	startNS int64
	path    string
	at      time.Time
}

const (
	processInfoTTL = 30 * time.Second
	processInfoMax = 4096
)

func New(agentID, hostname, osName, agentVersion string, interval time.Duration, emit Emitter, logger *slog.Logger) *Monitor {
	if interval <= 0 {
		interval = DefaultInterval
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Monitor{
		agentID: agentID, hostname: hostname, osName: osName, agentVersion: agentVersion,
		interval: interval, emit: emit, log: logger,
		known: make(map[string]string), start: make(map[int]int64),
		meta: make(map[int32]processInfoCache),
	}
}

func (m *Monitor) Start(ctx context.Context) {
	m.mu.Lock()
	if m.cancel != nil {
		m.mu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	m.cancel = cancel
	m.mu.Unlock()

	// Baseline first: existing processes are not "new" merely because Guard
	// started. Their start times are still remembered for PID reuse.
	_, _ = m.scan(runCtx, false)
	go func() {
		ticker := time.NewTicker(m.interval)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				_, _ = m.scan(runCtx, true)
			}
		}
	}()
}

func (m *Monitor) Stop() {
	m.mu.Lock()
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
	}
	m.mu.Unlock()
}

type processInfo struct {
	PID           int32
	PPID          int32
	Name          string
	Parent        string
	Path          string
	User          string
	Command       string
	Threads       int32
	StartNS       int64
	Session       string
	Chain         []event.ParentProcess
	ChainComplete bool
}

// filterSelfChildren rimuove i figli diretti del processo agente.
// Su Windows l'agente lancia PowerShell per Authenticode (firma del binario):
// e' attivita' interna dell'agente, non un processo dell'endpoint da alertare.
// Senza questo filtro il monitor lo vedeva prima che uscisse e, mancando
// path/cmdline, AEGIS-S009 lo segnalava come interprete sospetto.
func filterSelfChildren(created []processInfo, selfPID int32) []processInfo {
	if selfPID <= 0 || len(created) == 0 {
		return created
	}
	out := make([]processInfo, 0, len(created))
	for _, info := range created {
		if info.PPID == selfPID {
			continue
		}
		out = append(out, info)
	}
	return out
}

func (m *Monitor) scan(ctx context.Context, emitNew bool) ([]processInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	processes, err := process.ProcessesWithContext(ctx)
	if err != nil {
		return nil, err
	}
	infos := make([]processInfo, 0, len(processes))
	now := time.Now()
	m.mu.Lock()
	cached := make(map[int32]processInfoCache, len(m.meta))
	for pid, entry := range m.meta {
		cached[pid] = entry
	}
	m.mu.Unlock()
	for _, p := range processes {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if entry, ok := cached[p.Pid]; ok && now.Sub(entry.at) < processInfoTTL {
			infos = append(infos, processInfo{
				PID: p.Pid, PPID: entry.ppid, Name: entry.name, StartNS: entry.startNS, Path: entry.path,
			})
			continue
		}
		name, nameErr := p.NameWithContext(ctx)
		if nameErr != nil || name == "" {
			continue
		}
		ppid, _ := p.PpidWithContext(ctx)
		created, _ := p.CreateTimeWithContext(ctx)
		// Keep the executable path in the metadata cache as well: the parent
		// chain is built from this snapshot, so a cached parent that lost its
		// path would make a complete chain look like a pathless one.
		exePath, _ := p.ExeWithContext(ctx)
		startNS := int64(0)
		if created > 0 {
			startNS = created * int64(time.Millisecond)
		}
		m.mu.Lock()
		if len(m.meta) >= processInfoMax {
			m.meta = make(map[int32]processInfoCache, processInfoMax)
		}
		m.meta[p.Pid] = processInfoCache{name: name, ppid: ppid, startNS: startNS, path: exePath, at: now}
		m.mu.Unlock()
		infos = append(infos, processInfo{
			PID: p.Pid, PPID: ppid, Name: name, StartNS: startNS, Path: exePath,
		})
	}
	names := make(map[int32]string, len(infos))
	for _, info := range infos {
		names[info.PID] = info.Name
	}
	for i := range infos {
		infos[i].Parent = names[infos[i].PPID]
	}
	sort.Slice(infos, func(i, j int) bool { return infos[i].PID < infos[j].PID })
	byPID := make(map[int32]processInfo, len(infos))
	for _, info := range infos {
		byPID[info.PID] = info
	}

	m.mu.Lock()
	previous := m.known
	lastStart := make(map[int]int64, len(m.start))
	for pid, start := range m.start {
		lastStart[pid] = start
	}
	m.mu.Unlock()
	current, starts, created := diffProcesses(previous, lastStart, infos)
	m.mu.Lock()
	m.known = current
	m.start = starts
	m.mu.Unlock()
	created = filterSelfChildren(created, int32(os.Getpid()))

	if !emitNew || m.emit == nil {
		return infos, nil
	}
	// Phase 1 is cheap and time-critical: provenance and the fields that stop
	// existing when the process exits (path, user, command line, session).
	// Phase 2 resolves signatures, which spawn PowerShell on Windows; doing it
	// inside the same loop delayed every later process and made short-lived
	// children arrive with empty details.
	for i := range created {
		info := &created[i]
		info.Chain, info.ChainComplete = buildParentChain(info.PPID, byPID)
		m.fillDetails(ctx, info)
		if info.Path != "" {
			m.mu.Lock()
			if entry, ok := m.meta[info.PID]; ok && entry.path == "" {
				entry.path = info.Path
				m.meta[info.PID] = entry
			}
			m.mu.Unlock()
		}
	}
	for i := range created {
		m.emit(m.makeEvent(created[i]))
	}
	return infos, nil
}

func (m *Monitor) fillDetails(ctx context.Context, info *processInfo) {
	info.Session = sessionID(info.PID)
	p, err := process.NewProcessWithContext(ctx, info.PID)
	if err != nil {
		return
	}
	info.Path, _ = p.ExeWithContext(ctx)
	info.User, _ = p.UsernameWithContext(ctx)
	info.Command, _ = p.CmdlineWithContext(ctx)
	info.Threads, _ = p.NumThreadsWithContext(ctx)
}

func newEventID() string {
	id, err := event.NewID()
	if err != nil {
		return ""
	}
	return id
}

func (m *Monitor) makeEvent(info processInfo) event.Event {
	normalized, normalizedTruncated := NormalizeCommandLine(info.Command)
	raw, rawTruncated := CapCommandLine(info.Command)
	session := info.Session
	if session == "" {
		session = "unknown"
	}
	ev := event.Event{
		AgentID:           m.agentID,
		EventID:           newEventID(),
		Timestamp:         time.Now().UTC(),
		EventType:         "PROCESS_CREATED",
		Hostname:          m.hostname,
		OS:                m.osName,
		AgentVersion:      m.agentVersion,
		PID:               int(info.PID),
		ParentPID:         int(info.PPID),
		ParentProcessName: info.Parent,
		ProcessName:       info.Name,
		ProcessPath:       info.Path,
		User:              info.User,
		CommandLine:       normalized,
		CommandLineRaw:    raw,
		ParentChain:       info.Chain,
		ThreadCount:       int(info.Threads),
		SessionID:         session,
		Signature:         "",
		Provenance:        "polling",
		Quality:           "full",
		SchemaVersion:     event.SchemaVersion,
	}
	if info.StartNS > 0 {
		ev.ProcStartNS = &info.StartNS
	} else {
		ev.Quality = degrade(ev.Quality, "pid-reuse-unknown")
	}
	if normalizedTruncated || rawTruncated {
		ev.Quality = degrade(ev.Quality, "command-line-truncated")
	}
	if !info.ChainComplete {
		ev.Quality = degrade(ev.Quality, "parent-chain-incomplete")
	}
	// Missing details are not a healthy full-quality event: the process may
	// have exited before fillDetails could read them, or access may be denied.
	// Say which field is absent instead of leaving it empty under quality=full.
	if strings.TrimSpace(info.Path) == "" {
		ev.Quality = degrade(ev.Quality, "path-unavailable")
	}
	if strings.TrimSpace(info.User) == "" {
		ev.Quality = degrade(ev.Quality, "user-unavailable")
	}
	if strings.TrimSpace(info.Command) == "" {
		ev.Quality = degrade(ev.Quality, "command-line-unavailable")
	}
	if info.Path != "" {
		ev.FileHash = hashFile(info.Path)
	}
	ev.Signature, ev.Publisher = signatureFor(info.Path)
	ev.BehavioralTags = platform.HeuristicTags(info.Name, info.Parent, info.Command)
	return ev
}

func degrade(quality, reason string) string {
	if quality == "" || quality == "full" {
		return "degraded:" + reason
	}
	return quality + "+" + reason
}

func hashFile(path string) string {
	file, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.CopyN(hash, file, 8*1024*1024); err != nil && err != io.EOF {
		return ""
	}
	return hex.EncodeToString(hash.Sum(nil))
}

// Evaluate is the pure heuristic entry point used by tests and the monitor.
func Evaluate(name, parent, cmdline string) []string {
	return platform.HeuristicTags(name, parent, cmdline)
}

func (m *Monitor) ActiveCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.known)
}

func (m *Monitor) String() string {
	return fmt.Sprintf("guard-monitor(interval=%s)", m.interval)
}
