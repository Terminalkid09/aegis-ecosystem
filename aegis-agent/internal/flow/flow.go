// Package flow is the single NETWORK_FLOW producer of the agent (WS-R,
// decision: one producer per event kind). It observes metadata only:
// 5-tuple, direction, counters, state, optional owner and optional DNS
// name. Content of any packet is never kept here; sources hand in
// headers and counters, the table aggregates them into one record per
// closed flow.
package flow

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/event"
)

// Sensor tags carried by flow_sensor. Closed set from the frozen contract
// (§4a); the collector tag is a later contract change (WS-NF §8).
const (
	SensorConntrack = "conntrack"
	SensorAFPacket  = "af_packet"
	SensorETW       = "etw"
	SensorProc      = "proc"
	SensorNetflow   = "netflow"
	SensorUnknown   = "unknown"
)

// Directions, closed set from §4a.
const (
	DirInbound  = "inbound"
	DirOutbound = "outbound"
	DirTransit  = "transit"
	DirUnknown  = "unknown"
)

// Flow states, closed set from §4a.
const (
	StateNew         = "new"
	StateEstablished = "established"
	StateClosed      = "closed"
	StateExpired     = "expired"
)

// Table caps per host profile (R0 §3). The server ceiling is the R6
// budget: 10 000 concurrent flows.
const (
	CapRouter   = 2048
	CapEndpoint = 4096
	CapServer   = 10000
)

// Idle timeouts per protocol (R0 §3).
const (
	TCPIdleTimeout   = 300 * time.Second
	UDPIdleTimeout   = 60 * time.Second
	ICMPIdleTimeout  = 30 * time.Second
	OtherIdleTimeout = 60 * time.Second
)

// Periodic update rule for long-lived flows (R0 §3): emit an
// established record with counters-to-date at whichever comes first.
const (
	PeriodicInterval     = 300 * time.Second
	PeriodicBytesDelta   = 1 << 20
	PeriodicPacketsDelta = 100000
)

// Record is one observed flow. Counters are cumulative as observed by
// the source. SeenAt is set by the producer, never by a source.
type Record struct {
	SrcIP        string
	SrcPort      int
	DstIP        string
	DstPort      int
	Proto        string
	Direction    string
	State        string
	Bytes        int64
	Packets      int64
	OwnerPID     int
	OwnerProcess string
	DNSQname     string
	Sensor       string
	Exporter     string
	Truncated    bool

	// CloseSeen is set by push sources when the closing flags of a
	// TCP flow were observed (FIN or RST). Poll sources leave it
	// false and close by disappearance instead.
	CloseSeen bool
	// Incremental is true for push sources (AF_PACKET) whose counters
	// are per-packet deltas rather than cumulative totals.
	Incremental bool

	seenAt      time.Time
	firstSeenAt time.Time
}

func (r Record) key() string {
	return fmt.Sprintf("%s|%s|%d|%s|%d", r.Proto, r.SrcIP, r.SrcPort, r.DstIP, r.DstPort)
}

func (r Record) reverseKey() string {
	return fmt.Sprintf("%s|%s|%d|%s|%d", r.Proto, r.DstIP, r.DstPort, r.SrcIP, r.SrcPort)
}

// Valid reports whether the record carries a full 5-tuple. ICMP has
// no ports by construction, so its tuple is the address pair alone.
// A record without a tuple is dropped by the producer and counted,
// never emitted.
func (r Record) Valid() bool {
	if r.SrcIP == "" || r.DstIP == "" {
		return false
	}
	switch r.Proto {
	case "tcp", "udp":
		return r.SrcPort > 0 && r.DstPort > 0
	case "icmp":
		return true
	default:
		return false
	}
}

func idleTimeout(proto string) time.Duration {
	switch proto {
	case "tcp":
		return TCPIdleTimeout
	case "udp":
		return UDPIdleTimeout
	case "icmp":
		return ICMPIdleTimeout
	default:
		return OtherIdleTimeout
	}
}

// Stats are the producer counters of R0 §5 (agent-side names; the Brain
// exposition maps them to the aegis_flow_* series).
type Stats struct {
	Emitted      int64
	Evicted      int64
	Sampled      int64
	Dropped      int64
	BadRecord    int64
	DNSOrphan    int64
	DNSSampled   int64
	Active       int
	Sensor       string
	SampleFactor int
}

type entry struct {
	rec         Record
	firstSeen   time.Time
	lastSeen    time.Time
	lastEmit    time.Time
	emitBytes   int64
	emitPackets int64
}

// Table is a bounded flow table. Expiry and eviction emit records
// (expired, truncated) instead of dropping them silently.
type Table struct {
	mu      sync.Mutex
	cap     int
	entries map[string]*entry
	stats   Stats
	emit    func(Record)
	sampler *Sampler
	dnsPend map[string][]pendingDNS
	dnsCap  int
}

// pendingDNS is one adopted qname waiting for its flow (R4). The
// correlation key is the client address: the resolver answer IP is
// never observed on this path, so the match is client + time window.
type pendingDNS struct {
	qname string
	at    time.Time
}

func NewTable(capacity int, emit func(Record)) *Table {
	if capacity <= 0 {
		capacity = CapEndpoint
	}
	if emit == nil {
		emit = func(Record) {}
	}
	return &Table{cap: capacity, entries: make(map[string]*entry), emit: emit,
		dnsPend: make(map[string][]pendingDNS), dnsCap: 4096}
}

// SetSampler installs the new-flow sampling gate. Nil disables it.
func (t *Table) SetSampler(s *Sampler) {
	t.mu.Lock()
	t.sampler = s
	t.mu.Unlock()
}

// ObserveDNS adopts one resolved qname for a client address. It is
// matched to the next new outbound flow from that client inside the
// correlation window; unmatched names expire in Tick and count as
// orphans, never as queued work.
func (t *Table) ObserveDNS(clientIP, qname string, now time.Time) {
	if clientIP == "" || qname == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	total := 0
	for _, list := range t.dnsPend {
		total += len(list)
	}
	if total >= t.dnsCap {
		t.stats.DNSSampled++
		return
	}
	t.dnsPend[clientIP] = append(t.dnsPend[clientIP], pendingDNS{qname: qname, at: now})
}

func (t *Table) takeDNSLocked(clientIP string, now time.Time) string {
	list := t.dnsPend[clientIP]
	for len(list) > 0 && now.Sub(list[0].at) > DNSCorrelationWindow {
		t.stats.DNSOrphan++
		list = list[1:]
	}
	if len(list) == 0 {
		delete(t.dnsPend, clientIP)
		return ""
	}
	name := list[0].qname
	list = list[1:]
	if len(list) == 0 {
		delete(t.dnsPend, clientIP)
	} else {
		t.dnsPend[clientIP] = list
	}
	return name
}

// DNSCorrelationWindow is how long a resolved name may precede its flow.
const DNSCorrelationWindow = 120 * time.Second

func (t *Table) emitLocked(rec Record) {
	t.stats.Emitted++
	t.emit(rec)
}

// Observe folds one source record into the table. Push sources report
// the same tuple from both legs; the reverse leg updates counters of
// the original entry instead of creating a second flow.
func (t *Table) Observe(rec Record, now time.Time) {
	if !rec.Valid() {
		t.mu.Lock()
		t.stats.BadRecord++
		t.stats.Dropped++
		t.mu.Unlock()
		return
	}
	if rec.Direction == "" {
		rec.Direction = DirUnknown
	}
	if rec.Sensor == "" {
		rec.Sensor = SensorUnknown
	}
	rec.seenAt = now

	t.mu.Lock()
	defer t.mu.Unlock()
	key := rec.key()
	ent, ok := t.entries[key]
	if !ok {
		if rev, rok := t.entries[rec.reverseKey()]; rok {
			ent, ok = rev, true
			key = rec.reverseKey()
		}
	}
	if !ok {
		if t.sampler != nil && !t.sampler.Allow(now) {
			t.stats.Sampled++
			return
		}
		if len(t.entries) >= t.cap {
			t.evictOldestLocked(now)
		}
		cp := rec
		cp.firstSeenAt = now
		if cp.State == "" {
			cp.State = StateNew
		}
		if cp.DNSQname == "" {
			cp.DNSQname = t.takeDNSLocked(cp.SrcIP, now)
		}
		t.entries[key] = &entry{rec: cp, firstSeen: now, lastSeen: now}
		ent = t.entries[key]
	} else {
		// Merge counters: cumulative sources replace, push sources add.
		if rec.Incremental {
			ent.rec.Bytes += rec.Bytes
			ent.rec.Packets += rec.Packets
		} else {
			if rec.Bytes > ent.rec.Bytes {
				ent.rec.Bytes = rec.Bytes
			}
			if rec.Packets > ent.rec.Packets {
				ent.rec.Packets = rec.Packets
			}
		}
		if rec.OwnerPID > 0 && ent.rec.OwnerPID == 0 {
			ent.rec.OwnerPID = rec.OwnerPID
		}
		if rec.OwnerProcess != "" && ent.rec.OwnerProcess == "" {
			ent.rec.OwnerProcess = rec.OwnerProcess
		}
		if rec.DNSQname != "" && ent.rec.DNSQname == "" {
			ent.rec.DNSQname = rec.DNSQname
		}
		if ent.rec.Sensor == SensorUnknown && rec.Sensor != SensorUnknown {
			ent.rec.Sensor = rec.Sensor
		}
		if ent.rec.Direction == DirUnknown && rec.Direction != DirUnknown {
			ent.rec.Direction = rec.Direction
		}
		ent.lastSeen = now
	}
	if ent.rec.State == StateNew && (rec.State == StateEstablished || ent.rec.Packets > 1) {
		ent.rec.State = StateEstablished
	}
	if rec.CloseSeen {
		recOut := ent.rec
		recOut.State = StateClosed
		recOut.seenAt = now
		delete(t.entries, key)
		t.emitLocked(recOut)
	}
}

// ObserveSnapshot folds a full poll snapshot: every live tuple updates
// its entry, and entries missing from two consecutive snapshots are
// emitted closed (the flow vanished between polls).
func (t *Table) ObserveSnapshot(records []Record, now time.Time, pollInterval time.Duration) {
	seen := make(map[string]struct{}, len(records))
	for _, rec := range records {
		seen[rec.key()] = struct{}{}
		seen[rec.reverseKey()] = struct{}{}
		t.Observe(rec, now)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	staleBefore := now.Add(-2 * pollInterval)
	for key, ent := range t.entries {
		if _, ok := seen[key]; ok {
			continue
		}
		if ent.lastSeen.Before(staleBefore) {
			out := ent.rec
			out.State = StateClosed
			out.seenAt = now
			delete(t.entries, key)
			t.emitLocked(out)
		}
	}
}

// Tick expires idle entries and emits periodic updates for long-lived
// flows. It is the only place timeouts are enforced.
func (t *Table) Tick(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for ip, list := range t.dnsPend {
		kept := list[:0]
		for _, p := range list {
			if now.Sub(p.at) > DNSCorrelationWindow {
				t.stats.DNSOrphan++
			} else {
				kept = append(kept, p)
			}
		}
		if len(kept) == 0 {
			delete(t.dnsPend, ip)
		} else {
			t.dnsPend[ip] = kept
		}
	}
	for key, ent := range t.entries {
		if now.Sub(ent.lastSeen) >= idleTimeout(ent.rec.Proto) {
			out := ent.rec
			out.State = StateExpired
			out.seenAt = now
			delete(t.entries, key)
			t.emitLocked(out)
			continue
		}
		due := ent.lastEmit.IsZero() && now.Sub(ent.firstSeen) >= PeriodicInterval
		if !ent.lastEmit.IsZero() {
			due = now.Sub(ent.lastEmit) >= PeriodicInterval ||
				ent.rec.Bytes-ent.emitBytes >= PeriodicBytesDelta ||
				ent.rec.Packets-ent.emitPackets >= PeriodicPacketsDelta
		}
		if due && ent.rec.State == StateEstablished {
			ent.lastEmit = now
			ent.emitBytes = ent.rec.Bytes
			ent.emitPackets = ent.rec.Packets
			t.emitLocked(ent.rec)
		} else if due && ent.lastEmit.IsZero() {
			ent.lastEmit = now
			ent.emitBytes = ent.rec.Bytes
			ent.emitPackets = ent.rec.Packets
			if ent.rec.State != StateNew {
				t.emitLocked(ent.rec)
			}
		}
	}
}

func (t *Table) evictOldestLocked(now time.Time) {
	var oldestKey string
	var oldest *entry
	for key, ent := range t.entries {
		if oldest == nil || ent.lastSeen.Before(oldest.lastSeen) {
			oldest, oldestKey = ent, key
		}
	}
	if oldest == nil {
		return
	}
	out := oldest.rec
	out.State = StateExpired
	out.Truncated = true
	out.seenAt = now
	delete(t.entries, oldestKey)
	t.stats.Evicted++
	t.emitLocked(out)
}

// EnrichByDst attaches owner identity learned out-of-band (Windows
// ETW) to live entries whose destination matches. It returns how many
// entries were enriched.
func (t *Table) EnrichByDst(dstIP string, dstPort int, ownerPID int, ownerProcess string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for _, ent := range t.entries {
		if ent.rec.DstIP == dstIP && ent.rec.DstPort == dstPort {
			if ownerPID > 0 && ent.rec.OwnerPID == 0 {
				ent.rec.OwnerPID = ownerPID
				n++
			}
			if ownerProcess != "" && ent.rec.OwnerProcess == "" {
				ent.rec.OwnerProcess = ownerProcess
			}
		}
	}
	return n
}

func (t *Table) Stats() Stats {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.stats
	s.Active = len(t.entries)
	return s
}

func (t *Table) SetSensor(sensor string) {
	t.mu.Lock()
	t.stats.Sensor = sensor
	t.mu.Unlock()
}

// FlowID is the stable hash of (5-tuple, start) from the contract:
// no identifier is minted per packet.
func FlowID(rec Record, firstSeen time.Time) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d|%s|%d|%d",
		rec.Proto, rec.SrcIP, rec.SrcPort, rec.DstIP, rec.DstPort, firstSeen.UnixNano())))
	return hex.EncodeToString(sum[:8])
}

// ToEvent converts a record into the frozen NETWORK_FLOW envelope.
// Owner identity stays absent when unknown; an owner pid is carried
// only when a source actually observed it.
func (r Record) ToEvent(agentID, hostname, osName, agentVersion string, firstSeen time.Time) event.Event {
	if !r.firstSeenAt.IsZero() {
		firstSeen = r.firstSeenAt
	}
	ev := event.Event{
		AgentID:       agentID,
		Timestamp:     firstSeen,
		EventType:     "NETWORK_FLOW",
		Hostname:      hostname,
		OS:            osName,
		AgentVersion:  agentVersion,
		SchemaVersion: event.SchemaVersion,
		FlowID:        FlowID(r, firstSeen),
		SrcIP:         r.SrcIP,
		SrcPort:       r.SrcPort,
		DstIP:         r.DstIP,
		DstPort:       r.DstPort,
		FlowProto:     r.Proto,
		Direction:     r.Direction,
		FlowState:     r.State,
		FlowBytes:     r.Bytes,
		FlowPackets:   r.Packets,
		OwnerProcess:  r.OwnerProcess,
		DNSQname:      r.DNSQname,
		FlowSensor:    r.Sensor,
		FlowExporter:  r.Exporter,
		FlowTruncated: r.Truncated,
	}
	if ev.Direction == "" {
		ev.Direction = DirUnknown
	}
	if ev.FlowSensor == "" {
		ev.FlowSensor = SensorUnknown
	}
	if r.OwnerPID > 0 {
		ev.PID = r.OwnerPID
	}
	return ev
}

// Sampler is the 1:N new-flow gate of R0 §3. Above the ceiling it
// admits every Nth new tuple, N doubling per window up to 64 and
// halving when a window is under the ceiling.
type Sampler struct {
	mu       sync.Mutex
	ceiling  int
	window   time.Time
	count    int
	admitted int
	factor   int
	Sampled  int64
}

func NewSampler(ceilingPerSecond int) *Sampler {
	if ceilingPerSecond <= 0 {
		ceilingPerSecond = 1000
	}
	return &Sampler{ceiling: ceilingPerSecond, factor: 1}
}

// Allow reports whether a new tuple at now may enter the table.
func (s *Sampler) Allow(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.window.IsZero() || now.Sub(s.window) >= time.Second {
		if !s.window.IsZero() && s.count <= s.ceiling && s.factor > 1 {
			s.factor--
		}
		s.window = now
		s.count = 0
		s.admitted = 0
	}
	s.count++
	allowed := false
	switch {
	case s.count <= s.ceiling:
		allowed = true
	default:
		if s.factor < 2 {
			s.factor = 2
		}
		if s.count%s.factor == 0 {
			allowed = true
		}
		if s.count > s.ceiling*s.factor && s.factor < 64 {
			s.factor *= 2
		}
	}
	if allowed {
		s.admitted++
	} else {
		s.Sampled++
	}
	return allowed
}

// Factor is the current sampling factor (1 = no sampling).
func (s *Sampler) Factor() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.factor
}

// Ceilings per profile (new flows/s, R0 §3).
const (
	RateRouter   = 200
	RateEndpoint = 1000
	RateServer   = 2000
)

// NormalizeProto folds a source spelling into the closed set.
func NormalizeProto(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "tcp", "6":
		return "tcp"
	case "udp", "17":
		return "udp"
	case "icmp", "1":
		return "icmp"
	default:
		return ""
	}
}
