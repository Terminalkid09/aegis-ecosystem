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
	"net/netip"
	"strconv"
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

// DNSCorrelationWindow is how long a resolved name may precede its flow.
const DNSCorrelationWindow = 120 * time.Second

// postCloseSuppressWindow drops trailing ACKs after a FIN-closed flow
// so they do not open a phantom entry; a fresh SYN is never suppressed.
const postCloseSuppressWindow = 5 * time.Second

// recentCloseCap bounds the post-close suppression map.
const recentCloseCap = 4096

// sampledOutCap bounds tuples rejected by the new-flow sampler so repeated
// observations of the same flow do not re-enter the sampler or consume its
// counter. A sampled-out TCP flow can stay alive for up to TCPIdleTimeout.
const (
	sampledOutCap = 10000
	sampledOutTTL = TCPIdleTimeout
)

// dnsQnameRateCeiling is the sustained qnames/s cap per host (R0 §4).
const dnsQnameRateCeiling = 50

// SourceOptions controls startup/runtime fallback for flow sources.
// DisableFallback keeps a failed or unproductive primary visible as
// degraded instead of switching to another source.
type SourceOptions struct {
	DisableFallback bool
}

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
	// Sampling is filled by the table when a new flow was admitted while
	// the new-flow sampler was active: "sampled:1-in-N".
	Sampling string

	// CloseSeen is set by push sources when a close was observed that
	// closes the flow immediately (TCP RST, conntrack destroy). TCP FIN
	// sets FinSeen instead: the flow closes when both directions saw FIN.
	CloseSeen bool
	// FinSeen marks a TCP FIN in this observation's direction.
	FinSeen bool
	// SynSeen marks a TCP SYN and exempts a tuple from post-close
	// suppression so a quick reconnect is not lost.
	SynSeen bool
	// Incremental is true for push sources (AF_PACKET) whose counters
	// are per-packet deltas rather than cumulative totals.
	Incremental bool
	// closeOnly marks a destroy notification that must update an
	// existing entry but never create one (a TIME_WAIT close already
	// emitted the flow; the later conntrack destroy is a duplicate).
	closeOnly bool
	// validated is set by the trusted conntrack parser after its own
	// Record.Valid check so Observe does not validate the same tuple twice.
	validated bool

	seenAt      time.Time
	firstSeenAt time.Time
}

// flowKey is the canonical table key. Using comparable fields instead of a
// formatted string avoids allocating several strings for every new flow and
// reverse-leg lookup while keeping the exact tuple semantics.
type flowKey struct {
	Proto   string
	SrcIP   string
	SrcPort int
	DstIP   string
	DstPort int
}

func (r Record) key() flowKey {
	return flowKey{Proto: r.Proto, SrcIP: r.SrcIP, SrcPort: r.SrcPort, DstIP: r.DstIP, DstPort: r.DstPort}
}

func (r Record) reverseKey() flowKey {
	return flowKey{Proto: r.Proto, SrcIP: r.DstIP, SrcPort: r.DstPort, DstIP: r.SrcIP, DstPort: r.SrcPort}
}

func flowKeyLess(a, b flowKey) bool {
	if a.Proto != b.Proto {
		return a.Proto < b.Proto
	}
	if a.SrcIP != b.SrcIP {
		return a.SrcIP < b.SrcIP
	}
	if a.SrcPort != b.SrcPort {
		return a.SrcPort < b.SrcPort
	}
	if a.DstIP != b.DstIP {
		return a.DstIP < b.DstIP
	}
	return a.DstPort < b.DstPort
}

func flowPairKeyOf(a, b flowKey) flowKey {
	if flowKeyLess(b, a) {
		return b
	}
	return a
}

// Valid reports whether the record carries a full 5-tuple and values
// inside the frozen contract's closed sets. ICMP has no ports by
// construction, so its tuple is the address pair alone. A record that
// fails validation is dropped by the producer and counted, never
// emitted.
func (r Record) Valid() bool {
	if !validIP(r.SrcIP) || !validIP(r.DstIP) {
		return false
	}
	if r.Bytes < 0 || r.Packets < 0 {
		return false
	}
	if r.Direction != "" && !validDirection(r.Direction) {
		return false
	}
	if r.Sensor != "" && !validSensor(r.Sensor) {
		return false
	}
	if r.State != "" && !validState(r.State) {
		return false
	}
	switch r.Proto {
	case "tcp", "udp":
		return r.SrcPort > 0 && r.SrcPort <= 65535 && r.DstPort > 0 && r.DstPort <= 65535
	case "icmp":
		return r.SrcPort == 0 && r.DstPort == 0
	default:
		return false
	}
}

// parseIPv4Fast accepts canonical dotted-quad IPv4 without allocations.
// Leading zeros, non-digits, wrong field counts and values >255 fail, so
// validIP keeps the same strictness as netip.ParseAddr for IPv4 literals.
func parseIPv4Fast(s string) (uint32, bool) {
	if len(s) < 7 || len(s) > 15 {
		return 0, false
	}
	var octets [4]uint8
	idx := 0
	val := 0
	digits := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '.' {
			if digits == 0 || idx >= 3 {
				return 0, false
			}
			octets[idx] = uint8(val)
			idx++
			val = 0
			digits = 0
			continue
		}
		if c < '0' || c > '9' {
			return 0, false
		}
		if digits > 0 && val == 0 {
			return 0, false
		}
		val = val*10 + int(c-'0')
		if val > 255 {
			return 0, false
		}
		digits++
	}
	if digits == 0 || idx != 3 {
		return 0, false
	}
	octets[3] = uint8(val)
	return uint32(octets[0])<<24 | uint32(octets[1])<<16 | uint32(octets[2])<<8 | uint32(octets[3]), true
}

func validIP(s string) bool {
	if _, ok := parseIPv4Fast(s); ok {
		return true
	}
	addr, err := netip.ParseAddr(s)
	return err == nil && addr.Zone() == ""
}

func validDirection(d string) bool {
	switch d {
	case DirInbound, DirOutbound, DirTransit, DirUnknown:
		return true
	default:
		return false
	}
}

func validSensor(s string) bool {
	switch s {
	case SensorConntrack, SensorAFPacket, SensorETW, SensorProc, SensorNetflow, SensorUnknown:
		return true
	default:
		return false
	}
}

func validState(s string) bool {
	switch s {
	case StateNew, StateEstablished, StateClosed, StateExpired:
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

func isDNSTraffic(r Record) bool {
	return (r.Proto == "tcp" || r.Proto == "udp") && (r.DstPort == 53 || r.SrcPort == 53)
}

// canCarryDNSQname reports whether a new flow from the client may receive a
// pending resolver qname. Endpoint flows are outbound; router-profile flows
// from a LAN client to a non-local destination are transit (both endpoints
// non-local) and keep the same client-IP correlation hint.
func canCarryDNSQname(direction string) bool {
	return direction == DirOutbound || direction == DirTransit
}

// Stats are the producer counters of R0 §5 (agent-side names; the Brain
// exposition maps them to the aegis_flow_* series).
type Stats struct {
	Emitted        int64
	Admitted       int64
	Evicted        int64
	Sampled        int64
	Dropped        int64
	BadRecord      int64
	DNSOrphan      int64
	DNSSampled     int64
	DNSCorrelated  int64
	DNSAmbiguous   int64
	OwnerEnriched  int64
	OpenEmitted    int64
	UpdateEmitted  int64
	Active         int
	Sensor         string
	SampleFactor   int
	SourceHealth   string
	SourceReason   string
	SourceFallback string
	Counters       string
	// SourceDropped counts kernel-reported source loss (for example
	// netlink/AF_PACKET ENOBUFS). It is distinct from table drops
	// (BadRecord) and queue drops (agent flowDropped).
	SourceDropped int64
}

type entry struct {
	rec         Record
	firstSeen   time.Time
	lastSeen    time.Time
	lastEmit    time.Time
	emitBytes   int64
	emitPackets int64
	openEmitted bool
	finForward  bool
	finReverse  bool
	// Intrusive LRU links: live entries are ordered from least-recently
	// seen (head) to most-recently seen (tail). Eviction and update stay
	// O(1) without a map scan or a second allocation per flow.
	// mapKey is the canonical pair key used by the table map; origKey is
	// the orientation of the first observation for FIN direction checks.
	mapKey  flowKey
	origKey flowKey
	prev    *entry
	next    *entry
}

// Table is a bounded flow table. Expiry and eviction emit records
// (expired, truncated) instead of dropping them silently.
type Table struct {
	mu          sync.Mutex
	cap         int
	entries     map[flowKey]*entry
	lruHead     *entry
	lruTail     *entry
	stats       Stats
	emit        func(Record)
	sampler     *Sampler
	dnsPend     map[string][]pendingDNS
	dnsTotal    int
	dnsCap      int
	dnsSampler  *Sampler
	localIPs    map[string]struct{}
	transit     bool
	recentClose map[flowKey]time.Time
	sampledOut  map[flowKey]time.Time
	realtime    RealtimeOptions
	entryFree   []*entry
	// A receive batch holds the table lock once and collects emissions,
	// then delivers them after unlocking so consumer wakeups and lock
	// hold time are not paid once per flow.
	batchedEmit bool
	pendingEmit []Record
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
	return &Table{
		cap:         capacity,
		entries:     make(map[flowKey]*entry),
		emit:        emit,
		dnsPend:     make(map[string][]pendingDNS),
		dnsCap:      4096,
		dnsSampler:  NewSampler(dnsQnameRateCeiling),
		localIPs:    make(map[string]struct{}),
		recentClose: make(map[flowKey]time.Time),
		sampledOut:  make(map[flowKey]time.Time),
		stats:       Stats{SourceHealth: "ok", Counters: "unknown"},
	}
}

// SetSampler installs the new-flow sampling gate. Nil disables it.
func (t *Table) SetSampler(s *Sampler) {
	t.mu.Lock()
	t.sampler = s
	t.mu.Unlock()
}

// ObserveDNS adopts one resolved qname for a client address. It is
// matched to the next new outbound non-DNS flow from that client inside
// the correlation window; unmatched names expire in Tick and count as
// orphans, never as queued work. Above the 50 qnames/s ceiling and at
// the pending cap, names are sampled and counted instead of queued.
func (t *Table) ObserveDNS(clientIP, qname string, now time.Time) {
	if clientIP == "" || !validQnameText(qname) {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.dnsSampler != nil && !t.dnsSampler.Allow(now) {
		t.stats.DNSSampled++
		return
	}
	if t.dnsTotal >= t.dnsCap {
		t.stats.DNSSampled++
		return
	}
	t.dnsPend[clientIP] = append(t.dnsPend[clientIP], pendingDNS{qname: qname, at: now})
	t.dnsTotal++
}

func (t *Table) takeDNSLocked(clientIP string, now time.Time, attribute bool) string {
	list := t.dnsPend[clientIP]
	for len(list) > 0 && now.Sub(list[0].at) > DNSCorrelationWindow {
		t.stats.DNSOrphan++
		t.dnsTotal--
		list = list[1:]
	}
	if len(list) == 0 {
		delete(t.dnsPend, clientIP)
		return ""
	}
	// With more than one pending query from the same client there is no
	// answer IP or other verifiable link to tell which name belongs to
	// this flow. Guessing FIFO would attribute a wrong domain, so the
	// whole ambiguous set is dropped and counted instead.
	if len(list) > 1 {
		t.stats.DNSAmbiguous += int64(len(list))
		t.dnsTotal -= len(list)
		delete(t.dnsPend, clientIP)
		return ""
	}
	name := list[0].qname
	t.dnsTotal--
	delete(t.dnsPend, clientIP)
	if attribute {
		t.stats.DNSCorrelated++
	} else {
		// The outbound flow was sampled out before admission; consume
		// its pending name so a later flow cannot inherit a wrong qname.
		t.stats.DNSOrphan++
	}
	return name
}

func samplingLabel(factor int) string {
	switch factor {
	case 2:
		return "sampled:1-in-2"
	case 4:
		return "sampled:1-in-4"
	case 8:
		return "sampled:1-in-8"
	case 16:
		return "sampled:1-in-16"
	case 32:
		return "sampled:1-in-32"
	case 64:
		return "sampled:1-in-64"
	default:
		return "sampled:1-in-" + strconv.Itoa(factor)
	}
}

func (t *Table) emitLocked(rec Record) {
	t.stats.Emitted++
	if t.batchedEmit {
		t.pendingEmit = append(t.pendingEmit, rec)
		return
	}
	t.emit(rec)
}

func (t *Table) lruPushBackLocked(ent *entry) {
	ent.prev = t.lruTail
	ent.next = nil
	if t.lruTail != nil {
		t.lruTail.next = ent
	} else {
		t.lruHead = ent
	}
	t.lruTail = ent
}

func (t *Table) lruRemoveLocked(ent *entry) {
	if ent.prev != nil {
		ent.prev.next = ent.next
	} else if t.lruHead == ent {
		t.lruHead = ent.next
	}
	if ent.next != nil {
		ent.next.prev = ent.prev
	} else if t.lruTail == ent {
		t.lruTail = ent.prev
	}
	ent.prev = nil
	ent.next = nil
}

func (t *Table) lruTouchLocked(ent *entry) {
	if t.lruTail == ent {
		return
	}
	t.lruRemoveLocked(ent)
	t.lruPushBackLocked(ent)
}

func (t *Table) removeEntryLocked(ent *entry) {
	if ent == nil {
		return
	}
	if cur, ok := t.entries[ent.mapKey]; ok && cur == ent {
		delete(t.entries, ent.mapKey)
	}
	t.lruRemoveLocked(ent)
	// The entry is cleared on allocation; retaining a bounded free list
	// avoids the sync.Pool per-P atomics on every short flow.
	if len(t.entryFree) < 1024 {
		t.entryFree = append(t.entryFree, ent)
	}
}

func (t *Table) allocEntryLocked() *entry {
	if n := len(t.entryFree); n > 0 {
		ent := t.entryFree[n-1]
		t.entryFree[n-1] = nil
		t.entryFree = t.entryFree[:n-1]
		*ent = entry{}
		return ent
	}
	return &entry{}
}

func flowPairKey(rec Record) flowKey {
	return flowPairKeyOf(rec.key(), rec.reverseKey())
}

func (t *Table) postCloseSuppressedLocked(pairKey flowKey, rec Record, now time.Time) bool {
	if rec.Sensor == SensorConntrack {
		// ctnetlink closes are kernel lifecycle events, not per-packet
		// observations: a later non-close entry for the same tuple after
		// a destroy/TIME_WAIT close is a new conntrack entry (for example
		// a reused UDP socket tuple), not a trailing packet.
		return false
	}
	if len(t.recentClose) == 0 {
		return false
	}
	at, ok := t.recentClose[pairKey]
	if !ok {
		return false
	}
	if now.Sub(at) > postCloseSuppressWindow {
		delete(t.recentClose, pairKey)
		return false
	}
	if rec.SynSeen {
		delete(t.recentClose, pairKey)
		return false
	}
	return true
}

func (t *Table) rememberClosedLocked(key flowKey, rec Record, now time.Time) {
	if rec.Sensor == SensorConntrack {
		return
	}
	if len(t.recentClose) >= recentCloseCap {
		t.pruneRecentCloseLocked(now)
		if len(t.recentClose) >= recentCloseCap {
			for k := range t.recentClose {
				delete(t.recentClose, k)
				break
			}
		}
	}
	t.recentClose[key] = now
}

func (t *Table) pruneRecentCloseLocked(now time.Time) {
	for k, at := range t.recentClose {
		if now.Sub(at) > postCloseSuppressWindow {
			delete(t.recentClose, k)
		}
	}
}

func (t *Table) rememberSampledOutLocked(pairKey flowKey, now time.Time) {
	if len(t.sampledOut) >= sampledOutCap {
		for k, at := range t.sampledOut {
			if now.Sub(at) > sampledOutTTL {
				delete(t.sampledOut, k)
			}
		}
		if len(t.sampledOut) >= sampledOutCap {
			for k := range t.sampledOut {
				delete(t.sampledOut, k)
				break
			}
		}
	}
	t.sampledOut[pairKey] = now
}

func (t *Table) pruneSampledOutLocked(now time.Time) {
	for k, at := range t.sampledOut {
		if now.Sub(at) > sampledOutTTL {
			delete(t.sampledOut, k)
		}
	}
}

// Observe folds one source record into the table. Push sources report
// the same tuple from both legs; the reverse leg updates counters of
// the original entry instead of creating a second flow.
func (t *Table) Observe(rec Record, now time.Time) {
	if !rec.validated && !rec.Valid() {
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
	t.observeLocked(&rec, now)
	t.mu.Unlock()
}

// ObserveBatch folds already-parsed records under one table lock and
// delivers their emissions after unlocking. It preserves the exact
// per-record Observe semantics and ordering for the conntrack receiver,
// which parses a whole receive batch before folding it.
func (t *Table) ObserveBatch(records []Record, now time.Time) {
	if len(records) == 0 {
		return
	}
	t.mu.Lock()
	t.batchedEmit = true
	t.pendingEmit = t.pendingEmit[:0]
	for i := range records {
		rec := &records[i]
		if !rec.validated && !rec.Valid() {
			t.stats.BadRecord++
			t.stats.Dropped++
			continue
		}
		if rec.Direction == "" {
			rec.Direction = DirUnknown
		}
		if rec.Sensor == "" {
			rec.Sensor = SensorUnknown
		}
		rec.seenAt = now
		t.observeLocked(rec, now)
	}
	t.batchedEmit = false
	pending := t.pendingEmit
	t.mu.Unlock()
	for i := range pending {
		t.emit(pending[i])
	}
}

// observeLocked implements Observe with the table lock already held and
// the record validated, normalised and timestamped by the caller.
func (t *Table) observeLocked(rec *Record, now time.Time) {
	if rec.Direction == DirUnknown {
		rec.Direction = t.classifyDirectionLocked(rec.SrcIP, rec.DstIP)
	}
	key := rec.key()
	revKey := rec.reverseKey()
	pairKey := flowPairKeyOf(key, revKey)
	ent, existing := t.entries[pairKey]
	if !existing {
		if rec.closeOnly {
			if len(t.sampledOut) > 0 {
				delete(t.sampledOut, pairKey)
			}
			return
		}
		if t.postCloseSuppressedLocked(pairKey, *rec, now) {
			return
		}
		factor := 1
		if t.sampler != nil {
			// Repeated updates or the reverse leg of a tuple rejected earlier
			// must not re-enter the sampler: one flow is sampled once, and
			// its Sampled counter is incremented once. The TTL is checked on
			// lookup as well as in Tick so an expired tuple is never blocked
			// between maintenance ticks.
			if at, skipped := t.sampledOut[pairKey]; skipped {
				if now.Sub(at) <= sampledOutTTL {
					return
				}
				delete(t.sampledOut, pairKey)
			}
			allowed, currentFactor := t.sampler.AllowFactor(now)
			if !allowed {
				if rec.DNSQname == "" && canCarryDNSQname(rec.Direction) && !isDNSTraffic(*rec) {
					_ = t.takeDNSLocked(rec.SrcIP, now, false)
				}
				t.stats.Sampled++
				t.rememberSampledOutLocked(pairKey, now)
				return
			}
			factor = currentFactor
		}
		if len(t.entries) >= t.cap {
			t.evictOldestLocked(now)
		}
		ent = t.allocEntryLocked()
		ent.rec = *rec
		ent.rec.firstSeenAt = now
		if ent.rec.State == "" {
			ent.rec.State = StateNew
		}
		if ent.rec.Sampling == "" && factor > 1 {
			ent.rec.Sampling = samplingLabel(factor)
		}
		if ent.rec.DNSQname == "" && canCarryDNSQname(ent.rec.Direction) && !isDNSTraffic(ent.rec) {
			ent.rec.DNSQname = t.takeDNSLocked(ent.rec.SrcIP, now, true)
		}
		ent.firstSeen = now
		ent.lastSeen = now
		ent.mapKey = pairKey
		ent.origKey = key
		t.stats.Admitted++
		if rec.FinSeen {
			ent.finForward = true
		}
		t.entries[pairKey] = ent
		t.lruPushBackLocked(ent)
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
		mergeOwnerIdentity(&ent.rec, *rec)
		if rec.DNSQname != "" && ent.rec.DNSQname == "" {
			ent.rec.DNSQname = rec.DNSQname
		}
		if ent.rec.Sensor == SensorUnknown && rec.Sensor != SensorUnknown {
			ent.rec.Sensor = rec.Sensor
		}
		if ent.rec.Direction == DirUnknown && rec.Direction != DirUnknown {
			ent.rec.Direction = rec.Direction
		}
		if rec.FinSeen {
			if key == ent.origKey {
				ent.finForward = true
			} else {
				ent.finReverse = true
			}
		}
		ent.lastSeen = now
	}
	if ent.rec.State == StateNew && rec.State == StateEstablished {
		ent.rec.State = StateEstablished
	}
	if rec.CloseSeen || (ent.finForward && ent.finReverse) {
		recOut := ent.rec
		recOut.State = StateClosed
		recOut.seenAt = now
		t.rememberClosedLocked(pairKey, recOut, now)
		t.removeEntryLocked(ent)
		t.emitLocked(recOut)
		return
	}
	if existing {
		t.lruTouchLocked(ent)
	}
}

// ObserveSnapshot folds a full poll snapshot: every live tuple updates
// its entry, and entries missing from two consecutive snapshots are
// emitted closed (the flow vanished between polls).
func (t *Table) ObserveSnapshot(records []Record, now time.Time, pollInterval time.Duration) {
	seen := make(map[flowKey]struct{}, len(records))
	for _, rec := range records {
		seen[flowPairKey(rec)] = struct{}{}
		t.Observe(rec, now)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	staleBefore := now.Add(-2 * pollInterval)
	for key, ent := range t.entries {
		if _, ok := seen[key]; ok {
			continue
		}
		if !ent.lastSeen.After(staleBefore) {
			out := ent.rec
			out.State = StateClosed
			out.seenAt = now
			t.removeEntryLocked(ent)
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
				t.dnsTotal--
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
	t.pruneRecentCloseLocked(now)
	t.pruneSampledOutLocked(now)
	for _, ent := range t.entries {
		if now.Sub(ent.lastSeen) >= idleTimeout(ent.rec.Proto) {
			out := ent.rec
			out.State = StateExpired
			out.seenAt = now
			t.removeEntryLocked(ent)
			t.emitLocked(out)
			continue
		}
		if ent.rec.State != StateEstablished {
			continue
		}
		interval := PeriodicInterval
		if t.realtime.UpdateEvery > 0 {
			interval = t.realtime.UpdateEvery
		}
		due := false
		isOpen := false
		if t.realtime.OpenAfter > 0 && !ent.openEmitted && ent.lastEmit.IsZero() &&
			now.Sub(ent.firstSeen) >= t.realtime.OpenAfter {
			due = true
			isOpen = true
		} else if ent.lastEmit.IsZero() {
			due = now.Sub(ent.firstSeen) >= interval
		} else {
			due = now.Sub(ent.lastEmit) >= interval ||
				ent.rec.Bytes-ent.emitBytes >= PeriodicBytesDelta ||
				ent.rec.Packets-ent.emitPackets >= PeriodicPacketsDelta
		}
		if due {
			ent.lastEmit = now
			ent.emitBytes = ent.rec.Bytes
			ent.emitPackets = ent.rec.Packets
			if isOpen {
				ent.openEmitted = true
				t.stats.OpenEmitted++
			} else {
				t.stats.UpdateEmitted++
			}
			out := ent.rec
			out.seenAt = now
			t.emitLocked(out)
		}
	}
}

func (t *Table) evictOldestLocked(now time.Time) {
	oldest := t.lruHead
	if oldest == nil {
		return
	}
	out := oldest.rec
	out.State = StateExpired
	out.Truncated = true
	out.seenAt = now
	t.removeEntryLocked(oldest)
	t.stats.Evicted++
	t.emitLocked(out)
}

// EnrichByDst attaches owner identity learned out-of-band (Windows
// ETW connect attempt) to a live TCP entry whose remote endpoint
// matches either the flow destination (outbound) or source (inbound).
// The helper event carries no local tuple and is a TCP connect attempt,
// so UDP/ICMP entries are never matched and enrichment is applied only
// when exactly one live TCP entry matches. A process name is never
// attached to a different existing PID: with multiple candidates or a
// conflicting PID the owner stays unknown and the return value is 0.
func (t *Table) EnrichByDst(dstIP string, dstPort int, ownerPID int, ownerProcess string) int {
	if ownerPID <= 0 {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	var match *entry
	matches := 0
	for _, ent := range t.entries {
		if ent.rec.Proto != "tcp" {
			continue
		}
		if !((ent.rec.DstIP == dstIP && ent.rec.DstPort == dstPort) ||
			(ent.rec.SrcIP == dstIP && ent.rec.SrcPort == dstPort)) {
			continue
		}
		matches++
		match = ent
		if matches > 1 {
			return 0
		}
	}
	if match == nil {
		return 0
	}
	if match.rec.OwnerPID != 0 && match.rec.OwnerPID != ownerPID {
		return 0
	}
	if match.rec.OwnerProcess != "" && ownerProcess != "" && match.rec.OwnerProcess != ownerProcess {
		return 0
	}
	changed := false
	if match.rec.OwnerPID == 0 {
		match.rec.OwnerPID = ownerPID
		changed = true
	}
	if ownerProcess != "" && match.rec.OwnerProcess == "" {
		match.rec.OwnerProcess = ownerProcess
		changed = true
	}
	if !changed {
		return 0
	}
	return 1
}

// mergeOwnerIdentity updates a live record's owner as a PID/name pair.
// A name observed with a different PID is never attached to the existing
// PID; a missing name for the same PID is still filled in.
func mergeOwnerIdentity(dst *Record, src Record) {
	if src.OwnerPID <= 0 && src.OwnerProcess == "" {
		return
	}
	if dst.OwnerPID == 0 {
		if dst.OwnerProcess != "" && src.OwnerProcess != "" && dst.OwnerProcess != src.OwnerProcess {
			return
		}
		if src.OwnerPID > 0 {
			dst.OwnerPID = src.OwnerPID
		}
		if dst.OwnerProcess == "" && src.OwnerProcess != "" {
			dst.OwnerProcess = src.OwnerProcess
		}
		return
	}
	if src.OwnerPID == dst.OwnerPID && dst.OwnerProcess == "" && src.OwnerProcess != "" {
		dst.OwnerProcess = src.OwnerProcess
	}
}

// ConntrackActiveTuples returns the original tuple of each live
// conntrack entry for targeted counter refresh queries.
func (t *Table) ConntrackActiveTuples(dst []flowKey) []flowKey {
	t.mu.Lock()
	for _, ent := range t.entries {
		if ent.rec.Sensor == SensorConntrack {
			dst = append(dst, ent.rec.key())
		}
	}
	t.mu.Unlock()
	return dst
}

func (t *Table) Stats() Stats {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.stats
	s.Active = len(t.entries)
	s.SampleFactor = 1
	if t.sampler != nil {
		s.SampleFactor = t.sampler.Factor()
	}
	return s
}

func (t *Table) SetSensor(sensor string) {
	t.mu.Lock()
	t.stats.Sensor = sensor
	t.mu.Unlock()
}

// noteSourceDrop records kernel-reported source loss (ENOBUFS). It is
// separate from invalid-record drops and full-queue drops.
func (t *Table) noteSourceDrop() {
	t.mu.Lock()
	t.stats.SourceDropped++
	t.mu.Unlock()
}

// SetSourceStatus records the health of the active flow source so a degraded
// or fallback source is visible in the heartbeat instead of looking healthy.
// Health is "ok" or "degraded"; reason, fallback and counters are explicit
// codes (empty when not applicable).
func (t *Table) SetSourceStatus(health, reason, fallback, counters string) {
	t.mu.Lock()
	t.stats.SourceHealth = health
	t.stats.SourceReason = reason
	t.stats.SourceFallback = fallback
	if counters != "" {
		t.stats.Counters = counters
	}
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
// only when a source actually observed it. Timestamp is when the
// record was closed, expired or emitted; FlowID keeps the start time.
func (r Record) ToEvent(agentID, hostname, osName, agentVersion string, firstSeen time.Time) event.Event {
	if !r.firstSeenAt.IsZero() {
		firstSeen = r.firstSeenAt
	}
	ts := r.seenAt
	if ts.IsZero() {
		ts = firstSeen
	}
	ev := event.Event{
		AgentID:       agentID,
		Timestamp:     ts,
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
		Sampling:      r.Sampling,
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
	allowed, _ := s.allowLocked(now)
	return allowed
}

// AllowFactor performs the same admission decision and returns the current
// factor under one lock so the table does not take the sampler mutex twice.
func (s *Sampler) AllowFactor(now time.Time) (bool, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.allowLocked(now)
}

func (s *Sampler) allowLocked(now time.Time) (bool, int) {
	backward := !s.window.IsZero() && now.Before(s.window)
	if s.window.IsZero() || backward || now.Sub(s.window) >= time.Second {
		if !s.window.IsZero() && !backward && s.count <= s.ceiling && s.factor > 1 {
			// Halve the factor after a full window under the ceiling;
			// subtracting one would produce non-powers-of-two and can
			// grow past the 64 ceiling on the next doubling step.
			s.factor /= 2
		}
		s.window = now
		s.count = 0
		s.admitted = 0
	}
	s.count++
	allowed := false
	effectiveFactor := 1
	switch {
	case s.count <= s.ceiling:
		// Within the ceiling the flow is admitted whole. A drained
		// factor from an earlier overload window must not label it as
		// sampled: 1-in-N when no sampling decision was applied.
		allowed = true
	default:
		if s.factor < 2 {
			s.factor = 2
		}
		if s.count%s.factor == 0 {
			allowed = true
			effectiveFactor = s.factor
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
	return allowed, effectiveFactor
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

// NormalizeProto folds a source spelling into the closed set. ICMPv6
// shares the contract's "icmp" bucket because the frozen enum has no
// separate icmpv6 value.
func NormalizeProto(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "tcp", "6":
		return "tcp"
	case "udp", "17":
		return "udp"
	case "icmp", "1", "icmpv6", "58":
		return "icmp"
	default:
		return ""
	}
}
