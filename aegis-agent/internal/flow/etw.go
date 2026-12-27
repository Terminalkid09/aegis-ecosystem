package flow

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"time"
)

// Microsoft-Windows-Kernel-Network data event IDs. The schema below was
// read from the provider manifest with TDH and verified live on Windows 11
// build 26300 with an elevated probe: every data event carries PID
// (uint32), size (uint32), saddr/daddr (uint32 for IPv4, 16-byte binary
// for IPv6), sport/dport (uint16), seqnum (uint32) and connid (uint32).
// Kernel-Network IPv4 events need keyword 0x10 and IPv6 events need
// keyword 0x20 (0x30 enables both). IPv4 TCP send/receive use events
// 10/11, IPv4 UDP 42/43; IPv6 TCP 26/27, IPv6 UDP 58/59.
//
// Live tuple order differs by event: TCP send (10/26) reports local sender
// as saddr/sport and remote peer as daddr/dport; TCP receive (11/27)
// reports local receiver as saddr/sport and remote sender as daddr/dport
// (socket-local order), so the mapper swaps those two events into canonical
// sender->receiver order. UDP send/receive (42/43/58/59) already report
// sender->receiver order (remote->local for receive). Mapped records keep
// the flow contract: inbound means remote source to local destination.
//
// This file parses the NETWORK_DATA JSONL stream emitted by aegis-etw.c and
// feeds it into the flow table through ETWLineConsumer. The agent wires the
// guard ETW callback when the endpoint runtime and the flow producer are both
// active and ETW is enabled; the helper itself still needs an elevated token.
// UDP and counters stay absent/unknown on Windows until a live elevated agent
// run validates the full pipeline.
const (
	etwTCPv4Send = 10
	etwTCPv4Recv = 11
	etwTCPv6Send = 26
	etwTCPv6Recv = 27
	etwUDPv4Send = 42
	etwUDPv4Recv = 43
	etwUDPv6Send = 58
	etwUDPv6Recv = 59

	// ETWEventNetworkData is the JSONL event type for data send/receive
	// events emitted by aegis-etw.c. It separates these tuple events from
	// the process and connect-attempt lines.
	ETWEventNetworkData = "NETWORK_DATA"
)

// ETWNetworkData is one data event from the extended ETW helper. The
// helper converts the TDH fields to canonical IP strings and keeps the
// original numeric event ID so the mapping does not trust a guessed
// proto or direction. Size, SeqNum and ConnID are decoded for the
// future binding but are not mapped to flow counters yet: retransmit,
// offload and loopback semantics need a live check before claiming
// byte/packet totals.
type ETWNetworkData struct {
	EventType string `json:"event_type"`
	ETWID     int    `json:"etw_id"`
	PID       int    `json:"pid"`
	SrcAddr   string `json:"saddr"`
	SrcPort   int    `json:"sport"`
	DstAddr   string `json:"daddr"`
	DstPort   int    `json:"dport"`
	Size      int64  `json:"size,omitempty"`
	SeqNum    uint32 `json:"seqnum,omitempty"`
	ConnID    uint32 `json:"connid,omitempty"`
}

// ParseETWNetworkDataLine parses one helper JSONL line and maps it into
// a flow Record. Lines that are not NETWORK_DATA, have an unsupported
// event ID, a missing/invalid endpoint or an address family that does
// not match the event ID are rejected, never repaired with defaults.
func ParseETWNetworkDataLine(line string) (Record, bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return Record{}, false
	}
	var ev ETWNetworkData
	if err := json.Unmarshal([]byte(line), &ev); err != nil {
		return Record{}, false
	}
	return MapETWNetworkData(ev)
}

// MapETWNetworkData converts a validated Kernel-Network send/receive
// event into a Record with the full 4-tuple plus protocol, host-relative
// direction and owner PID. Loopback is unknown. The event stream gives
// no process name, close state or counters, so those fields stay empty
// (unknown), never zeroed as observed data.
//
// The manifest message calls size "%2 bytes transmitted/received", so
// it is a per-event reported size, not a demonstrated flow total:
// retransmission, offload and loopback duplication semantics need a
// live check. Size is decoded for a future binding and deliberately
// left out of flow_bytes/flow_packets.
func MapETWNetworkData(ev ETWNetworkData) (Record, bool) {
	if ev.EventType != ETWEventNetworkData || ev.Size < 0 || ev.Size > int64(^uint32(0)) {
		return Record{}, false
	}
	var proto, direction string
	var wantV6, swapTCPRecv bool
	switch ev.ETWID {
	case etwTCPv4Send:
		proto, direction, wantV6 = "tcp", DirOutbound, false
	case etwTCPv4Recv:
		proto, direction, wantV6, swapTCPRecv = "tcp", DirInbound, false, true
	case etwUDPv4Send:
		proto, direction, wantV6 = "udp", DirOutbound, false
	case etwUDPv4Recv:
		proto, direction, wantV6 = "udp", DirInbound, false
	case etwTCPv6Send:
		proto, direction, wantV6 = "tcp", DirOutbound, true
	case etwTCPv6Recv:
		proto, direction, wantV6, swapTCPRecv = "tcp", DirInbound, true, true
	case etwUDPv6Send:
		proto, direction, wantV6 = "udp", DirOutbound, true
	case etwUDPv6Recv:
		proto, direction, wantV6 = "udp", DirInbound, true
	default:
		return Record{}, false
	}
	if ev.PID <= 0 || int64(ev.PID) > int64(^uint32(0)) || ev.SrcPort <= 0 || ev.SrcPort > 65535 || ev.DstPort <= 0 || ev.DstPort > 65535 {
		return Record{}, false
	}
	srcIP, ok := etwIP(ev.SrcAddr, wantV6)
	if !ok {
		return Record{}, false
	}
	dstIP, ok := etwIP(ev.DstAddr, wantV6)
	if !ok {
		return Record{}, false
	}
	srcPort, dstPort := ev.SrcPort, ev.DstPort
	if swapTCPRecv {
		// Live Kernel-Network TCP DataReceived uses local receiver as
		// saddr/sport and remote sender as daddr/dport. Swap to canonical
		// sender->receiver order so inbound records keep remote source and
		// local destination.
		srcIP, dstIP = dstIP, srcIP
		srcPort, dstPort = dstPort, srcPort
	}
	if isLoopbackIP(srcIP) && isLoopbackIP(dstIP) {
		direction = DirUnknown
	}
	rec := Record{
		SrcIP:     srcIP,
		SrcPort:   srcPort,
		DstIP:     dstIP,
		DstPort:   dstPort,
		Proto:     proto,
		Direction: direction,
		OwnerPID:  ev.PID,
		Sensor:    SensorETW,
	}
	if !rec.Valid() {
		return Record{}, false
	}
	return rec, true
}

// ETWStreamStats counts what a helper stream consumer saw. Rejected
// lines are malformed, incomplete, unsupported or non-NETWORK_DATA
// lines; they are skipped and counted, never repaired.
type ETWStreamStats struct {
	Lines    int64
	Mapped   int64
	Rejected int64
}

// ETWLineConsumer folds NETWORK_DATA lines delivered one at a time by the
// guard ETW stream into a flow table. It keeps the same accounting as the
// streaming consumer (lines, mapped, rejected) so wiring owners can expose
// or log what the helper emitted without changing the event contract.
type ETWLineConsumer struct {
	table    *Table
	lines    atomic.Int64
	mapped   atomic.Int64
	rejected atomic.Int64
}

func NewETWLineConsumer(table *Table) *ETWLineConsumer {
	return &ETWLineConsumer{table: table}
}

// Line parses and observes one raw helper line. It returns true when the
// line mapped to a valid record; malformed or non-data lines are rejected
// and counted, never repaired.
func (c *ETWLineConsumer) Line(line string, now time.Time) bool {
	if c == nil || c.table == nil {
		return false
	}
	c.lines.Add(1)
	rec, ok := ParseETWNetworkDataLine(line)
	if !ok {
		c.rejected.Add(1)
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}
	c.table.Observe(rec, now)
	c.mapped.Add(1)
	return true
}

func (c *ETWLineConsumer) Stats() ETWStreamStats {
	if c == nil {
		return ETWStreamStats{}
	}
	return ETWStreamStats{
		Lines:    c.lines.Load(),
		Mapped:   c.mapped.Load(),
		Rejected: c.rejected.Load(),
	}
}

// ConsumeETWNetworkDataStream reads NETWORK_DATA JSONL lines from r and
// folds mapped records into table until EOF or a reader error. It is a
// standalone reader for callers that own the stream; the agent path delivers
// individual lines through ETWLineConsumer.Line. It does not start a helper,
// request elevation, resolve process names or claim a live source. A closed
// pipe or killed helper ends the stream with EOF or the pipe error;
// the caller owns lifecycle, health status and drop accounting.
func ConsumeETWNetworkDataStream(r io.Reader, table *Table, now func() time.Time) (ETWStreamStats, error) {
	if r == nil || table == nil {
		return ETWStreamStats{}, fmt.Errorf("etw stream: nil reader or table")
	}
	if now == nil {
		now = time.Now
	}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	var stats ETWStreamStats
	for scanner.Scan() {
		stats.Lines++
		rec, ok := ParseETWNetworkDataLine(scanner.Text())
		if !ok {
			stats.Rejected++
			continue
		}
		table.Observe(rec, now())
		stats.Mapped++
	}
	if err := scanner.Err(); err != nil {
		return stats, err
	}
	return stats, nil
}

// etwIP validates and canonicalizes one endpoint. The family must match
// the event ID (IPv4 events carry uint32 addresses, IPv6 events 16-byte
// addresses), and unspecified addresses cannot be part of a flow.
func etwIP(raw string, wantV6 bool) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, "%[]") {
		return "", false
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return "", false
	}
	if v4 := ip.To4(); v4 != nil {
		if wantV6 || v4.IsUnspecified() {
			return "", false
		}
		return v4.String(), true
	}
	if !wantV6 || ip.IsUnspecified() {
		return "", false
	}
	return ip.String(), true
}
