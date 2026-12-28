//go:build linux

package flow

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestLinuxFlowCostProbe is the reproducible, low-impact live cost probe
// for the Linux sources. It stays skipped in normal test runs and is run
// only inside a disposable privileged container with an isolated network
// namespace (AEGIS_FLOW_COST_PROBE=1). It uses small, bounded traffic:
// real /proc reads, real AF_PACKET capture and real ctnetlink events with
// the production 5 s refresh cadence. It is not a saturation test and no
// result is a production capacity claim.
const (
	costProbeEnv           = "AEGIS_FLOW_COST_PROBE"
	costProcConns          = 8
	costProcPolls          = 50
	costAFPacketFlows      = 8
	costAFPacketDatagrams  = 15
	costShortFlows         = 12
	costHoldFlows          = 32
	costAFPacketPayloadLen = 128
)

type costSnapshot struct {
	at        time.Time
	cpuUS     int64
	cpuSource string
	rssBytes  int64
	hwmBytes  int64
}

type costLatency struct {
	N   int
	Min time.Duration
	Avg time.Duration
	P95 time.Duration
	Max time.Duration
}

type costEvent struct {
	rec Record
	at  time.Time
}

func readCostField(path, key string) (int64, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == key {
			v, err := strconv.ParseInt(fields[1], 10, 64)
			if err == nil {
				return v, true
			}
		}
	}
	return 0, false
}

func readCostCPUUsage() (int64, string) {
	if v, ok := readCostField("/sys/fs/cgroup/cpu.stat", "usage_usec"); ok {
		return v, "cgroup-v2:usage_usec"
	}
	data, err := os.ReadFile("/proc/self/stat")
	if err == nil {
		s := string(data)
		if i := strings.LastIndex(s, ")"); i >= 0 {
			fields := strings.Fields(s[i+1:])
			if len(fields) > 12 {
				utime, err1 := strconv.ParseInt(fields[11], 10, 64)
				stime, err2 := strconv.ParseInt(fields[12], 10, 64)
				if err1 == nil && err2 == nil {
					// USER_HZ is 100 on supported Linux targets.
					return (utime + stime) * 10000, "proc-self-stat:ticks*10ms"
				}
			}
		}
	}
	return 0, "unavailable"
}

func takeCostSnapshot() costSnapshot {
	cpu, src := readCostCPUUsage()
	rssKB, _ := readCostField("/proc/self/status", "VmRSS:")
	hwmKB, _ := readCostField("/proc/self/status", "VmHWM:")
	return costSnapshot{
		at:        time.Now(),
		cpuUS:     cpu,
		cpuSource: src,
		rssBytes:  rssKB * 1024,
		hwmBytes:  hwmKB * 1024,
	}
}

func (s costSnapshot) deltaCPUms(prev costSnapshot) float64 {
	return float64(s.cpuUS-prev.cpuUS) / 1000
}

func costCPUPercent(cpuMS float64, wall time.Duration) float64 {
	if wall <= 0 {
		return 0
	}
	return cpuMS / (float64(wall) / float64(time.Millisecond)) * 100
}

func summarizeCostLatency(in []time.Duration) costLatency {
	if len(in) == 0 {
		return costLatency{}
	}
	ds := append([]time.Duration(nil), in...)
	sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
	var total time.Duration
	for _, d := range ds {
		total += d
	}
	idx := (len(ds)*95+99)/100 - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(ds) {
		idx = len(ds) - 1
	}
	return costLatency{
		N:   len(ds),
		Min: ds[0],
		Avg: total / time.Duration(len(ds)),
		P95: ds[idx],
		Max: ds[len(ds)-1],
	}
}

func (l costLatency) String() string {
	ms := func(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }
	return fmt.Sprintf("n=%d avg=%.3fms min=%.3fms p95=%.3fms max=%.3fms",
		l.N, ms(l.Avg), ms(l.Min), ms(l.P95), ms(l.Max))
}

func waitCostActive(tb *Table, want int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if tb.Stats().Active >= want {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("active=%d, want >=%d after %s", tb.Stats().Active, want, timeout)
		}
		time.Sleep(250 * time.Microsecond)
	}
}

func waitCostIdle(tb *Table, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if tb.Stats().Active == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("active=%d, want 0 after %s", tb.Stats().Active, timeout)
		}
		time.Sleep(250 * time.Microsecond)
	}
}

func matchCostPair(rec Record, serverPort int, clientPorts map[int]bool) (int, bool) {
	if rec.Proto != "tcp" || rec.SrcIP != "127.0.0.1" || rec.DstIP != "127.0.0.1" || rec.State != StateClosed {
		return 0, false
	}
	if rec.SrcPort == serverPort && clientPorts[rec.DstPort] {
		return rec.DstPort, true
	}
	if rec.DstPort == serverPort && clientPorts[rec.SrcPort] {
		return rec.SrcPort, true
	}
	return 0, false
}

func waitCostClosed(events <-chan costEvent, match func(Record) (int, bool), want int, seen map[int]int, timeout time.Duration) (Record, time.Time, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case ev := <-events:
			port, ok := match(ev.rec)
			if !ok {
				continue
			}
			if port != want || seen[port] > 0 {
				seen[port]++
				return Record{}, time.Time{}, fmt.Errorf("duplicate closed record for client port %d (want %d)", port, want)
			}
			seen[port]++
			return ev.rec, ev.at, nil
		case <-timer.C:
			return Record{}, time.Time{}, fmt.Errorf("timeout waiting closed record for client port %d", want)
		}
	}
}

func readCostTrim(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return "unavailable"
	}
	return strings.TrimSpace(string(data))
}

func assertCostNoCountersOnWire(t *testing.T, rec Record) {
	t.Helper()
	raw, err := json.Marshal(rec.ToEvent("cost-agent", "cost-host", "linux", "cost-probe", time.Now()))
	if err != nil {
		t.Fatalf("marshal closed record: %v", err)
	}
	if strings.Contains(string(raw), `"flow_bytes"`) || strings.Contains(string(raw), `"flow_packets"`) {
		t.Fatalf("event carries invented counters: %s", raw)
	}
}

func TestLinuxFlowCostProbe(t *testing.T) {
	if os.Getenv(costProbeEnv) != "1" {
		t.Skip("set AEGIS_FLOW_COST_PROBE=1 inside a disposable isolated container")
	}
	if os.Geteuid() != 0 {
		t.Skip("requires root/CAP_NET_ADMIN and CAP_NET_RAW")
	}
	acct := ""
	if data, err := os.ReadFile("/proc/sys/net/netfilter/nf_conntrack_acct"); err == nil {
		acct = strings.TrimSpace(string(data))
	}
	hooks := conntrackHooksActiveInNetns()
	t.Logf("PROBE config: netns_hooks=%t nf_conntrack_acct=%q gomaxprocs=%d numcpu=%d env=%s",
		hooks, acct, runtime.GOMAXPROCS(0), runtime.NumCPU(), costProbeEnv)
	if !hooks {
		runCostProcProbe(t, acct)
		runCostAFPacketProbe(t)
		t.Logf("PROBE conntrack: skipped (hooks inactive in clean netns)")
		return
	}
	if acct != "0" && acct != "1" {
		t.Fatalf("unexpected nf_conntrack_acct=%q", acct)
	}
	runCostConntrackProbe(t, acct)
}

func runCostProcProbe(t *testing.T, acct string) {
	t.Helper()
	if acct != "0" {
		t.Skipf("proc probe requires acct=0, got acct=%q", acct)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	var clients, servers []net.Conn
	defer func() {
		for _, c := range clients {
			_ = c.Close()
		}
		for _, s := range servers {
			_ = s.Close()
		}
	}()
	for i := 0; i < costProcConns; i++ {
		cli, err := net.Dial("tcp4", ln.Addr().String())
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		srv, err := ln.Accept()
		if err != nil {
			t.Fatalf("accept %d: %v", i, err)
		}
		clients = append(clients, cli)
		servers = append(servers, srv)
	}

	tb := NewTable(64, func(Record) {})
	before := takeCostSnapshot()
	start := time.Now()
	durs := make([]time.Duration, 0, costProcPolls)
	recordSensor := ""
	for i := 0; i < costProcPolls; i++ {
		p0 := time.Now()
		sensor, err := PollProcOnce(os.ReadFile, tb, time.Now().Add(time.Duration(i)*time.Second), 5*time.Second)
		durs = append(durs, time.Since(p0))
		if err != nil {
			t.Fatalf("poll %d: %v", i, err)
		}
		recordSensor = sensor
	}
	wall := time.Since(start)
	after := takeCostSnapshot()
	st := tb.Stats()
	if recordSensor != SensorProc {
		t.Fatalf("proc sensor = %q, want %q", recordSensor, SensorProc)
	}
	if st.Active < costProcConns {
		t.Fatalf("active proc flows = %d, want >= %d", st.Active, costProcConns)
	}
	if st.Sampled != 0 || st.Dropped != 0 || st.BadRecord != 0 {
		t.Fatalf("proc probe unexpected table stats: %+v", st)
	}
	found := false
	tb.mu.Lock()
	for _, ent := range tb.entries {
		rec := ent.rec
		if rec.Proto != "tcp" || rec.SrcIP != "127.0.0.1" || rec.DstIP != "127.0.0.1" {
			continue
		}
		found = true
		if rec.Direction != DirUnknown {
			tb.mu.Unlock()
			t.Fatalf("proc loopback direction = %q, want unknown", rec.Direction)
		}
		if rec.State != StateEstablished {
			tb.mu.Unlock()
			t.Fatalf("proc loopback state = %q, want established", rec.State)
		}
		if rec.Bytes != 0 || rec.Packets != 0 {
			tb.mu.Unlock()
			t.Fatalf("proc invented counters: %+v", rec)
		}
		if rec.Sensor != SensorProc {
			tb.mu.Unlock()
			t.Fatalf("proc record sensor = %q", rec.Sensor)
		}
	}
	tb.mu.Unlock()
	if !found {
		t.Fatal("proc probe did not observe a loopback record")
	}
	cpuMS := after.deltaCPUms(before)
	t.Logf("PROBE proc_poll: acct=%s conns=%d polls=%d active=%d counters_absent=true direction=unknown poll_latency[%s] wall_ms=%.3f cpu_ms=%.3f cpu_pct=%.2f cpu_source=%s rss_bytes=%d hwm_bytes=%d sampled=%d dropped=%d bad=%d record_sensor=%s",
		acct, costProcConns, costProcPolls, st.Active, summarizeCostLatency(durs), float64(wall)/float64(time.Millisecond),
		cpuMS, costCPUPercent(cpuMS, wall), after.cpuSource, after.rssBytes, after.hwmBytes,
		st.Sampled, st.Dropped, st.BadRecord, recordSensor)
}

func runCostAFPacketProbe(t *testing.T) {
	t.Helper()
	var emitted []Record
	tb := NewTable(64, func(r Record) { emitted = append(emitted, r) })
	tb.SetLocalIPs(DiscoverLocalIPs())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := StartAFPacketListener(ctx, tb); err != nil {
		t.Fatalf("start AF_PACKET: %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	st0 := tb.Stats()
	if st0.SourceHealth != "ok" || st0.Counters != "packet_capture" || st0.Sensor != SensorAFPacket {
		t.Fatalf("AF_PACKET source status = %+v", st0)
	}

	srv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udp listen: %v", err)
	}
	defer srv.Close()
	saddr := srv.LocalAddr().(*net.UDPAddr)
	var clients []*net.UDPConn
	var clientPorts []int
	clientPortSet := make(map[int]bool, costAFPacketFlows)
	for i := 0; i < costAFPacketFlows; i++ {
		cli, err := net.DialUDP("udp4", nil, saddr)
		if err != nil {
			t.Fatalf("udp dial %d: %v", i, err)
		}
		port := cli.LocalAddr().(*net.UDPAddr).Port
		if clientPortSet[port] {
			t.Fatalf("duplicate client UDP port %d", port)
		}
		clientPortSet[port] = true
		clientPorts = append(clientPorts, port)
		clients = append(clients, cli)
	}

	payload := bytes.Repeat([]byte("a"), costAFPacketPayloadLen)
	sendStartSnap := takeCostSnapshot()
	sendStart := time.Now()
	perClientSent := make([]int, costAFPacketFlows)
	sent := 0
	var visibleAt time.Time
	for round := 0; round < costAFPacketDatagrams && visibleAt.IsZero(); round++ {
		for i, cli := range clients {
			if _, err := cli.Write(payload); err != nil {
				t.Fatalf("UDP write round %d: %v", round, err)
			}
			perClientSent[i]++
			sent++
		}
		// Short bounded poll before the next round: a virtualized kernel
		// can drop one tap copy, so a bounded retry round is allowed but
		// every flow still carries exactly costAFPacketDatagrams packets.
		pollUntil := time.Now().Add(5 * time.Millisecond)
		for time.Now().Before(pollUntil) {
			if tb.Stats().Active >= costAFPacketFlows {
				visibleAt = time.Now()
				break
			}
			time.Sleep(250 * time.Microsecond)
		}
		if visibleAt.IsZero() {
			time.Sleep(time.Millisecond)
		}
	}
	if visibleAt.IsZero() {
		if err := waitCostActive(tb, costAFPacketFlows, 2*time.Second); err != nil {
			t.Fatalf("AF_PACKET flow visibility: %v", err)
		}
		visibleAt = time.Now()
	}
	visibleLatency := visibleAt.Sub(sendStart)
	for {
		any := false
		for i, cli := range clients {
			if perClientSent[i] >= costAFPacketDatagrams {
				continue
			}
			if _, err := cli.Write(payload); err != nil {
				t.Fatalf("UDP write fill: %v", err)
			}
			perClientSent[i]++
			sent++
			any = true
		}
		if !any {
			break
		}
		time.Sleep(time.Millisecond)
	}
	sendWall := time.Since(sendStart)
	time.Sleep(50 * time.Millisecond)
	for _, cli := range clients {
		_ = cli.Close()
	}
	_ = srv.Close()
	// Expire the UDP entries so the table emits their aggregate counters.
	tb.Tick(time.Now().Add(UDPIdleTimeout + time.Second))
	endSnap := takeCostSnapshot()

	capturedPackets := 0
	var capturedBytes int64
	found := make(map[int]bool)
	for _, rec := range emitted {
		if rec.Proto != "udp" || rec.SrcIP != "127.0.0.1" || rec.DstIP != "127.0.0.1" || rec.DstPort != saddr.Port {
			continue
		}
		if !clientPortSet[rec.SrcPort] {
			continue
		}
		if found[rec.SrcPort] {
			t.Fatalf("duplicate AF_PACKET flow emitted for client port %d", rec.SrcPort)
		}
		found[rec.SrcPort] = true
		if rec.Direction != DirUnknown {
			t.Fatalf("AF_PACKET loopback direction = %q, want unknown", rec.Direction)
		}
		if rec.Sensor != SensorAFPacket {
			t.Fatalf("AF_PACKET sensor = %q", rec.Sensor)
		}
		if rec.State != StateExpired {
			t.Fatalf("AF_PACKET UDP timeout state = %q, want expired", rec.State)
		}
		if rec.Packets < 1 || rec.Packets > costAFPacketDatagrams {
			t.Fatalf("AF_PACKET captured packets %d outside 1..%d for client port %d", rec.Packets, costAFPacketDatagrams, rec.SrcPort)
		}
		capturedPackets += int(rec.Packets)
		capturedBytes += rec.Bytes
	}
	if len(found) != costAFPacketFlows {
		t.Fatalf("AF_PACKET emitted flows = %d, want %d", len(found), costAFPacketFlows)
	}
	st := tb.Stats()
	if st.SourceHealth != "ok" || st.Sampled != 0 || st.Dropped != 0 || st.BadRecord != 0 {
		t.Fatalf("AF_PACKET table stats = %+v", st)
	}
	missed := sent - capturedPackets
	if missed < 0 {
		t.Fatalf("captured packets %d exceed sent %d", capturedPackets, sent)
	}
	wall := endSnap.at.Sub(sendStartSnap.at)
	cpuMS := endSnap.deltaCPUms(sendStartSnap)
	payloadBytesSent := sent * costAFPacketPayloadLen
	t.Logf("PROBE af_packet: flows=%d active=%d sent_packets=%d captured_packets=%d missed_packets=%d payload_bytes_sent=%d captured_ip_bytes=%d flows_visible_latency=%.3fms send_wall_ms=%.3f total_wall_ms=%.3f cpu_ms=%.3f cpu_pct=%.2f cpu_source=%s rss_bytes=%d hwm_bytes=%d sampled=%d dropped=%d bad=%d source_health=%s counters=%s",
		costAFPacketFlows, st.Active, sent, capturedPackets, missed, payloadBytesSent, capturedBytes,
		float64(visibleLatency)/float64(time.Millisecond), float64(sendWall)/float64(time.Millisecond),
		float64(wall)/float64(time.Millisecond), cpuMS, costCPUPercent(cpuMS, wall), endSnap.cpuSource,
		endSnap.rssBytes, endSnap.hwmBytes, st.Sampled, st.Dropped, st.BadRecord, st.SourceHealth, st.Counters)
}

func runCostConntrackProbe(t *testing.T, acct string) {
	t.Helper()
	events := make(chan costEvent, 256)
	tb := NewTable(256, func(r Record) {
		events <- costEvent{rec: r, at: time.Now()}
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	baseSnap := takeCostSnapshot()
	if err := StartConntrackListener(ctx, tb); err != nil {
		t.Fatalf("start conntrack: %v", err)
	}
	listenerStart := time.Now()
	startSnap := takeCostSnapshot()
	wantCounters := "unavailable_acct_off"
	if acct == "1" {
		wantCounters = "conntrack_dump_refresh"
	}
	st := tb.Stats()
	if st.SourceHealth != "ok" || st.Counters != wantCounters || st.Sensor != SensorConntrack {
		t.Fatalf("conntrack source status = %+v, want ok/%s/%s", st, wantCounters, SensorConntrack)
	}
	if st.Active != 0 {
		t.Fatalf("initial conntrack active = %d, want 0 in clean netns", st.Active)
	}

	// Short flows: event ingest visibility and close-event latency.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("short listen: %v", err)
	}
	defer ln.Close()
	shortPort := ln.Addr().(*net.TCPAddr).Port
	shortPorts := make(map[int]bool, costShortFlows)
	shortSeen := make(map[int]int, costShortFlows)
	matchShort := func(rec Record) (int, bool) {
		return matchCostPair(rec, shortPort, shortPorts)
	}
	newLat := make([]time.Duration, 0, costShortFlows)
	shortCloseLat := make([]time.Duration, 0, costShortFlows)
	shortStart := time.Now()
	for i := 0; i < costShortFlows; i++ {
		dialStart := time.Now()
		cli, err := net.Dial("tcp4", ln.Addr().String())
		if err != nil {
			t.Fatalf("short dial %d: %v", i, err)
		}
		srv, err := ln.Accept()
		if err != nil {
			t.Fatalf("short accept %d: %v", i, err)
		}
		if err := waitCostActive(tb, 1, time.Second); err != nil {
			t.Fatalf("short flow %d ingest: %v", i, err)
		}
		newLat = append(newLat, time.Since(dialStart))
		cport := cli.LocalAddr().(*net.TCPAddr).Port
		shortPorts[cport] = true
		msg := bytes.Repeat([]byte("s"), 64)
		if _, err := cli.Write(msg); err != nil {
			t.Fatalf("short write %d: %v", i, err)
		}
		if _, err := io.ReadFull(srv, make([]byte, 64)); err != nil {
			t.Fatalf("short read %d: %v", i, err)
		}
		closeStart := time.Now()
		_ = cli.Close()
		_ = srv.Close()
		rec, at, err := waitCostClosed(events, matchShort, cport, shortSeen, 2*time.Second)
		if err != nil {
			t.Fatalf("short flow %d close: %v", i, err)
		}
		shortCloseLat = append(shortCloseLat, at.Sub(closeStart))
		if rec.Direction != DirUnknown {
			t.Fatalf("short loopback direction = %q, want unknown", rec.Direction)
		}
		if rec.Bytes != 0 || rec.Packets != 0 {
			t.Fatalf("short close event invented counters: %+v", rec)
		}
		assertCostNoCountersOnWire(t, rec)
		if err := waitCostIdle(tb, time.Second); err != nil {
			t.Fatalf("short flow %d idle: %v", i, err)
		}
	}
	shortSnap := takeCostSnapshot()
	shortStats := tb.Stats()
	shortWall := shortSnap.at.Sub(shortStart)

	// Held flows across one scheduled 5 s refresh, with one payload update
	// per flow before the dump. This includes netlink event handling, the
	// periodic dump merge and the health loop housekeeping.
	holdLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("hold listen: %v", err)
	}
	defer holdLn.Close()
	holdPort := holdLn.Addr().(*net.TCPAddr).Port
	type costHeldConn struct {
		cli        net.Conn
		srv        net.Conn
		clientPort int
	}
	held := make([]costHeldConn, 0, costHoldFlows)
	heldPorts := make(map[int]bool, costHoldFlows)
	defer func() {
		for _, h := range held {
			_ = h.cli.Close()
			_ = h.srv.Close()
		}
	}()
	for i := 0; i < costHoldFlows; i++ {
		cli, err := net.Dial("tcp4", holdLn.Addr().String())
		if err != nil {
			t.Fatalf("hold dial %d: %v", i, err)
		}
		srv, err := holdLn.Accept()
		if err != nil {
			t.Fatalf("hold accept %d: %v", i, err)
		}
		cport := cli.LocalAddr().(*net.TCPAddr).Port
		heldPorts[cport] = true
		msg := bytes.Repeat([]byte("h"), 512)
		if _, err := cli.Write(msg); err != nil {
			t.Fatalf("hold write %d: %v", i, err)
		}
		if _, err := io.ReadFull(srv, make([]byte, 512)); err != nil {
			t.Fatalf("hold read %d: %v", i, err)
		}
		held = append(held, costHeldConn{cli: cli, srv: srv, clientPort: cport})
	}
	if err := waitCostActive(tb, costHoldFlows, 2*time.Second); err != nil {
		t.Fatalf("held flows ingest: %v", err)
	}
	holdStartSnap := takeCostSnapshot()
	updates := 0
	for _, h := range held {
		if _, err := h.cli.Write(bytes.Repeat([]byte("u"), 64)); err != nil {
			t.Fatalf("update write port %d: %v", h.clientPort, err)
		}
		if _, err := io.ReadFull(h.srv, make([]byte, 64)); err != nil {
			t.Fatalf("update read port %d: %v", h.clientPort, err)
		}
		updates++
	}
	// Let the update events reach the receiver before opening the idle
	// refresh window that contains the scheduled 5 s dump.
	time.Sleep(250 * time.Millisecond)
	updateSnap := takeCostSnapshot()
	target := listenerStart.Add(conntrackRefreshInterval + 700*time.Millisecond)
	if wait := time.Until(target); wait > 0 {
		time.Sleep(wait)
	}
	refreshSnap := takeCostSnapshot()
	refreshWall := refreshSnap.at.Sub(holdStartSnap.at)
	updateWall := updateSnap.at.Sub(holdStartSnap.at)
	dumpWindowWall := refreshSnap.at.Sub(updateSnap.at)
	activeHold := tb.Stats().Active
	if activeHold != costHoldFlows {
		t.Fatalf("held active = %d, want %d", activeHold, costHoldFlows)
	}
	kernelCT := readCostTrim("/proc/sys/net/netfilter/nf_conntrack_count")

	// Close all held flows and verify counters and close latency.
	matchHeld := func(rec Record) (int, bool) {
		return matchCostPair(rec, holdPort, heldPorts)
	}
	heldSeen := make(map[int]int, costHoldFlows)
	heldCloseLat := make([]time.Duration, 0, costHoldFlows)
	countersPresent, countersAbsent := 0, 0
	closeLoopStart := time.Now()
	for _, h := range held {
		closeStart := time.Now()
		_ = h.cli.Close()
		_ = h.srv.Close()
		rec, at, err := waitCostClosed(events, matchHeld, h.clientPort, heldSeen, 2*time.Second)
		if err != nil {
			t.Fatalf("held close port %d: %v", h.clientPort, err)
		}
		heldCloseLat = append(heldCloseLat, at.Sub(closeStart))
		if rec.Direction != DirUnknown {
			t.Fatalf("held loopback direction = %q, want unknown", rec.Direction)
		}
		if acct == "1" {
			if rec.Bytes <= 512 || rec.Packets < 4 {
				t.Fatalf("acct=1 closed counters look wrong: bytes=%d packets=%d", rec.Bytes, rec.Packets)
			}
			countersPresent++
		} else {
			if rec.Bytes != 0 || rec.Packets != 0 {
				t.Fatalf("acct=0 invented counters: bytes=%d packets=%d", rec.Bytes, rec.Packets)
			}
			assertCostNoCountersOnWire(t, rec)
			countersAbsent++
		}
	}
	closeLoopWall := time.Since(closeLoopStart)
	closeLoopSnap := takeCostSnapshot()
	if err := waitCostIdle(tb, time.Second); err != nil {
		t.Fatalf("held flows idle: %v", err)
	}
	// Give destroy notifications a short window to detect duplicates.
	dupTimer := time.NewTimer(400 * time.Millisecond)
drain:
	for {
		select {
		case ev := <-events:
			if port, ok := matchHeld(ev.rec); ok {
				heldSeen[port]++
				dupTimer.Stop()
				t.Fatalf("duplicate closed record after destroy for client port %d", port)
			}
		case <-dupTimer.C:
			break drain
		}
	}
	finalSnap := takeCostSnapshot()
	st = tb.Stats()
	if st.Active != 0 || st.SourceHealth != "ok" || st.Counters != wantCounters {
		t.Fatalf("final conntrack status = %+v", st)
	}
	if st.Sampled != 0 || st.Dropped != 0 || st.BadRecord != 0 {
		t.Fatalf("conntrack unexpected table stats: %+v", st)
	}
	wantEmitted := int64(costShortFlows + costHoldFlows)
	if st.Emitted != wantEmitted {
		t.Fatalf("emitted closed records = %d, want %d", st.Emitted, wantEmitted)
	}

	shortCPU := shortSnap.deltaCPUms(startSnap)
	updateCPU := updateSnap.deltaCPUms(holdStartSnap)
	dumpWindowCPU := refreshSnap.deltaCPUms(updateSnap)
	closeLoopCPU := closeLoopSnap.deltaCPUms(refreshSnap)
	t.Logf("PROBE conntrack_short: acct=%s flows=%d new_visibility[%s] close_latency[%s] wall_ms=%.3f cpu_ms=%.3f cpu_pct=%.2f rss_bytes=%d hwm_bytes=%d short_emitted=%d counters_absent=%d sampled=%d dropped=%d bad=%d source_health=%s",
		acct, costShortFlows, summarizeCostLatency(newLat), summarizeCostLatency(shortCloseLat),
		float64(shortWall)/float64(time.Millisecond), shortCPU, costCPUPercent(shortCPU, shortWall),
		shortSnap.rssBytes, shortSnap.hwmBytes, shortStats.Emitted, len(shortSeen), shortStats.Sampled, shortStats.Dropped, shortStats.BadRecord, shortStats.SourceHealth)
	t.Logf("PROBE conntrack_update: acct=%s held_flows=%d updates=%d update_wall_ms=%.3f cpu_ms=%.3f cpu_pct=%.2f rss_delta_bytes=%d source_health=%s",
		acct, costHoldFlows, updates, float64(updateWall)/float64(time.Millisecond), updateCPU,
		costCPUPercent(updateCPU, updateWall), updateSnap.rssBytes-holdStartSnap.rssBytes, tb.Stats().SourceHealth)
	t.Logf("PROBE conntrack_refresh: acct=%s held_flows=%d refresh_wait_ms=%.3f window_ms=%.3f window_cpu_ms=%.3f window_cpu_pct=%.2f total_phase_cpu_ms=%.3f total_phase_cpu_pct=%.2f cpu_source=%s rss_delta_bytes=%d rss_bytes=%d hwm_bytes=%d refresh_interval=%s counters_mode=%s kernel_conntrack_count=%s",
		acct, costHoldFlows, float64(refreshWall)/float64(time.Millisecond), float64(dumpWindowWall)/float64(time.Millisecond),
		dumpWindowCPU, costCPUPercent(dumpWindowCPU, dumpWindowWall),
		updateCPU+dumpWindowCPU, costCPUPercent(updateCPU+dumpWindowCPU, refreshWall), refreshSnap.cpuSource,
		refreshSnap.rssBytes-holdStartSnap.rssBytes, refreshSnap.rssBytes, refreshSnap.hwmBytes,
		conntrackRefreshInterval, wantCounters, kernelCT)
	t.Logf("PROBE conntrack_close: acct=%s flows=%d close_latency[%s] close_loop_wall_ms=%.3f close_loop_cpu_ms=%.3f close_loop_cpu_pct=%.2f drain_cpu_ms=%.3f counters_present=%d counters_absent=%d duplicates=0 final_active=%d final_emitted=%d source_health=%s total_cpu_ms=%.3f",
		acct, costHoldFlows, summarizeCostLatency(heldCloseLat), float64(closeLoopWall)/float64(time.Millisecond),
		closeLoopCPU, costCPUPercent(closeLoopCPU, closeLoopWall), finalSnap.deltaCPUms(closeLoopSnap),
		countersPresent, countersAbsent,
		st.Active, st.Emitted, st.SourceHealth, finalSnap.deltaCPUms(baseSnap))
}
