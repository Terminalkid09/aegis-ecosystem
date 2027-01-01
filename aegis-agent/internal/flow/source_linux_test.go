//go:build linux

package flow

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func dumpLiveTable(t *testing.T, tb *Table) {
	t.Helper()
	tb.mu.Lock()
	defer tb.mu.Unlock()
	t.Logf("live table entries=%d stats=%+v", len(tb.entries), tb.stats)
	for _, ent := range tb.entries {
		if ent.rec.Sensor == SensorAFPacket {
			t.Logf("afpacket entry: %+v", ent.rec)
		}
	}
}

func tableEntry(tb *Table, match func(Record) bool, timeout time.Duration) (Record, bool) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		tb.mu.Lock()
		for _, ent := range tb.entries {
			if match(ent.rec) {
				rec := ent.rec
				tb.mu.Unlock()
				return rec, true
			}
		}
		tb.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
	}
	return Record{}, false
}

func TestLinuxProcNetLiveLoopback(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skipf("listen: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		conn, err := net.Dial("tcp4", ln.Addr().String())
		if err != nil {
			return
		}
		defer conn.Close()
		time.Sleep(2 * time.Second)
	}()
	srv, err := ln.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	defer srv.Close()

	var emitted []Record
	tb := NewTable(16, func(r Record) { emitted = append(emitted, r) })
	// Force the /proc/net/tcp path even when nf_conntrack is readable.
	readFile := func(path string) ([]byte, error) {
		if path == "/proc/net/nf_conntrack" {
			return nil, os.ErrPermission
		}
		return os.ReadFile(path)
	}
	if _, err := PollProcOnce(readFile, tb, time.Now(), 5*time.Second); err != nil {
		t.Fatalf("PollProcOnce: %v", err)
	}
	rec, ok := tableEntry(tb, func(r Record) bool {
		return r.Proto == "tcp" && r.SrcIP == "127.0.0.1" && r.DstIP == "127.0.0.1" &&
			(r.SrcPort == port || r.DstPort == port)
	}, 200*time.Millisecond)
	if !ok {
		t.Fatalf("held loopback connection on port %d missing from proc snapshot", port)
	}
	if rec.Direction != DirUnknown {
		t.Errorf("proc loopback direction = %q, want unknown", rec.Direction)
	}
	if rec.State != StateEstablished {
		t.Errorf("proc loopback state = %q, want established", rec.State)
	}
	if rec.Bytes != 0 || rec.Packets != 0 {
		t.Errorf("proc snapshot invented counters: %+v", rec)
	}
	_ = clientDone
}

func TestLinuxConntrackLiveLoopback(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root/CAP_NET_ADMIN for conntrack netlink")
	}
	acct, err := os.ReadFile("/proc/sys/net/netfilter/nf_conntrack_acct")
	if err != nil || strings.TrimSpace(string(acct)) != "1" {
		t.Skip("nf_conntrack_acct is not enabled; conntrack counters are unavailable")
	}
	events := make(chan Record, 256)
	tb := NewTable(64, func(r Record) {
		select {
		case events <- r:
		default:
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := StartConntrackListener(ctx, tb); err != nil {
		t.Skipf("conntrack unavailable: %v", err)
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	client, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	srv, err := ln.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	if _, err := client.Write(bytes.Repeat([]byte("x"), 512)); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 512)
	if _, err := io.ReadFull(srv, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	// Hold the flow across one periodic dump so counters are refreshed
	// (event notifications never carry counters).
	time.Sleep(conntrackRefreshInterval + 700*time.Millisecond)
	closedAt := time.Now()
	_ = client.Close()
	_ = srv.Close()

	matched := func(rec Record) bool {
		return rec.Proto == "tcp" && rec.SrcIP == "127.0.0.1" && rec.DstIP == "127.0.0.1" &&
			(rec.SrcPort == port || rec.DstPort == port) && rec.State == StateClosed
	}
	deadline := time.After(2 * time.Second)
	for {
		select {
		case rec := <-events:
			if !matched(rec) {
				continue
			}
			if rec.Direction != DirUnknown {
				t.Fatalf("conntrack loopback direction = %q, want unknown", rec.Direction)
			}
			if rec.Bytes <= 512 || rec.Packets < 4 {
				t.Fatalf("conntrack closed flow counters look wrong: %+v", rec)
			}
			if elapsed := time.Since(closedAt); elapsed > 2*time.Second {
				t.Fatalf("conntrack close took %v, want prompt close after FIN both ways", elapsed)
			}
			// A later destroy notification for the same entry must not
			// emit a duplicate zero-counter closed flow.
			dupDeadline := time.After(3 * time.Second)
			for {
				select {
				case dup := <-events:
					if matched(dup) {
						t.Fatalf("duplicate closed record after destroy: %+v", dup)
					}
				case <-dupDeadline:
					return
				}
			}
		case <-deadline:
			t.Fatalf("no closed conntrack record for loopback port %d", port)
		}
	}
}

func TestLinuxAFPacketLiveAllInterfaces(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root/CAP_NET_RAW for AF_PACKET")
	}
	tb := NewTable(64, func(Record) {})
	tb.SetLocalIPs(DiscoverLocalIPs())
	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		time.Sleep(100 * time.Millisecond)
	}()
	if err := StartAFPacketListener(ctx, tb); err != nil {
		t.Skipf("AF_PACKET unavailable: %v", err)
	}
	time.Sleep(100 * time.Millisecond)

	// Loopback UDP datagram: captured once (outgoing loopback copy
	// filtered), with IP length 20+8+1000 = 1028. A virtualized kernel
	// can drop a single AF_PACKET tap copy under load, so probe on new
	// ports repeatedly; a duplicate copy still fails the count.
	var loop Record
	var serverPort int
	captured := false
	for attempt := 0; attempt < 6 && !captured; attempt++ {
		srv, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("udp listen: %v", err)
		}
		serverPort = srv.LocalAddr().(*net.UDPAddr).Port
		cli, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: serverPort})
		if err != nil {
			_ = srv.Close()
			t.Fatalf("udp dial: %v", err)
		}
		clientPort := cli.LocalAddr().(*net.UDPAddr).Port
		_, werr := cli.Write(make([]byte, 1000))
		if werr != nil {
			_ = cli.Close()
			_ = srv.Close()
			t.Fatalf("udp write: %v", werr)
		}
		loop, captured = tableEntry(tb, func(r Record) bool {
			return r.Proto == "udp" && r.SrcIP == "127.0.0.1" && r.DstIP == "127.0.0.1" &&
				r.SrcPort == clientPort && r.DstPort == serverPort
		}, time.Second)
		_ = cli.Close()
		_ = srv.Close()
	}
	if !captured {
		dumpLiveTable(t, tb)
		t.Fatal("loopback UDP datagram not captured")
	}
	if loop.Packets != 1 || loop.Bytes != 1028 {
		t.Fatalf("loopback datagram captured %d times / %d bytes, want once / 1028", loop.Packets, loop.Bytes)
	}
	if loop.Direction != DirUnknown {
		t.Fatalf("loopback direction = %q, want unknown", loop.Direction)
	}

	// Non-loopback UDP datagram proves the socket is bound to all
	// interfaces, not only lo.
	if !hasNonLoopbackIPv4() {
		t.Skip("no non-loopback IPv4 interface in this environment")
	}
	probeIP := defaultGatewayIPv4()
	if probeIP == "" {
		t.Skip("no IPv4 default gateway for external capture check")
	}
	var remote Record
	captured = false
	for attempt := 0; attempt < 6 && !captured; attempt++ {
		ext, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.ParseIP(probeIP), Port: 9})
		if err != nil {
			t.Skipf("no route for external capture check: %v", err)
		}
		extPort := ext.LocalAddr().(*net.UDPAddr).Port
		_, werr := ext.Write(make([]byte, 200))
		if werr != nil {
			_ = ext.Close()
			t.Skipf("external UDP write: %v", werr)
		}
		remote, captured = tableEntry(tb, func(r Record) bool {
			return r.Proto == "udp" && r.DstIP == probeIP && r.SrcPort == extPort
		}, time.Second)
		_ = ext.Close()
	}
	if !captured {
		dumpLiveTable(t, tb)
		t.Fatal("external UDP datagram not captured (socket bound only to loopback?)")
	}
	if remote.SrcIP == "127.0.0.1" {
		t.Fatalf("external capture source = %q, want host non-loopback address", remote.SrcIP)
	}
	if remote.Packets != 1 || remote.Bytes != 228 {
		t.Fatalf("external datagram captured %d times / %d bytes, want once / 228", remote.Packets, remote.Bytes)
	}
	if remote.Direction != DirOutbound {
		t.Fatalf("external direction = %q, want outbound", remote.Direction)
	}
}

// defaultGatewayIPv4 reads the IPv4 default gateway from /proc/net/route.
// Live capture probes use a routable on-link next hop instead of TEST-NET
// addresses so a stale ARP entry cannot hide a single AF_PACKET probe.
func defaultGatewayIPv4() string {
	data, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n")[1:] {
		fields := strings.Fields(line)
		if len(fields) < 8 || fields[1] != "00000000" || fields[7] != "00000000" {
			continue
		}
		raw := fields[2]
		if len(raw) != 8 {
			continue
		}
		b := make([]byte, 4)
		for i := 0; i < 4; i++ {
			var v byte
			if _, err := fmt.Sscanf(raw[i*2:i*2+2], "%02x", &v); err != nil {
				return ""
			}
			b[3-i] = v
		}
		return net.IPv4(b[0], b[1], b[2], b[3]).String()
	}
	return ""
}

func hasNonLoopbackIPv4() bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil {
				return true
			}
		}
	}
	return false
}

func TestLinuxConntrackLiveNoAccounting(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root/CAP_NET_ADMIN for conntrack netlink")
	}
	acct, err := os.ReadFile("/proc/sys/net/netfilter/nf_conntrack_acct")
	if err != nil || strings.TrimSpace(string(acct)) != "0" {
		t.Skip("requires nf_conntrack_acct=0 (run in a separate test container)")
	}
	if !conntrackHooksActiveInNetns() {
		t.Skip("conntrack hooks are not active in this netns")
	}
	events := make(chan Record, 64)
	tb := NewTable(64, func(r Record) {
		select {
		case events <- r:
		default:
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := StartConntrackListener(ctx, tb); err != nil {
		t.Skipf("conntrack unavailable: %v", err)
	}
	if st := tb.Stats(); st.SourceHealth != "ok" || st.Counters != "unavailable_acct_off" {
		t.Fatalf("source status health=%q counters=%q, want ok/unavailable_acct_off", st.SourceHealth, st.Counters)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	client, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	srv, err := ln.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	if _, err := client.Write(bytes.Repeat([]byte("y"), 256)); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 256)
	if _, err := io.ReadFull(srv, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	_ = client.Close()
	_ = srv.Close()

	matched := func(rec Record) bool {
		return rec.Proto == "tcp" && rec.SrcIP == "127.0.0.1" && rec.DstIP == "127.0.0.1" &&
			(rec.SrcPort == port || rec.DstPort == port) && rec.State == StateClosed
	}
	deadline := time.After(3 * time.Second)
	for {
		select {
		case rec := <-events:
			if !matched(rec) {
				continue
			}
			if rec.Bytes != 0 || rec.Packets != 0 {
				t.Fatalf("no-acct conntrack invented counters: %+v", rec)
			}
			raw, err := json.Marshal(rec.ToEvent("a1", "host", "linux", "dev", time.Now()))
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if strings.Contains(string(raw), `"flow_bytes"`) || strings.Contains(string(raw), `"flow_packets"`) {
				t.Fatalf("no-acct event contains zeroed counters: %s", raw)
			}
			return
		case <-deadline:
			t.Fatalf("no closed conntrack record without accounting for port %d", port)
		}
	}
}

func conntrackHooksActiveInNetns() bool {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return false
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := net.Dial("tcp4", ln.Addr().String())
		if err != nil {
			return
		}
		defer conn.Close()
		time.Sleep(250 * time.Millisecond)
	}()
	srv, err := ln.Accept()
	if err != nil {
		return false
	}
	defer srv.Close()
	time.Sleep(100 * time.Millisecond)
	data, err := os.ReadFile("/proc/net/nf_conntrack")
	active := err == nil && strings.TrimSpace(string(data)) != ""
	if !active {
		active = conntrackNetlinkActive()
	}
	<-done
	return active
}

// conntrackNetlinkActive is the portable fallback for kernels built without
// CONFIG_NF_CONNTRACK_PROCFS: it asks ctnetlink for a dump and reports
// whether the loopback flow exists in conntrack. Test-only helper.
func conntrackNetlinkActive() bool {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_NETFILTER)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return false
	}
	tv := unix.NsecToTimeval(int64(500 * time.Millisecond))
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	if err := unix.Sendto(fd, conntrackDumpRequest(), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return false
	}
	buf := make([]byte, 65535)
	for attempt := 0; attempt < 8; attempt++ {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return false
		}
		for _, msg := range SplitNetlinkMessages(buf[:n]) {
			if len(msg) >= 6 && binary.LittleEndian.Uint16(msg[4:6]) == nlMsgDone {
				return false
			}
			if _, ok := ParseConntrackMessage(msg); ok {
				return true
			}
		}
	}
	return false
}

func TestLinuxConntrackLivenessFallback(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root/CAP_NET_ADMIN for conntrack netlink")
	}
	if conntrackHooksActiveInNetns() {
		t.Skip("conntrack hooks are active in this netns; run in a clean netns without an iptables/nft conntrack rule")
	}
	oldRefresh, oldHealth, oldGrace, oldThreshold, oldPoll, oldHandshake :=
		conntrackRefreshInterval, conntrackHealthInterval, conntrackNoEventGrace,
		conntrackTrafficPacketThreshold, conntrackFallbackPollInterval, conntrackHandshakeTimeout
	conntrackRefreshInterval = 300 * time.Millisecond
	conntrackHealthInterval = 150 * time.Millisecond
	conntrackNoEventGrace = 2
	conntrackTrafficPacketThreshold = 4
	conntrackFallbackPollInterval = 200 * time.Millisecond
	conntrackHandshakeTimeout = time.Second
	defer func() {
		conntrackRefreshInterval, conntrackHealthInterval, conntrackNoEventGrace =
			oldRefresh, oldHealth, oldGrace
		conntrackTrafficPacketThreshold, conntrackFallbackPollInterval, conntrackHandshakeTimeout =
			oldThreshold, oldPoll, oldHandshake
	}()

	runTraffic := func(ctx context.Context, stop <-chan struct{}) (int, net.Listener, net.Conn, net.Conn) {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		client, err := net.Dial("tcp4", ln.Addr().String())
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		srv, err := ln.Accept()
		if err != nil {
			t.Fatalf("accept: %v", err)
		}
		go func() {
			buf := make([]byte, 64)
			ticker := time.NewTicker(50 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-stop:
					return
				case <-ticker.C:
					_, _ = client.Write([]byte("probe-packet"))
					_ = srv.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
					_, _ = srv.Read(buf)
				}
			}
		}()
		return port, ln, client, srv
	}

	t.Run("disabled", func(t *testing.T) {
		tb := NewTable(32, func(Record) {})
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		sensor, started := StartSourcesWithOptions(ctx, tb, SourceOptions{DisableFallback: true})
		if sensor != SensorConntrack || !started {
			t.Fatalf("source = %q started=%t, want conntrack", sensor, started)
		}
		stop := make(chan struct{})
		_, ln, client, srv := runTraffic(ctx, stop)
		defer ln.Close()
		defer client.Close()
		defer srv.Close()
		deadline := time.Now().Add(3 * time.Second)
		var st Stats
		for time.Now().Before(deadline) {
			st = tb.Stats()
			if st.SourceHealth == "degraded" {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if st.SourceHealth != "degraded" || st.SourceReason != "conntrack_no_events_with_traffic" || st.SourceFallback != "" {
			t.Fatalf("disabled fallback status health=%q reason=%q fallback=%q", st.SourceHealth, st.SourceReason, st.SourceFallback)
		}
		time.Sleep(300 * time.Millisecond)
		if got := tb.Stats().Active; got != 0 {
			t.Fatalf("fallback-disabled table has %d active proc entries, want 0", got)
		}
		close(stop)
	})

	t.Run("active", func(t *testing.T) {
		tb := NewTable(32, func(Record) {})
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		sensor, started := StartSourcesWithOptions(ctx, tb, SourceOptions{})
		if sensor != SensorConntrack || !started {
			t.Fatalf("source = %q started=%t, want conntrack", sensor, started)
		}
		stop := make(chan struct{})
		port, ln, client, srv := runTraffic(ctx, stop)
		defer ln.Close()
		defer client.Close()
		defer srv.Close()
		deadline := time.Now().Add(4 * time.Second)
		var st Stats
		for time.Now().Before(deadline) {
			st = tb.Stats()
			if st.SourceHealth == "degraded" && st.SourceFallback == SensorProc {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if st.SourceHealth != "degraded" || st.SourceFallback != SensorProc || st.Sensor != SensorProc {
			t.Fatalf("active fallback status health=%q fallback=%q sensor=%q", st.SourceHealth, st.SourceFallback, st.Sensor)
		}
		if _, ok := tableEntry(tb, func(r Record) bool {
			return r.Sensor == SensorProc && (r.SrcPort == port || r.DstPort == port)
		}, 2*time.Second); !ok {
			t.Fatal("proc fallback did not observe the live loopback flow")
		}
		close(stop)
	})
}

func sourceStackMarkerCount(marker string) int {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	return strings.Count(string(buf[:n]), marker)
}

func openFDCount() int {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return -1
	}
	return len(entries)
}

func TestLinuxSourceStopReleasesWorkers(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root/CAP_NET_RAW for live sources")
	}
	waitMarker := func(marker string, baseline int, running bool, timeout time.Duration) (int, bool) {
		deadline := time.Now().Add(timeout)
		for {
			count := sourceStackMarkerCount(marker)
			if (running && count > baseline) || (!running && count <= baseline) {
				return count, true
			}
			if time.Now().After(deadline) {
				return count, false
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	drainMarker := func(marker string) int {
		deadline := time.Now().Add(2 * time.Second)
		for {
			count := sourceStackMarkerCount(marker)
			if count == 0 || time.Now().After(deadline) {
				return count
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	t.Run("af_packet", func(t *testing.T) {
		marker := "internal/flow.startAFPacketListener"
		if count := drainMarker(marker); count != 0 {
			t.Fatalf("existing AF_PACKET workers did not stop before test: %d", count)
		}
		baseline := sourceStackMarkerCount(marker)

		fdBefore := openFDCount()
		for cycle := 0; cycle < 3; cycle++ {
			ctx, cancel := context.WithCancel(context.Background())
			tb := NewTable(16, func(Record) {})
			if err := startAFPacketListener(ctx, tb, false); err != nil {
				cancel()
				t.Skipf("AF_PACKET unavailable: %v", err)
			}
			startWait := time.Now()
			if _, ok := waitMarker(marker, baseline, true, time.Second); !ok {
				cancel()
				t.Fatalf("cycle %d: AF_PACKET worker did not start", cycle)
			}
			startElapsed := time.Since(startWait)
			startCancel := time.Now()
			cancel()
			if count, ok := waitMarker(marker, baseline, false, 2*time.Second); !ok {
				t.Fatalf("cycle %d: AF_PACKET workers still running after cancel (count=%d)", cycle, count)
			}
			elapsed := time.Since(startCancel)
			t.Logf("TIMING af_packet cycle=%d start_wait=%v stop=%v threshold=1500ms", cycle, startElapsed, elapsed)
			if elapsed > 1500*time.Millisecond {
				t.Fatalf("cycle %d: AF_PACKET stop took %v with a bounded recv timeout", cycle, elapsed)
			}
		}
		if fdBefore >= 0 {
			if fdAfter := openFDCount(); fdAfter > fdBefore+2 {
				t.Fatalf("AF_PACKET stop/restart leaked descriptors: before=%d after=%d", fdBefore, fdAfter)
			}
		}
	})

	t.Run("conntrack", func(t *testing.T) {
		marker := "internal/flow.startConntrackListener"
		if count := drainMarker(marker); count != 0 {
			t.Fatalf("existing conntrack workers did not stop before test: %d", count)
		}
		baseline := sourceStackMarkerCount(marker)
		fdBefore := openFDCount()
		ctx, cancel := context.WithCancel(context.Background())
		tb := NewTable(16, func(Record) {})
		if err := startConntrackListener(ctx, tb, false); err != nil {
			cancel()
			t.Skipf("conntrack unavailable: %v", err)
		}
		startWait := time.Now()
		if _, ok := waitMarker(marker, baseline, true, time.Second); !ok {
			cancel()
			t.Fatal("conntrack workers did not start")
		}
		startElapsed := time.Since(startWait)
		startCancel := time.Now()
		cancel()
		if count, ok := waitMarker(marker, baseline, false, 2*time.Second); !ok {
			t.Fatalf("conntrack workers still running after cancel (count=%d)", count)
		}
		elapsed := time.Since(startCancel)
		t.Logf("TIMING conntrack start_wait=%v stop=%v threshold=1500ms", startElapsed, elapsed)
		if elapsed > 1500*time.Millisecond {
			t.Fatalf("conntrack stop took %v with a bounded recv timeout", elapsed)
		}
		if fdBefore >= 0 {
			if fdAfter := openFDCount(); fdAfter > fdBefore+2 {
				t.Fatalf("conntrack stop leaked descriptors: before=%d after=%d", fdBefore, fdAfter)
			}
		}
	})
}

func buildDNSQuery(qname string) []byte {
	msg := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(qname, ".") {
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	return append(msg, 0, 0, 1, 0, 1)
}

func TestLinuxAFPacketLiveDNSCorrelation(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root/CAP_NET_RAW for AF_PACKET")
	}
	if !hasNonLoopbackIPv4() {
		t.Skip("no non-loopback IPv4 interface in this environment")
	}
	probeIP := defaultGatewayIPv4()
	if probeIP == "" {
		t.Skip("no IPv4 default gateway for DNS capture check")
	}
	var tb *Table
	var clientIP string
	pending := false
	for attempt := 0; attempt < 6 && !pending; attempt++ {
		ctx, cancel := context.WithCancel(context.Background())
		cur := NewTable(32, func(Record) {})
		if err := StartAFPacketListener(ctx, cur); err != nil {
			cancel()
			t.Skipf("AF_PACKET unavailable: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
		resolver, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.ParseIP(probeIP), Port: 53})
		if err != nil {
			cancel()
			t.Skipf("no route for DNS capture check: %v", err)
		}
		cur.SetLocalIPs([]string{resolver.LocalAddr().(*net.UDPAddr).IP.String()})
		clientIP = resolver.LocalAddr().(*net.UDPAddr).IP.String()
		if _, err := resolver.Write(buildDNSQuery("live-dns.example")); err != nil {
			_ = resolver.Close()
			cancel()
			t.Skipf("DNS write: %v", err)
		}
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			cur.mu.Lock()
			pending = len(cur.dnsPend[clientIP]) > 0
			cur.mu.Unlock()
			if pending {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		_ = resolver.Close()
		if pending {
			tb = cur
			t.Cleanup(func() {
				cancel()
				time.Sleep(100 * time.Millisecond)
			})
			break
		}
		cancel()
		time.Sleep(100 * time.Millisecond)
	}
	if !pending {
		t.Fatalf("AF_PACKET did not observe live DNS query from %s", clientIP)
	}
	var rec Record
	ok := false
	for attempt := 0; attempt < 6 && !ok; attempt++ {
		dataConn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.ParseIP(probeIP), Port: 443})
		if err != nil {
			t.Skipf("no route for flow capture check: %v", err)
		}
		dataPort := dataConn.LocalAddr().(*net.UDPAddr).Port
		if _, err := dataConn.Write([]byte("x")); err != nil {
			_ = dataConn.Close()
			t.Skipf("data write: %v", err)
		}
		rec, ok = tableEntry(tb, func(r Record) bool {
			return r.Sensor == SensorAFPacket && r.DstIP == probeIP && r.DstPort == 443 &&
				r.SrcPort == dataPort
		}, time.Second)
		_ = dataConn.Close()
	}
	if !ok {
		dumpLiveTable(t, tb)
		t.Fatal("AF_PACKET did not observe outbound flow after DNS query")
	}
	if rec.DNSQname != "live-dns.example" {
		t.Fatalf("live DNS correlation qname = %q, want live-dns.example", rec.DNSQname)
	}
	if tb.Stats().DNSCorrelated == 0 {
		t.Fatal("live DNS correlation not counted")
	}
}

func TestLinuxConntrackLiveShortFlowBeforeRefresh(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root/CAP_NET_ADMIN for conntrack netlink")
	}
	acct, err := os.ReadFile("/proc/sys/net/netfilter/nf_conntrack_acct")
	if err != nil || strings.TrimSpace(string(acct)) != "1" {
		t.Skip("requires nf_conntrack_acct=1")
	}
	if !conntrackHooksActiveInNetns() {
		t.Skip("conntrack hooks are not active in this netns")
	}
	events := make(chan Record, 64)
	tb := NewTable(64, func(r Record) {
		select {
		case events <- r:
		default:
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := StartConntrackListener(ctx, tb); err != nil {
		t.Skipf("conntrack unavailable: %v", err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	client, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	srv, err := ln.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	if _, err := client.Write([]byte("short-flow")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 32)
	if _, err := io.ReadFull(srv, buf[:10]); err != nil {
		t.Fatalf("read: %v", err)
	}
	_ = client.Close()
	_ = srv.Close()

	matched := func(rec Record) bool {
		return rec.Proto == "tcp" && rec.SrcIP == "127.0.0.1" && rec.DstIP == "127.0.0.1" &&
			(rec.SrcPort == port || rec.DstPort == port) && rec.State == StateClosed
	}
	deadline := time.After(2 * time.Second)
	for {
		select {
		case rec := <-events:
			if !matched(rec) {
				continue
			}
			if rec.Bytes != 0 || rec.Packets != 0 {
				t.Fatalf("short flow before first dump had counters %d/%d, want unknown", rec.Bytes, rec.Packets)
			}
			raw, err := json.Marshal(rec.ToEvent("a1", "host", "linux", "dev", time.Now()))
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if strings.Contains(string(raw), `"flow_bytes"`) || strings.Contains(string(raw), `"flow_packets"`) {
				t.Fatalf("short-flow event contains zeroed counters: %s", raw)
			}
			return
		case <-deadline:
			t.Fatalf("no closed record for short flow on port %d", port)
		}
	}
}

func TestLinuxStartSourcesStartupProcFallbackStatus(t *testing.T) {
	tb := NewTable(16, func(Record) {})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	sensor, started := StartSourcesWithOptions(ctx, tb, SourceOptions{})
	if started {
		t.Skipf("push source available (%s); startup proc fallback branch not exercised", sensor)
	}
	if sensor != SensorProc {
		t.Fatalf("startup fallback sensor = %q, want proc", sensor)
	}
	st := tb.Stats()
	if st.Sensor != SensorProc || st.SourceHealth != "degraded" || st.SourceReason != "push_sources_unavailable" ||
		st.SourceFallback != SensorProc || st.Counters != "unavailable" {
		t.Fatalf("startup fallback status = %+v, want degraded push_sources_unavailable with proc fallback", st)
	}
}
