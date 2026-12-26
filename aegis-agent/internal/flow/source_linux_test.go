//go:build linux

package flow

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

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
	var emitted []Record
	tb := NewTable(64, func(r Record) { emitted = append(emitted, r) })
	tb.SetLocalIPs(DiscoverLocalIPs())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := StartAFPacketListener(ctx, tb); err != nil {
		t.Skipf("AF_PACKET unavailable: %v", err)
	}
	time.Sleep(100 * time.Millisecond)

	// One loopback UDP datagram: captured once (outgoing loopback copy
	// filtered), with IP length 20+8+1000 = 1028.
	srv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udp listen: %v", err)
	}
	defer srv.Close()
	serverPort := srv.LocalAddr().(*net.UDPAddr).Port
	cli, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: serverPort})
	if err != nil {
		t.Fatalf("udp dial: %v", err)
	}
	defer cli.Close()
	clientPort := cli.LocalAddr().(*net.UDPAddr).Port
	if _, err := cli.Write(make([]byte, 1000)); err != nil {
		t.Fatalf("udp write: %v", err)
	}
	loop, ok := tableEntry(tb, func(r Record) bool {
		return r.Proto == "udp" && r.SrcIP == "127.0.0.1" && r.DstIP == "127.0.0.1" &&
			r.SrcPort == clientPort && r.DstPort == serverPort
	}, 2*time.Second)
	if !ok {
		t.Fatal("loopback UDP datagram not captured")
	}
	if loop.Packets != 1 || loop.Bytes != 1028 {
		t.Fatalf("loopback datagram captured %d times / %d bytes, want once / 1028", loop.Packets, loop.Bytes)
	}
	if loop.Direction != DirUnknown {
		t.Fatalf("loopback direction = %q, want unknown", loop.Direction)
	}

	// One non-loopback UDP datagram proves the socket is bound to all
	// interfaces, not only lo.
	if !hasNonLoopbackIPv4() {
		t.Skip("no non-loopback IPv4 interface in this environment")
	}
	ext, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 9})
	if err != nil {
		t.Skipf("no route for external capture check: %v", err)
	}
	defer ext.Close()
	extPort := ext.LocalAddr().(*net.UDPAddr).Port
	if _, err := ext.Write(make([]byte, 200)); err != nil {
		t.Skipf("external UDP write: %v", err)
	}
	remote, ok := tableEntry(tb, func(r Record) bool {
		return r.Proto == "udp" && r.DstIP == "192.0.2.1" && r.SrcPort == extPort
	}, 2*time.Second)
	if !ok {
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
