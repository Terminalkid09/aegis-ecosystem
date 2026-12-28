//go:build windows

package flow

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"testing"
	"time"
	"unsafe"
)

// TestWindowsTCPTableSeesLiveConnection is the R3 live check on a
// real Windows host: a held established connection must appear in
// GetExtendedTcpTable with the right tuple and owning pid. The
// listener socket itself (LISTEN) must not appear as a flow.
func TestWindowsTCPTableSeesLiveConnection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("listen: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			return
		}
		defer conn.Close()
		time.Sleep(3 * time.Second)
	}()
	serverConn, err := ln.Accept()
	if err != nil {
		// Dial goroutine may still be connecting; accept once more
		// is unnecessary on loopback, surface the failure honestly.
		t.Fatalf("accept: %v", err)
	}
	defer serverConn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = ctx
	records, err := FetchTCPTableRecords()
	if err != nil {
		t.Fatalf("FetchTCPTableRecords: %v", err)
	}
	found := 0
	for _, rec := range records {
		if rec.SrcPort == port || rec.DstPort == port {
			found++
			if rec.OwnerPID <= 0 {
				t.Errorf("record for held connection has no owner pid: %+v", rec)
			}
			if rec.OwnerProcess == "" {
				t.Errorf("record for held connection has no resolved owner process: %+v", rec)
			}
			if rec.State != StateEstablished {
				t.Errorf("held connection state = %q, want established: %+v", rec.State, rec)
			}
		}
	}
	if found == 0 {
		t.Fatalf("held connection on port %d not in TCP table (%d records)", port, len(records))
	}
	<-clientDone
}

// udpEndpoint is one row of the Windows UDP owner table. Both
// MIB_UDPROW_OWNER_PID (12 bytes) and MIB_UDP6ROW_OWNER_PID (28 bytes)
// carry only a local endpoint and the owning pid: there is no remote
// address, remote port, state or counter field in the layout.
type udpEndpoint struct {
	localIP   string
	localPort int
	pid       int
}

// fetchUDPOwnerTable reads GetExtendedUdpTable with UDP_TABLE_OWNER_PID
// (class 1) for one address family. Test helper only: the producer does
// not use this table because it cannot supply a remote endpoint.
func fetchUDPOwnerTable(t *testing.T, af uintptr, rowSize int) []udpEndpoint {
	t.Helper()
	proc := iphlpapi.NewProc("GetExtendedUdpTable")
	var needed uint32
	r1, _, _ := proc.Call(0, uintptr(unsafe.Pointer(&needed)), 0, af, 1, 0)
	if r1 != errorInsufficientBuffer && needed == 0 {
		t.Fatalf("GetExtendedUdpTable(af=%d) size probe: %d", af, r1)
	}
	if needed == 0 {
		return nil
	}
	buf := make([]byte, needed)
	r1, _, _ = proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&needed)), 0, af, 1, 0)
	if r1 != 0 {
		if af == afInet6 && (r1 == errorNotSupported || r1 == errorInvalidParameter) {
			return nil
		}
		t.Fatalf("GetExtendedUdpTable(af=%d): %d", af, r1)
	}
	if len(buf) < 4 {
		return nil
	}
	count := int(binary.LittleEndian.Uint32(buf[0:4]))
	if 4+count*rowSize > len(buf) {
		t.Fatalf("UDP table truncated: count=%d rowSize=%d len=%d", count, rowSize, len(buf))
	}
	out := make([]udpEndpoint, 0, count)
	for i := 0; i < count; i++ {
		raw := buf[4+i*rowSize : 4+(i+1)*rowSize]
		var ip string
		var portOff int
		if af == afInet6 {
			ip = net.IP(raw[0:16]).String()
			portOff = 20
		} else {
			ip = net.IPv4(raw[0], raw[1], raw[2], raw[3]).String()
			portOff = 4
		}
		out = append(out, udpEndpoint{
			localIP:   ip,
			localPort: int(binary.BigEndian.Uint16(raw[portOff : portOff+2])),
			pid:       int(binary.LittleEndian.Uint32(raw[rowSize-4 : rowSize])),
		})
	}
	return out
}

// TestWindowsUDPOwnerTableHasNoRemoteEndpoint is the live Windows
// check for UDP. A real connected IPv4 and IPv6 UDP socket appears in
// GetExtendedUdpTable with local address, port and pid, but the table
// row has no remote endpoint or counters. Because a UDP flow needs the
// remote 5-tuple, no UDP NETWORK_FLOW record can be produced from this
// source; the test asserts the producer does not claim UDP.
func TestWindowsUDPOwnerTableHasNoRemoteEndpoint(t *testing.T) {
	if os.Getpid() <= 0 {
		t.Fatal("invalid test pid")
	}
	cases := []struct {
		name    string
		network string
		af      uintptr
		rowSize int
		ip      net.IP
	}{
		{"ipv4", "udp4", afInet, 12, net.IPv4(127, 0, 0, 1)},
		{"ipv6", "udp6", afInet6, 28, net.IPv6loopback},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, err := net.ListenUDP(tc.network, &net.UDPAddr{IP: tc.ip, Port: 0})
			if err != nil {
				t.Skipf("%s UDP loopback unavailable: %v", tc.network, err)
			}
			defer srv.Close()
			srvPort := srv.LocalAddr().(*net.UDPAddr).Port

			cli, err := net.DialUDP(tc.network, nil, srv.LocalAddr().(*net.UDPAddr))
			if err != nil {
				t.Fatalf("dial %s: %v", tc.network, err)
			}
			defer cli.Close()
			cliPort := cli.LocalAddr().(*net.UDPAddr).Port
			if _, err := cli.Write([]byte("probe")); err != nil {
				t.Fatalf("udp write: %v", err)
			}
			buf := make([]byte, 16)
			_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
			if _, _, err := srv.ReadFromUDP(buf); err != nil {
				t.Fatalf("udp read: %v", err)
			}

			rows := fetchUDPOwnerTable(t, tc.af, tc.rowSize)
			foundServer, foundClient := false, false
			pid := os.Getpid()
			for _, row := range rows {
				if row.pid != pid {
					continue
				}
				if row.localPort == srvPort && row.localIP == tc.ip.String() {
					foundServer = true
				}
				if row.localPort == cliPort {
					foundClient = true
				}
			}
			if !foundServer {
				t.Errorf("bound UDP server %s:%d missing from owner table (%d rows)", tc.ip, srvPort, len(rows))
			}
			if !foundClient {
				t.Errorf("connected UDP client port %d missing from owner table (%d rows)", cliPort, len(rows))
			}

			// A record built from this table has no remote endpoint and
			// therefore cannot be a valid UDP flow; it would be dropped as
			// a bad record, not emitted with an invented destination.
			partial := Record{Proto: "udp", SrcIP: tc.ip.String(), SrcPort: cliPort, Sensor: SensorProc}
			if partial.Valid() {
				t.Errorf("UDP owner table row without remote endpoint passed Valid(): %+v", partial)
			}

			tcp, err := FetchTCPTableRecords()
			if err != nil {
				t.Fatalf("FetchTCPTableRecords: %v", err)
			}
			for _, rec := range tcp {
				if rec.Proto == "udp" {
					t.Errorf("Windows TCP owner table claimed UDP: %+v", rec)
				}
			}
		})
	}
}

// BenchmarkWindowsFetchTCPTableRecords measures the real Windows
// owner-table poll on held loopback connections. It is a low-impact
// live API cost measurement, separate from the synthetic table
// benchmarks at the 4096/10000 caps.
func BenchmarkWindowsFetchTCPTableRecords(b *testing.B) {
	var held []net.Conn
	for i := 0; i < 8; i++ {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			b.Fatalf("listen: %v", err)
		}
		accepted := make(chan net.Conn, 1)
		go func(l net.Listener) {
			c, _ := l.Accept()
			accepted <- c
		}(ln)
		cli, err := net.Dial("tcp4", ln.Addr().String())
		if err != nil {
			ln.Close()
			b.Fatalf("dial: %v", err)
		}
		srv := <-accepted
		if srv == nil {
			ln.Close()
			b.Fatal("accept returned nil")
		}
		held = append(held, cli, srv)
		_ = ln.Close()
	}
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()

	b.ResetTimer()
	totalRecords := 0
	for i := 0; i < b.N; i++ {
		records, err := FetchTCPTableRecords()
		if err != nil {
			b.Fatalf("FetchTCPTableRecords: %v", err)
		}
		totalRecords += len(records)
	}
	b.StopTimer()
	b.ReportMetric(float64(totalRecords)/float64(b.N), "records/op")
}

// TestWindowsTCP6TableSeesLiveConnection checks the IPv6 TCP owner
// table path on a real Windows host: loopback ::1 connection, tuple,
// owner pid and resolved process, counter fields unknown.
func TestWindowsTCP6TableSeesLiveConnection(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback listener unavailable: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		conn, err := net.Dial("tcp6", ln.Addr().String())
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

	records, err := FetchTCPTableRecords()
	if err != nil {
		t.Fatalf("FetchTCPTableRecords: %v", err)
	}
	found := false
	for _, rec := range records {
		if rec.Proto != "tcp" || (rec.SrcPort != port && rec.DstPort != port) {
			continue
		}
		if rec.Direction == DirUnknown && (rec.SrcIP == "::1" || rec.DstIP == "::1") {
			found = true
			if rec.OwnerPID <= 0 || rec.OwnerProcess == "" {
				t.Errorf("IPv6 connection has no resolved owner: %+v", rec)
			}
			if rec.State != StateEstablished {
				t.Errorf("IPv6 connection state = %q, want established", rec.State)
			}
			if rec.Bytes != 0 || rec.Packets != 0 {
				t.Errorf("IPv6 table invented counters: %+v", rec)
			}
		}
	}
	if !found {
		t.Fatalf("IPv6 loopback connection on port %d missing from TCP owner table (%d records)", port, len(records))
	}
	<-clientDone
}
