//go:build windows

package flow

import (
	"context"
	"net"
	"testing"
	"time"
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
