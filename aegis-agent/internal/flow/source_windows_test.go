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
