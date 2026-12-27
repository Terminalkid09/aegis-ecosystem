//go:build linux

package agent

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/flow"
)

func gatewayIPv4ForTest() string {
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

// TestLinuxResolverLogWithConntrackPrimaryLive checks the DNS path used
// when conntrack is the primary source: dnsmasq query log lines are read
// by the agent loop and correlated onto a new outbound conntrack flow.
// It requires root/CAP_NET_ADMIN and active conntrack hooks in the
// disposable test netns.
func TestLinuxResolverLogWithConntrackPrimaryLive(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root/CAP_NET_ADMIN for conntrack netlink")
	}
	gateway := gatewayIPv4ForTest()
	if gateway == "" {
		t.Skip("no IPv4 default gateway in this environment")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	emitted := make(chan flow.Record, 256)
	table := flow.NewTable(64, func(r flow.Record) {
		select {
		case emitted <- r:
		default:
		}
	})
	table.SetLocalIPs(flow.DiscoverLocalIPs())
	if err := flow.StartConntrackListener(ctx, table); err != nil {
		t.Skipf("conntrack unavailable: %v", err)
	}

	// Confirm hooks are active before claiming a conntrack-primary path.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	c, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		t.Fatalf("dial: %v", err)
	}
	s, err := ln.Accept()
	if err != nil {
		_ = c.Close()
		_ = ln.Close()
		t.Fatalf("accept: %v", err)
	}
	_ = c.Close()
	_ = s.Close()
	_ = ln.Close()
	time.Sleep(250 * time.Millisecond)
	ct, _ := os.ReadFile("/proc/net/nf_conntrack")
	if strings.TrimSpace(string(ct)) == "" {
		t.Skip("conntrack hooks are not active in this netns")
	}

	probe, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.ParseIP(gateway), Port: 55555})
	if err != nil {
		t.Skipf("no route for conntrack probe: %v", err)
	}
	defer probe.Close()
	clientIP := probe.LocalAddr().(*net.UDPAddr).IP.String()
	qname := "primary-dns.example"
	line := fmt.Sprintf("dnsmasq[1]: query[A] %s from %s\n", qname, clientIP)
	oldPath := resolverLogPath
	resolverLogPath = filepath.Join(t.TempDir(), "dnsmasq.log")
	t.Cleanup(func() { resolverLogPath = oldPath })
	if err := os.WriteFile(resolverLogPath, []byte(line), 0o600); err != nil {
		t.Fatalf("cannot create %s: %v", resolverLogPath, err)
	}

	a := &Agent{
		flowTable: table,
		log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	a.pollResolverLog(time.Now())
	if _, err := probe.Write([]byte("x")); err != nil {
		t.Fatalf("probe write: %v", err)
	}
	time.Sleep(500 * time.Millisecond)
	table.Tick(time.Now().Add(2 * time.Minute))
	deadline := time.After(2 * time.Second)
	for {
		select {
		case rec := <-emitted:
			if rec.Sensor != flow.SensorConntrack || rec.DstIP != gateway || rec.DstPort != 55555 {
				continue
			}
			if rec.DNSQname != qname {
				t.Fatalf("conntrack-primary flow DNSQname = %q, want %q (record %+v)", rec.DNSQname, qname, rec)
			}
			if rec.Direction != flow.DirOutbound {
				t.Fatalf("conntrack-primary flow direction = %q, want outbound", rec.Direction)
			}
			return
		case <-deadline:
			t.Fatalf("no conntrack record for outbound probe to %s:55555 after resolver log poll", gateway)
		}
	}
}
