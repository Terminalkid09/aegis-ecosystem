package networkscan

import (
	"context"
	"encoding/json"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestScanRejectsHugeCIDR(t *testing.T) {
	s := New()
	if _, err := s.Scan(context.Background(), "10.0.0.0/8", nil, 100*time.Millisecond); err == nil {
		t.Fatal("CIDR /8 accettato")
	}
	if _, err := s.Scan(context.Background(), "0.0.0.0/0", nil, 100*time.Millisecond); err == nil {
		t.Fatal("CIDR /0 accettato")
	}
}

func TestScanRejectsPortAndTimeoutBounds(t *testing.T) {
	s := New()
	if _, err := s.Scan(context.Background(), "192.168.1.0/24", nil, 30*time.Second); err == nil {
		t.Fatal("timeout fuori bound accettato")
	}
	ports := make([]int, 21)
	for i := range ports {
		ports[i] = i + 1
	}
	if _, err := s.Scan(context.Background(), "192.168.1.0/24", ports, 100*time.Millisecond); err == nil {
		t.Fatal("troppe porte accettate")
	}
	if _, err := s.Scan(context.Background(), "192.168.1.0/24", []int{0}, 100*time.Millisecond); err == nil {
		t.Fatal("porta 0 accettata")
	}
	if _, err := s.Scan(context.Background(), "192.168.1.0/24", []int{}, 100*time.Millisecond); err == nil {
		t.Fatal("lista porte vuota accettata")
	}
}

func TestPortStatesIncludeOpenAndClosed(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	openPort := listener.Addr().(*net.TCPAddr).Port
	defer listener.Close()

	state := probePort(context.Background(), "127.0.0.1", openPort, 200*time.Millisecond)
	if state != PortOpen {
		t.Fatalf("open port state = %q, want %q", state, PortOpen)
	}

	// A port that was just closed refuses the connection; the probe must say
	// "closed", not "open" and not "unknown".
	closedListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := closedListener.Addr().(*net.TCPAddr).Port
	_ = closedListener.Close()
	state = probePort(context.Background(), "127.0.0.1", closedPort, 200*time.Millisecond)
	if state != PortClosed {
		t.Fatalf("closed port state = %q, want %q", state, PortClosed)
	}

	if state := probePort(context.Background(), "127.0.0.1", 1, 20*time.Millisecond); state != PortFiltered && state != PortClosed {
		t.Fatalf("timed-out probe state = %q, want filtered or closed", state)
	}
}

// TestBuildPayloadKeepsOpenPortsAndStates is the S4 shape test: open_ports
// stays for old consumers, ports carries the per-port state, and a failed name
// lookup is "none" instead of a missing field.
func TestBuildPayloadKeepsOpenPortsAndStates(t *testing.T) {
	result := Result{
		HostsTotal: 1,
		Hosts: []Host{{
			IPAddress:      "192.168.1.10",
			OpenPorts:      []int{443},
			Ports:          []PortObservation{{Port: 443, State: PortOpen}, {Port: 80, State: PortClosed}},
			NameResolution: "none",
		}},
	}
	payload, err := BuildPayload("192.168.1.0/24", result, 0)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		CIDR       string `json:"cidr"`
		HostsTotal int    `json:"hosts_total"`
		Truncated  bool   `json:"truncated"`
		ScanHosts  []struct {
			IPAddress      string            `json:"ip_address"`
			OpenPorts      []int             `json:"open_ports"`
			Ports          []PortObservation `json:"ports"`
			NameResolution string            `json:"name_resolution"`
		} `json:"scan_hosts"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.CIDR != "192.168.1.0/24" || decoded.HostsTotal != 1 || decoded.Truncated {
		t.Fatalf("payload metadata = %+v", decoded)
	}
	if len(decoded.ScanHosts) != 1 || len(decoded.ScanHosts[0].OpenPorts) != 1 ||
		decoded.ScanHosts[0].OpenPorts[0] != 443 {
		t.Fatalf("open_ports regressed: %+v", decoded.ScanHosts)
	}
	if len(decoded.ScanHosts[0].Ports) != 2 || decoded.ScanHosts[0].Ports[1].State != PortClosed {
		t.Fatalf("ports/states lost: %+v", decoded.ScanHosts[0].Ports)
	}
	if decoded.ScanHosts[0].NameResolution != "none" {
		t.Fatalf("name_resolution = %q, want none", decoded.ScanHosts[0].NameResolution)
	}
}

// TestBuildPayloadCapTruncatesAndDeclares is the S4 acceptance test: the cap
// is enforced on the real serialized payload, and a shortened report says so.
func TestBuildPayloadCapTruncatesAndDeclares(t *testing.T) {
	hosts := make([]Host, 40)
	for i := range hosts {
		hosts[i] = Host{
			IPAddress:      "10.0.0." + strconv.Itoa(i+1),
			Hostname:       strings.Repeat("a", 120) + ".example.internal",
			OpenPorts:      []int{443},
			Ports:          []PortObservation{{Port: 443, State: PortOpen}},
			NameResolution: "reverse-dns",
		}
	}
	result := Result{Hosts: hosts, HostsTotal: len(hosts)}
	capBytes := 2048
	payload, err := BuildPayload("10.0.0.0/24", result, capBytes)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > capBytes {
		t.Fatalf("payload = %d bytes, cap %d", len(raw), capBytes)
	}
	kept := payload["scan_hosts"].([]Host)
	if len(kept) >= len(hosts) {
		t.Fatalf("hosts = %d, expected truncation", len(kept))
	}
	if payload["truncated"] != true {
		t.Fatal("truncated flag missing")
	}
	if payload["hosts_total"] != len(hosts) {
		t.Fatalf("hosts_total = %v, want %d", payload["hosts_total"], len(hosts))
	}
}
