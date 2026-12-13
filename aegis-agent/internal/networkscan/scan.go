package networkscan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Port states are a closed set. "closed" means the TCP probe got a refusal
// (the peer answered), "filtered" means it timed out, and "unknown" is any
// other error - a guess would be worse than an honest unknown.
const (
	PortOpen     = "open"
	PortClosed   = "closed"
	PortFiltered = "filtered"
	PortUnknown  = "unknown"
)

// MaxPayloadBytes is the S4 cap for one scan report. A /16 cannot become a
// 60 MB event: hosts are dropped from the tail until the JSON fits, and the
// report says it was truncated.
const MaxPayloadBytes = 1 << 20

// NameResolutionTimeout bounds reverse DNS. Name resolution is cheap only when
// it cannot stall the scan, so every lookup has a hard deadline.
const NameResolutionTimeout = 500 * time.Millisecond

type PortObservation struct {
	Port  int    `json:"port"`
	State string `json:"state"`
}

type Host struct {
	IPAddress      string            `json:"ip_address"`
	Hostname       string            `json:"hostname,omitempty"`
	MAC            string            `json:"mac_address,omitempty"`
	OpenPorts      []int             `json:"open_ports"`
	Ports          []PortObservation `json:"ports,omitempty"`
	NameResolution string            `json:"name_resolution,omitempty"`
	OSGuess        string            `json:"os_guess,omitempty"`
}

// Result is the scan output plus the metadata a consumer needs in order to
// tell a complete report from a capped one.
type Result struct {
	Hosts      []Host
	HostsTotal int
	Truncated  bool
}

type Scanner struct {
	MaxPrefixLen int
	MaxPorts     int
	MinTimeout   time.Duration
	MaxTimeout   time.Duration
	PingWorkers  int
	TCPWorkers   int
	NameTimeout  time.Duration
}

func New() *Scanner {
	return &Scanner{
		MaxPrefixLen: 24,
		MaxPorts:     20,
		MinTimeout:   50 * time.Millisecond,
		MaxTimeout:   time.Second,
		PingWorkers:  64,
		TCPWorkers:   16,
		NameTimeout:  NameResolutionTimeout,
	}
}

var DefaultPorts = []int{22, 80, 135, 139, 443, 445, 3389, 8000, 8080}

func (s *Scanner) Scan(ctx context.Context, cidr string, ports []int, probeTimeout time.Duration) ([]Host, error) {
	result, err := s.ScanResult(ctx, cidr, ports, probeTimeout)
	if err != nil {
		return nil, err
	}
	return result.Hosts, nil
}

// ScanResult is Scan plus the untruncated host count and the truncation flag.
// The untruncated payload builder is BuildPayload.
func (s *Scanner) ScanResult(ctx context.Context, cidr string, ports []int, probeTimeout time.Duration) (Result, error) {
	if s == nil {
		s = New()
	}
	if probeTimeout == 0 {
		probeTimeout = 200 * time.Millisecond
	}
	if probeTimeout < s.MinTimeout || probeTimeout > s.MaxTimeout {
		return Result{}, fmt.Errorf("probe_timeout fuori bound [%s,%s]", s.MinTimeout, s.MaxTimeout)
	}
	if ports == nil {
		ports = DefaultPorts
	}
	if len(ports) == 0 || len(ports) > s.MaxPorts {
		return Result{}, fmt.Errorf("ports fuori bound (1..%d)", s.MaxPorts)
	}
	seenPorts := make(map[int]struct{}, len(ports))
	cleanPorts := make([]int, 0, len(ports))
	for _, port := range ports {
		if port < 1 || port > 65535 {
			return Result{}, fmt.Errorf("porta fuori range 1..65535: %d", port)
		}
		if _, ok := seenPorts[port]; ok {
			continue
		}
		seenPorts[port] = struct{}{}
		cleanPorts = append(cleanPorts, port)
	}

	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return Result{}, fmt.Errorf("invalid CIDR: %w", err)
	}
	if network.IP.To4() == nil {
		return Result{}, fmt.Errorf("solo IPv4 supportato")
	}
	ones, bits := network.Mask.Size()
	if bits != 32 || ones < s.MaxPrefixLen {
		return Result{}, fmt.Errorf("cidr troppo grande (/%d): minimo /%d", ones, s.MaxPrefixLen)
	}

	ips := enumerate(network)
	live := make(chan string, len(ips))
	var pingWG sync.WaitGroup
	sem := make(chan struct{}, max(1, s.PingWorkers))
	for _, ip := range ips {
		pingWG.Add(1)
		go func(ip string) {
			defer pingWG.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			if ping(ctx, ip, probeTimeout) {
				live <- ip
			}
		}(ip)
	}
	pingWG.Wait()
	close(live)

	arp := arpTable(ctx)
	set := make(map[string]struct{})
	for ip := range live {
		set[ip] = struct{}{}
	}
	for ip := range arp {
		if network.Contains(net.ParseIP(ip)) {
			set[ip] = struct{}{}
		}
	}

	ordered := make([]string, 0, len(set))
	for ip := range set {
		ordered = append(ordered, ip)
	}
	sort.Strings(ordered)

	results := make([]Host, len(ordered))
	var tcpWG sync.WaitGroup
	tsem := make(chan struct{}, max(1, s.TCPWorkers))
	for i, ip := range ordered {
		tcpWG.Add(1)
		go func(index int, ip string) {
			defer tcpWG.Done()
			tsem <- struct{}{}
			defer func() { <-tsem }()
			results[index] = inspect(ctx, ip, cleanPorts, probeTimeout, arp[ip], s.NameTimeout)
		}(i, ip)
	}
	tcpWG.Wait()
	return Result{Hosts: results, HostsTotal: len(results)}, nil
}

func enumerate(network *net.IPNet) []string {
	first := network.IP.Mask(network.Mask).To4()
	if first == nil {
		return nil
	}
	ones, _ := network.Mask.Size()
	count := 1 << (32 - ones)
	if count > 1<<(32-24) {
		count = 1 << (32 - 24)
	}
	out := make([]string, 0, count)
	start := uint32(first[0])<<24 | uint32(first[1])<<16 | uint32(first[2])<<8 | uint32(first[3])
	for i := 0; i < count; i++ {
		if ones <= 30 && (i == 0 || i == count-1) {
			continue
		}
		value := start + uint32(i)
		ip := net.IPv4(byte(value>>24), byte(value>>16), byte(value>>8), byte(value)).String()
		if network.Contains(net.ParseIP(ip)) {
			out = append(out, ip)
		}
	}
	return out
}

func ping(ctx context.Context, ip string, timeout time.Duration) bool {
	var args []string
	if runtime.GOOS == "windows" {
		args = []string{"-n", "1", "-w", strconv.Itoa(int(timeout.Milliseconds())), ip}
	} else {
		args = []string{"-c", "1", "-W", strconv.Itoa(int(timeout.Seconds() + 0.999)), ip}
	}
	cmd := exec.CommandContext(ctx, "ping", args...)
	return cmd.Run() == nil
}

func inspect(ctx context.Context, ip string, ports []int, timeout time.Duration, mac string, nameTimeout time.Duration) Host {
	host := Host{
		IPAddress: ip,
		MAC:       mac,
		OpenPorts: []int{},
		Ports:     make([]PortObservation, 0, len(ports)),
	}
	for _, port := range ports {
		state := probePort(ctx, ip, port, timeout)
		host.Ports = append(host.Ports, PortObservation{Port: port, State: state})
		if state == PortOpen {
			host.OpenPorts = append(host.OpenPorts, port)
		}
	}
	if name, method := reverseName(ctx, ip, nameTimeout); name != "" {
		host.Hostname = name
		host.NameResolution = method
	} else {
		host.NameResolution = "none"
	}
	switch {
	case contains(host.OpenPorts, 3389) || contains(host.OpenPorts, 445) || contains(host.OpenPorts, 135):
		host.OSGuess = "windows"
	case contains(host.OpenPorts, 22):
		host.OSGuess = "linux"
	case len(host.OpenPorts) > 0:
		host.OSGuess = "network-service"
	default:
		host.OSGuess = "unknown"
	}
	return host
}

func probePort(ctx context.Context, ip string, port int, timeout time.Duration) string {
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err == nil {
		_ = conn.Close()
		return PortOpen
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return PortFiltered
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return PortFiltered
	}
	if isConnectionRefused(err) {
		return PortClosed
	}
	return PortUnknown
}

// isConnectionRefused matches a refused or reset connection on every OS.
// syscall.ECONNREFUSED cannot be compared directly on Windows: the Go
// constant there is the pseudo-errno used by the os package, while the
// network stack reports WSAECONNREFUSED (10061). Matching only the constant
// classified a closed port as "unknown" on the Windows CI host.
func isConnectionRefused(err error) bool {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	return errno == syscall.ECONNREFUSED || errno == syscall.ECONNRESET ||
		int(errno) == 10061 || int(errno) == 10054
}

func reverseName(ctx context.Context, ip string, timeout time.Duration) (string, string) {
	if timeout <= 0 {
		timeout = NameResolutionTimeout
	}
	lookupCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(lookupCtx, ip)
	if err != nil || len(names) == 0 {
		return "", "none"
	}
	name := strings.TrimSuffix(strings.TrimSpace(names[0]), ".")
	if name == "" {
		return "", "none"
	}
	return name, "reverse-dns"
}

// BuildPayload normalises a scan result into the report shape and enforces the
// size cap. Hosts are dropped from the tail only; hosts_total keeps the real
// count and truncated says the report is partial. The caller posts this map.
func BuildPayload(cidr string, result Result, maxBytes int) (map[string]any, error) {
	if maxBytes <= 0 {
		maxBytes = MaxPayloadBytes
	}
	hosts := result.Hosts
	if hosts == nil {
		hosts = []Host{}
	}
	truncated := result.Truncated
	for {
		payload := map[string]any{
			"cidr":        cidr,
			"scan_hosts":  hosts,
			"hosts_total": result.HostsTotal,
			"truncated":   truncated,
		}
		data, err := json.Marshal(payload)
		if err != nil {
			return nil, fmt.Errorf("marshal scan payload: %w", err)
		}
		if len(data) <= maxBytes || len(hosts) == 0 {
			return payload, nil
		}
		hosts = hosts[:len(hosts)-1]
		truncated = true
	}
}

func arpTable(ctx context.Context) map[string]string {
	out := make(map[string]string)
	cmd := exec.CommandContext(ctx, "arp", "-a")
	data, err := cmd.Output()
	if err != nil {
		return out
	}
	pattern := regexp.MustCompile(`(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F:-]{17})`)
	for _, match := range pattern.FindAllStringSubmatch(string(data), -1) {
		if net.ParseIP(match[1]) == nil {
			continue
		}
		mac := strings.ReplaceAll(match[2], "-", ":")
		if strings.Count(mac, ":") == 5 && mac != "00:00:00:00:00:00" {
			out[match[1]] = strings.ToUpper(mac)
		}
	}
	return out
}

func contains(values []int, target int) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
