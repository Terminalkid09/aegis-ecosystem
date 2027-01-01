package flow

import (
	"net"
	"net/netip"
	"sort"
	"strings"
)

// DiscoverLocalIPs returns the host's current interface addresses in
// canonical form. Direction classification only fires when this set is
// non-empty: an agent that cannot enumerate its own addresses leaves
// direction unknown instead of guessing.
func DiscoverLocalIPs() []string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	seen := make(map[string]struct{}, len(addrs))
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil {
			continue
		}
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
		s := ip.String()
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// listenerKey identifies a listening TCP endpoint. Orientation checks
// exact local address plus the wildcard listeners; port alone is not
// enough because two local addresses can reuse the same port.
type listenerKey struct {
	ip   string
	port int
}

func isListenerFor(listeners map[listenerKey]bool, ip string, port int) bool {
	if listeners[listenerKey{ip: ip, port: port}] {
		return true
	}
	return listeners[listenerKey{ip: "0.0.0.0", port: port}] ||
		listeners[listenerKey{ip: "::", port: port}]
}

func canonicalIP(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '%'); i >= 0 {
		s = s[:i]
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return s
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.String()
}

func isLoopbackIP(s string) bool {
	if v, ok := parseIPv4Fast(s); ok {
		return v>>24 == 127
	}
	if s == "::1" {
		return true
	}
	addr, err := netip.ParseAddr(canonicalIP(s))
	return err == nil && addr.Zone() == "" && addr.IsLoopback()
}

func (t *Table) hasLocalIPLocked(s string) bool {
	if _, ok := t.localIPs[s]; ok {
		return true
	}
	// Canonical IPv4 strings are already checked verbatim above; only
	// non-canonical spellings need normalization.
	if _, ok := parseIPv4Fast(s); ok {
		return false
	}
	c := canonicalIP(s)
	if c == s {
		return false
	}
	_, ok := t.localIPs[c]
	return ok
}

// classifyDirectionLocked derives direction from the host address set.
// Loopback is deliberately unknown: the contract has no "local" value
// and both endpoints are on this host.
func (t *Table) classifyDirectionLocked(src, dst string) string {
	if src == dst {
		if src == "127.0.0.1" || src == "::1" {
			return DirUnknown
		}
	}
	if isLoopbackIP(src) && isLoopbackIP(dst) {
		return DirUnknown
	}
	if len(t.localIPs) == 0 {
		return DirUnknown
	}
	srcLocal := t.hasLocalIPLocked(src)
	dstLocal := t.hasLocalIPLocked(dst)
	switch {
	case srcLocal && !dstLocal:
		return DirOutbound
	case !srcLocal && dstLocal:
		return DirInbound
	case !srcLocal && !dstLocal && t.transit:
		return DirTransit
	default:
		return DirUnknown
	}
}

// SetLocalIPs replaces the host address set used for direction
// classification.
func (t *Table) SetLocalIPs(ips []string) {
	t.mu.Lock()
	t.localIPs = make(map[string]struct{}, len(ips))
	for _, ip := range ips {
		if c := canonicalIP(ip); c != "" {
			t.localIPs[c] = struct{}{}
		}
	}
	t.mu.Unlock()
}

// SetTransitEnabled enables transit classification for flows whose two
// endpoints are both non-local (router profile only).
func (t *Table) SetTransitEnabled(v bool) {
	t.mu.Lock()
	t.transit = v
	t.mu.Unlock()
}
