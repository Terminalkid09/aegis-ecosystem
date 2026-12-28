//go:build linux

package flow

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// htons converts a host-order value to the integer representation
// the kernel expects for protocol fields. All supported Linux
// targets here are little-endian (amd64, arm64, armv7, mipsle), but
// the conversion checks the host order instead of assuming it.
func htons(v uint16) uint16 {
	var probe [2]byte
	probe[0] = 1
	if binary.LittleEndian.Uint16(probe[:]) == 1 {
		return (v << 8) | (v >> 8)
	}
	return v
}

// conntrackDumpRequest builds a table dump request. The initial dump
// observes connections opened before the agent started, and periodic
// dumps refresh counters because the kernel deliberately omits them
// from ctnetlink event notifications (counters exist only when
// nf_conntrack_acct is enabled).
func conntrackDumpRequest() []byte {
	req := make([]byte, 16+4)
	binary.LittleEndian.PutUint32(req[0:4], uint32(len(req)))
	binary.LittleEndian.PutUint16(req[4:6], uint16(ctSubsystem<<8|ctMsgGet))
	binary.LittleEndian.PutUint16(req[6:8], uint16(unix.NLM_F_REQUEST|unix.NLM_F_DUMP))
	binary.LittleEndian.PutUint32(req[8:12], 1) // sequence
	req[16] = unix.AF_UNSPEC                    // both IPv4 and IPv6
	return req
}

// Intervals can be shortened by tests. Production values are the
// declared refresh cadence and a bounded two-interval liveness grace.
const sourceRecvTimeout = 500 * time.Millisecond

var (
	conntrackRefreshInterval              = 5 * time.Second
	conntrackHandshakeTimeout             = 2 * time.Second
	conntrackHealthInterval               = 5 * time.Second
	conntrackNoEventGrace                 = 2
	conntrackTrafficPacketThreshold int64 = 20
	conntrackFallbackPollInterval         = 5 * time.Second
)

// conntrackMonitor counts evidence received from ctnetlink. A bound
// socket without hooks or events looks identical to an idle host on
// the socket alone, so the health loop also compares host packet growth
// against observed flow records.
type conntrackMonitor struct {
	records      atomic.Int64
	dumpRequests atomic.Int64
	dumpDone     atomic.Int64
	recvErrors   atomic.Int64
}

func clearSocketTimeout(fd int) {
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{})
}

func netlinkErrorCode(msg []byte) int32 {
	if len(msg) < 20 {
		return -int32(unix.EINVAL)
	}
	return int32(binary.LittleEndian.Uint32(msg[16:20]))
}

// conntrackHandshake sends the initial dump and waits for its completion or
// error. A bind alone is not proof of life: if the kernel rejects the dump or
// sends nothing within the timeout, start fails so the caller can fall back
// instead of advertising conntrack with no data path.
func conntrackHandshake(fd int, table *Table, mon *conntrackMonitor) error {
	deadline := time.Now().Add(conntrackHandshakeTimeout)
	tv := unix.NsecToTimeval(int64(conntrackHandshakeTimeout))
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return fmt.Errorf("conntrack timeout: %w", err)
	}
	dumpAddr := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	if err := unix.Sendto(fd, conntrackDumpRequest(), 0, dumpAddr); err != nil {
		return fmt.Errorf("conntrack dump send: %w", err)
	}
	mon.dumpRequests.Add(1)
	buf := make([]byte, 65535)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return fmt.Errorf("conntrack dump timeout")
		}
		tv := unix.NsecToTimeval(int64(remaining))
		_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if err == unix.EINTR {
				continue
			}
			if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
				return fmt.Errorf("conntrack dump timeout")
			}
			return fmt.Errorf("conntrack dump recv: %w", err)
		}
		now := time.Now()
		for _, msg := range SplitNetlinkMessages(buf[:n]) {
			if len(msg) >= 6 {
				mtype := binary.LittleEndian.Uint16(msg[4:6])
				switch mtype {
				case nlMsgError:
					code := netlinkErrorCode(msg)
					if code != 0 {
						errno := unix.Errno(-code)
						return fmt.Errorf("conntrack dump rejected: %w", errno)
					}
					continue
				case nlMsgDone:
					mon.dumpDone.Add(1)
					clearSocketTimeout(fd)
					return nil
				}
			}
			if rec, ok := ParseConntrackMessage(msg); ok {
				mon.records.Add(1)
				table.Observe(rec, now)
			}
		}
	}
}

func conntrackAccountingCounters() string {
	return conntrackAccountingMode("/proc/sys/net/netfilter/nf_conntrack_acct")
}

// conntrackAccountingMode maps the accounting sysctl to the source status
// code. An unreadable probe is "unknown" (not measurable), never zero and
// never silently treated as accounting enabled.
func conntrackAccountingMode(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return "unknown"
	}
	if strings.TrimSpace(string(data)) == "1" {
		return "conntrack_dump_refresh"
	}
	return "unavailable_acct_off"
}

// parseProcNetDevPackets sums rx+tx packet counters from /proc/net/dev.
// It is used only as a bounded liveness signal: packets moving while
// conntrack reports zero records means the hooks are not feeding events.
func parseProcNetDevPackets(content string) int64 {
	var total int64
	for _, line := range strings.Split(content, "\n") {
		_, data, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		fields := strings.Fields(data)
		if len(fields) < 10 {
			continue
		}
		// fields[1] = rx packets, fields[9] = tx packets.
		var rx, tx int64
		fmt.Sscan(fields[1], &rx)
		fmt.Sscan(fields[9], &tx)
		total += rx + tx
	}
	return total
}

func readProcNetDevPackets() (int64, error) {
	data, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return 0, err
	}
	return parseProcNetDevPackets(string(data)), nil
}

// startProcFallback switches the table to the safe, bounded /proc poller
// after conntrack proved unproductive. The degraded health and reason stay
// visible; records are tagged proc, so the broken primary is not masked.
func startProcFallback(ctx context.Context, table *Table, reason string) {
	table.SetSensor(SensorProc)
	table.SetSourceStatus("degraded", reason, SensorProc, "unavailable")
	go func() {
		poll := func() {
			_, _ = PollProcOnce(os.ReadFile, table, time.Now(), conntrackFallbackPollInterval)
		}
		poll()
		ticker := time.NewTicker(conntrackFallbackPollInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				poll()
			}
		}
	}()
}

// StartConntrackListener subscribes to ctnetlink events with the
// default startup-only fallback policy. It returns an error when the
// kernel refuses the socket/handshake; absence of conntrack is a
// declared degradation, never a silent zero.
func StartConntrackListener(ctx context.Context, table *Table) error {
	return startConntrackListener(ctx, table, false)
}

func startConntrackListener(ctx context.Context, table *Table, runtimeFallback bool) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_NETFILTER)
	if err != nil {
		return fmt.Errorf("conntrack socket: %w", err)
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 4<<20)
	// Groups for ctnetlink events (new/update/destroy). The mask is
	// deliberately wide: bits beyond the defined groups are ignored
	// by the kernel, and the parser drops anything that is not a
	// flow entry.
	sockaddr := &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: 0xFF}
	if err := unix.Bind(fd, sockaddr); err != nil {
		_ = unix.Close(fd)
		return fmt.Errorf("conntrack bind: %w", err)
	}
	mon := &conntrackMonitor{}
	if err := conntrackHandshake(fd, table, mon); err != nil {
		_ = unix.Close(fd)
		return err
	}
	tv := unix.NsecToTimeval(int64(sourceRecvTimeout))
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		_ = unix.Close(fd)
		return fmt.Errorf("conntrack recv timeout: %w", err)
	}
	counters := conntrackAccountingCounters()
	table.SetSensor(SensorConntrack)
	table.SetSourceStatus("ok", "", "", counters)
	dumpAddr := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	closeFD := func() { _ = unix.Close(fd) }
	stop := make(chan struct{})
	var stopOnce sync.Once
	stopSource := func() { stopOnce.Do(func() { close(stop) }) }
	fallbackReason := make(chan string, 1)
	var degradeOnce sync.Once
	degrade := func(reason string) {
		degradeOnce.Do(func() {
			table.SetSourceStatus("degraded", reason, "", "unavailable")
			stopSource()
			fallbackReason <- reason
		})
	}
	var wg sync.WaitGroup
	wg.Add(2)
	// Periodic dumps refresh counters and provide liveness evidence.
	go func() {
		defer wg.Done()
		dumpTicker := time.NewTicker(conntrackRefreshInterval)
		defer dumpTicker.Stop()
		healthTicker := time.NewTicker(conntrackHealthInterval)
		defer healthTicker.Stop()
		havePackets := false
		var lastPackets int64
		lastRecords := mon.records.Load()
		noEventStreak := 0
		for {
			select {
			case <-ctx.Done():
				return
			case <-stop:
				return
			case <-dumpTicker.C:
				if err := unix.Sendto(fd, conntrackDumpRequest(), 0, dumpAddr); err == nil {
					mon.dumpRequests.Add(1)
				}
			case <-healthTicker.C:
				records := mon.records.Load()
				packets, err := readProcNetDevPackets()
				var delta int64
				if err == nil {
					if havePackets && packets > lastPackets {
						delta = packets - lastPackets
					}
					lastPackets, havePackets = packets, true
				}
				if records > lastRecords {
					noEventStreak = 0
				} else if delta >= conntrackTrafficPacketThreshold {
					noEventStreak++
				} else {
					noEventStreak = 0
				}
				lastRecords = records
				if noEventStreak >= conntrackNoEventGrace {
					degrade("conntrack_no_events_with_traffic")
					return
				}
			}
		}
	}()
	go func() {
		defer wg.Done()
		buf := make([]byte, 65535)
		for {
			n, _, err := unix.Recvfrom(fd, buf, 0)
			if err != nil {
				if err == unix.ENOBUFS {
					if ctx.Err() != nil {
						return
					}
					select {
					case <-stop:
						return
					default:
						table.noteSourceDrop()
						continue
					}
				}
				if err == unix.EINTR {
					if ctx.Err() != nil {
						return
					}
					select {
					case <-stop:
						return
					default:
						continue
					}
				}
				if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
					if ctx.Err() != nil {
						return
					}
					select {
					case <-stop:
						return
					default:
						continue
					}
				}
				if ctx.Err() != nil {
					return
				}
				select {
				case <-stop:
					return
				default:
				}
				mon.recvErrors.Add(1)
				degrade("conntrack_recv_error")
				return
			}
			now := time.Now()
			for _, msg := range SplitNetlinkMessages(buf[:n]) {
				if len(msg) >= 6 && binary.LittleEndian.Uint16(msg[4:6]) == nlMsgDone {
					mon.dumpDone.Add(1)
					continue
				}
				if rec, ok := ParseConntrackMessage(msg); ok {
					mon.records.Add(1)
					table.Observe(rec, now)
				}
			}
		}
	}()
	// The socket has a bounded receive timeout and is closed only after
	// all workers have stopped, so cancellation cannot close a descriptor
	// under a blocked Recvfrom/Sendto in another goroutine.
	go func() {
		wg.Wait()
		closeFD()
		select {
		case reason := <-fallbackReason:
			if runtimeFallback && ctx.Err() == nil {
				startProcFallback(ctx, table, reason)
			}
		default:
		}
	}()
	return nil
}

// afPacketIPv4Filter is a classic BPF program that accepts only IPv4
// TCP/UDP/ICMP frames (with or without one 802.1Q tag). ParseFrame and
// ParseFrameDNS already reject every other frame, so dropping them in the
// kernel preserves AF_PACKET semantics while keeping ARP, IPv6 and other
// non-flow traffic out of the userspace receive loop.
func afPacketIPv4Filter() []unix.SockFilter {
	return []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 12}, // EtherType
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 3, Jf: 0, K: 0x0800},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 8, K: 0x8100},
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 16}, // VLAN EtherType
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 1, Jf: 6, K: 0x0800},
		{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: 23}, // IPv4 proto
		{Code: unix.BPF_JMP | unix.BPF_JA, K: 1},
		{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: 27},                // VLAN IPv4 proto
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 3, Jf: 0, K: 6},  // TCP
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 2, Jf: 0, K: 17}, // UDP
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 1, Jf: 0, K: 1},  // ICMP
		{Code: unix.BPF_RET | unix.BPF_K, K: 0},                               // drop
		{Code: unix.BPF_RET | unix.BPF_K, K: 0xffffffff},                      // accept
	}
}

func attachAFPacketIPv4Filter(fd int) error {
	filters := afPacketIPv4Filter()
	prog := &unix.SockFprog{Len: uint16(len(filters)), Filter: &filters[0]}
	return unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, prog)
}

// StartAFPacketListener opens a raw packet socket bound to all
// interfaces (Ifindex 0) so external and loopback traffic are both
// seen. It needs CAP_NET_RAW; refusal is returned so the caller falls
// back to the proc source. Loopback packets are delivered twice (an
// outgoing and an incoming copy), so the outgoing loopback copy is
// skipped to avoid double counters and duplicate DNS queries.
func StartAFPacketListener(ctx context.Context, table *Table) error {
	return startAFPacketListener(ctx, table, true)
}

func startAFPacketListener(ctx context.Context, table *Table, runtimeFallback bool) error {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		return fmt.Errorf("af_packet socket: %w", err)
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 4<<20)
	sockaddr := &unix.SockaddrLinklayer{
		Protocol: htons(unix.ETH_P_ALL),
		Ifindex:  0,
	}
	if err := unix.Bind(fd, sockaddr); err != nil {
		_ = unix.Close(fd)
		return fmt.Errorf("af_packet bind: %w", err)
	}
	// The filter is an optimization: kernels or sandboxes that refuse
	// SO_ATTACH_FILTER keep the previous all-frames behavior instead of
	// losing the packet source.
	_ = attachAFPacketIPv4Filter(fd)
	tv := unix.NsecToTimeval(int64(sourceRecvTimeout))
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		_ = unix.Close(fd)
		return fmt.Errorf("af_packet recv timeout: %w", err)
	}
	loIndexes := make(map[int]bool)
	if ifaces, ierr := net.Interfaces(); ierr == nil {
		for _, ifi := range ifaces {
			if ifi.Flags&net.FlagLoopback != 0 {
				loIndexes[ifi.Index] = true
			}
		}
	}
	table.SetSensor(SensorAFPacket)
	table.SetSourceStatus("ok", "", "", "packet_capture")
	go func() {
		defer func() { _ = unix.Close(fd) }()
		buf := make([]byte, 65535)
		for {
			n, from, err := unix.Recvfrom(fd, buf, 0)
			if err != nil {
				if err == unix.ENOBUFS {
					if ctx.Err() != nil {
						return
					}
					table.noteSourceDrop()
					continue
				}
				if err == unix.EINTR {
					if ctx.Err() != nil {
						return
					}
					continue
				}
				if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
					if ctx.Err() != nil {
						return
					}
					continue
				}
				if ctx.Err() != nil {
					return
				}
				table.SetSourceStatus("degraded", "af_packet_recv_error", "", "unavailable")
				if runtimeFallback {
					startProcFallback(ctx, table, "af_packet_recv_error")
				}
				return
			}
			if ll, ok := from.(*unix.SockaddrLinklayer); ok &&
				ll.Pkttype == unix.PACKET_OUTGOING && loIndexes[int(ll.Ifindex)] {
				continue
			}
			now := time.Now()
			if clientIP, qname, ok := ParseFrameDNS(buf[:n]); ok {
				table.ObserveDNS(clientIP, qname, now)
			}
			if rec, _, ok := ParseFrame(buf[:n]); ok {
				table.Observe(rec, now)
			}
		}
	}()
	return nil
}

// StartSources tries the push sources in design order and reports
// the one that actually started. started=false means the caller
// should run the proc poller as the source.
func StartSources(ctx context.Context, table *Table) (string, bool) {
	return StartSourcesWithOptions(ctx, table, SourceOptions{})
}

// StartSourcesWithOptions is StartSources with explicit fallback control.
// DisableFallback is used to verify the degraded path without masking a
// broken conntrack source: the source stops and health reports degraded.
func StartSourcesWithOptions(ctx context.Context, table *Table, opts SourceOptions) (string, bool) {
	if err := startConntrackListener(ctx, table, !opts.DisableFallback); err == nil {
		return SensorConntrack, true
	}
	if !opts.DisableFallback {
		if err := startAFPacketListener(ctx, table, true); err == nil {
			return SensorAFPacket, true
		}
	}
	// No push source started: the caller runs the proc poller as the
	// fallback source, so heartbeat must report it as the fallback too.
	table.SetSensor(SensorProc)
	table.SetSourceStatus("degraded", "push_sources_unavailable", SensorProc, "unavailable")
	return SensorProc, false
}
