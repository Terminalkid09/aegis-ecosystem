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
	"unsafe"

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
	// In small-table mode the event filter coalesces the ESTABLISHED
	// update, the one-second GET refresh keeps state and counters
	// current, and large tables keep ESTABLISHED events with the 5 s
	// cadence to avoid per-entry GET fan-out.
	conntrackFastRefreshInterval = 1 * time.Second
	conntrackFastTableMax        = 256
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

// refreshConntrackCounters refreshes live flow counters every refresh
// interval. It sends targeted GET queries for live TCP/UDP tuples so the
// kernel does not copy and userspace does not parse closed rows that the
// table already emitted. Any non-TCP/UDP live entry falls back to one
// bounded table dump so ICMP and other protocols keep their counters.
func refreshConntrackCounters(fd int, table *Table, mon *conntrackMonitor, dumpAddr *unix.SockaddrNetlink) {
	tuples := table.ConntrackActiveTuples(make([]flowKey, 0, 64))
	if len(tuples) == 0 {
		return
	}
	for i := range tuples {
		if tuples[i].Proto != "tcp" && tuples[i].Proto != "udp" {
			if err := unix.Sendto(fd, conntrackDumpRequest(), 0, dumpAddr); err == nil {
				mon.dumpRequests.Add(1)
			}
			return
		}
	}
	const maxGetBatch = 64
	buf := make([]byte, 0, maxGetBatch*72)
	nextSeq := uint32(mon.dumpRequests.Load())
	queued := 0
	flush := func() {
		if len(buf) == 0 {
			return
		}
		if err := unix.Sendto(fd, buf, 0, dumpAddr); err == nil {
			mon.dumpRequests.Add(int64(queued))
		}
		buf = buf[:0]
		queued = 0
	}
	for i := range tuples {
		nextSeq++
		var ok bool
		buf, ok = appendConntrackGetV4Request(buf, tuples[i], nextSeq)
		if !ok {
			req := conntrackGetRequest(tuples[i], nextSeq)
			if len(req) == 0 {
				continue
			}
			if err := unix.Sendto(fd, req, 0, dumpAddr); err == nil {
				mon.dumpRequests.Add(1)
			}
			continue
		}
		queued++
		if queued >= maxGetBatch {
			flush()
		}
	}
	flush()
}

func conntrackFastCadence() time.Duration {
	if conntrackRefreshInterval < conntrackFastRefreshInterval {
		return conntrackRefreshInterval
	}
	return conntrackFastRefreshInterval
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

const sourceRecvBufBytes = 8 << 20

// ctnetlink notifications are one datagram per event. Receiving a batch of
// datagrams per recvmsg reduces syscall entry/exit and scheduler churn under
// load without changing ordering, timeouts or loss accounting.
const (
	conntrackRecvBatchSize = 16
	conntrackRecvBufBytes  = 64 << 10
)

// recvMmsgHdr matches Linux struct mmsghdr (struct msghdr + msg_len).
// unix.Msghdr already carries the architecture padding, so the trailing
// Len lands at the kernel offset on both 32-bit and 64-bit ABIs.
type recvMmsgHdr struct {
	Hdr unix.Msghdr
	Len uint32
}

type conntrackRecvBatch struct {
	hdrs []recvMmsgHdr
	iovs []unix.Iovec
	bufs [][]byte
}

func newConntrackRecvBatch(n int) *conntrackRecvBatch {
	b := &conntrackRecvBatch{
		hdrs: make([]recvMmsgHdr, n),
		iovs: make([]unix.Iovec, n),
		bufs: make([][]byte, n),
	}
	for i := range b.bufs {
		b.bufs[i] = make([]byte, conntrackRecvBufBytes)
		b.iovs[i] = unix.Iovec{Base: &b.bufs[i][0], Len: conntrackRecvBufBytes}
		b.hdrs[i].Hdr = unix.Msghdr{Iov: &b.iovs[i], Iovlen: 1}
	}
	return b
}

// recv waits for at least one datagram (MSG_WAITFORONE) and drains up to
// the whole batch already queued. The socket SO_RCVTIMEO still bounds the
// wait, so cancellation/health checks keep their existing liveness.
func (b *conntrackRecvBatch) recv(fd int) (int, unix.Errno) {
	flags := uintptr(unix.MSG_WAITFORONE)
	for i := range b.hdrs {
		b.hdrs[i].Len = 0
		b.hdrs[i].Hdr.Flags = 0
	}
	r1, _, errno := unix.Syscall6(
		unix.SYS_RECVMMSG,
		uintptr(fd),
		uintptr(unsafe.Pointer(&b.hdrs[0])),
		uintptr(len(b.hdrs)),
		flags,
		0, 0,
	)
	if errno != 0 {
		return 0, errno
	}
	n := int(r1)
	if n > len(b.hdrs) {
		n = len(b.hdrs)
	}
	return n, 0
}

// setSourceRecvBuf enlarges the socket receive queue. SO_RCVBUFFORCE is
// honored when the process has CAP_NET_ADMIN, which lets a privileged
// listener keep a larger queue than net.core.rmem_max; without that
// capability it falls back to the regular capped SO_RCVBUF. A larger queue
// absorbs scheduler/GC bursts instead of dropping netlink or packet events.
func setSourceRecvBuf(fd int) {
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, sourceRecvBufBytes); err != nil {
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, sourceRecvBufBytes)
	}
}

func startConntrackListener(ctx context.Context, table *Table, runtimeFallback bool) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_NETFILTER)
	if err != nil {
		return fmt.Errorf("conntrack socket: %w", err)
	}
	setSourceRecvBuf(fd)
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
	if err := attachConntrackEventFilter(fd, false); err != nil {
		_ = unix.Close(fd)
		return fmt.Errorf("conntrack filter: %w", err)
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
	// Periodic targeted refreshes keep counters current and provide
	// liveness evidence.
	go func() {
		defer wg.Done()
		refreshTicker := time.NewTicker(conntrackFastCadence())
		defer refreshTicker.Stop()
		healthTicker := time.NewTicker(conntrackHealthInterval)
		aggressive := false
		lastRefresh := time.Now()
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
			case now := <-refreshTicker.C:
				active := table.Stats().Active
				wantAggressive := active < conntrackFastTableMax
				if wantAggressive != aggressive {
					if err := attachConntrackEventFilter(fd, wantAggressive); err == nil {
						aggressive = wantAggressive
					}
				}
				interval := conntrackRefreshInterval
				if aggressive {
					interval = conntrackFastCadence()
				}
				if now.Sub(lastRefresh) < interval {
					continue
				}
				lastRefresh = now
				refreshConntrackCounters(fd, table, mon, dumpAddr)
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
		batch := newConntrackRecvBatch(conntrackRecvBatchSize)
		records := make([]Record, 0, conntrackRecvBatchSize)
		var cache ipCache
		parseBatch := func(n int) {
			for i := 0; i < n; i++ {
				if batch.hdrs[i].Hdr.Flags&unix.MSG_TRUNC != 0 {
					table.noteSourceDrop()
					continue
				}
				msgLen := int(batch.hdrs[i].Len)
				if msgLen < 0 || msgLen > len(batch.bufs[i]) {
					table.noteSourceDrop()
					continue
				}
				remaining := batch.bufs[i][:msgLen]
				for len(remaining) >= 16 {
					length := int(binary.LittleEndian.Uint32(remaining[0:4]))
					if length < 16 || length > len(remaining) {
						break
					}
					msg := remaining[:length]
					if len(msg) >= 6 && binary.LittleEndian.Uint16(msg[4:6]) == nlMsgDone {
						mon.dumpDone.Add(1)
					} else if rec, ok := parseConntrackMessage(msg, &cache); ok {
						mon.records.Add(1)
						records = append(records, rec)
					}
					padded := (length + 3) &^ 3
					if padded >= len(remaining) {
						break
					}
					remaining = remaining[padded:]
				}
			}
		}
		for {
			n, errno := batch.recv(fd)
			if errno != 0 {
				if errno == unix.ENOBUFS {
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
				if errno == unix.EINTR {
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
				if errno == unix.EAGAIN || errno == unix.EWOULDBLOCK {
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
			if n == 0 {
				continue
			}
			parseBatch(n)
			if len(records) > 0 {
				table.ObserveBatch(records, time.Now())
				records = records[:0]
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
	setSourceRecvBuf(fd)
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
