//go:build linux

package flow

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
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

// conntrackRefreshInterval bounds how long active flows can go
// without refreshed counters on the conntrack source. Events carry no
// counters; dumps do (only with accounting enabled).
const conntrackRefreshInterval = 5 * time.Second

// StartConntrackListener subscribes to ctnetlink events. It returns
// an error (and the caller falls back) when the kernel refuses the
// socket or the bind: absence of conntrack is a declared degradation,
// never a silent zero.
func StartConntrackListener(ctx context.Context, table *Table) error {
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
	table.SetSensor(SensorConntrack)
	dumpAddr := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	// Best effort: a kernel that refuses the dump still delivers the
	// subscribed events through the same socket.
	_ = unix.Sendto(fd, conntrackDumpRequest(), 0, dumpAddr)
	go func() {
		defer func() { _ = unix.Close(fd) }()
		go func() {
			<-ctx.Done()
			_ = unix.Close(fd)
		}()
		go func() {
			ticker := time.NewTicker(conntrackRefreshInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					_ = unix.Sendto(fd, conntrackDumpRequest(), 0, dumpAddr)
				}
			}
		}()
		buf := make([]byte, 65535)
		for {
			n, _, err := unix.Recvfrom(fd, buf, 0)
			if err != nil {
				if err == unix.ENOBUFS || err == unix.EINTR {
					continue
				}
				return
			}
			now := time.Now()
			for _, msg := range SplitNetlinkMessages(buf[:n]) {
				if rec, ok := ParseConntrackMessage(msg); ok {
					table.Observe(rec, now)
				}
			}
		}
	}()
	return nil
}

// StartAFPacketListener opens a raw packet socket bound to all
// interfaces (Ifindex 0) so external and loopback traffic are both
// seen. It needs CAP_NET_RAW; refusal is returned so the caller falls
// back to the proc source. Loopback packets are delivered twice (an
// outgoing and an incoming copy), so the outgoing loopback copy is
// skipped to avoid double counters and duplicate DNS queries.
func StartAFPacketListener(ctx context.Context, table *Table) error {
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
	loIndexes := make(map[int]bool)
	if ifaces, ierr := net.Interfaces(); ierr == nil {
		for _, ifi := range ifaces {
			if ifi.Flags&net.FlagLoopback != 0 {
				loIndexes[ifi.Index] = true
			}
		}
	}
	table.SetSensor(SensorAFPacket)
	go func() {
		defer func() { _ = unix.Close(fd) }()
		go func() {
			<-ctx.Done()
			_ = unix.Close(fd)
		}()
		buf := make([]byte, 65535)
		for {
			n, from, err := unix.Recvfrom(fd, buf, 0)
			if err != nil {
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
	if err := StartConntrackListener(ctx, table); err == nil {
		return SensorConntrack, true
	}
	if err := StartAFPacketListener(ctx, table); err == nil {
		return SensorAFPacket, true
	}
	return SensorProc, false
}
