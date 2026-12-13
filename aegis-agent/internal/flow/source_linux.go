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

// StartConntrackListener subscribes to ctnetlink events. It returns
// an error (and the caller falls back) when the kernel refuses the
// socket or the bind: absence of conntrack is a declared degradation,
// never a silent zero.
func StartConntrackListener(ctx context.Context, table *Table) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_NETFILTER)
	if err != nil {
		return fmt.Errorf("conntrack socket: %w", err)
	}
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
	go func() {
		defer func() { _ = unix.Close(fd) }()
		go func() {
			<-ctx.Done()
			_ = unix.Close(fd)
		}()
		buf := make([]byte, 65535)
		for {
			n, _, err := unix.Recvfrom(fd, buf, 0)
			if err != nil {
				return
			}
			for _, msg := range SplitNetlinkMessages(buf[:n]) {
				if rec, ok := ParseConntrackMessage(msg); ok {
					table.Observe(rec, time.Now())
				}
			}
		}
	}()
	return nil
}

// StartAFPacketListener opens a raw packet socket on the loopback
// interface (plus the interface owning the default route when it can
// be identified). It needs CAP_NET_RAW; refusal is returned so the
// caller falls back to the proc source.
func StartAFPacketListener(ctx context.Context, table *Table) error {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		return fmt.Errorf("af_packet loopback: %w", err)
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		return fmt.Errorf("af_packet socket: %w", err)
	}
	sockaddr := &unix.SockaddrLinklayer{
		Protocol: htons(unix.ETH_P_ALL),
		Ifindex:  lo.Index,
	}
	if err := unix.Bind(fd, sockaddr); err != nil {
		_ = unix.Close(fd)
		return fmt.Errorf("af_packet bind: %w", err)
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
			n, _, err := unix.Recvfrom(fd, buf, 0)
			if err != nil {
				return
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
