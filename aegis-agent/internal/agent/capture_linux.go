//go:build linux

package agent

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"time"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/capture"
	"golang.org/x/sys/unix"
)

func captureHtons(v uint16) uint16 {
	var probe [2]byte
	probe[0] = 1
	if binary.LittleEndian.Uint16(probe[:]) == 1 {
		return (v << 8) | (v >> 8)
	}
	return v
}

// startCaptureTap feeds raw frames from one interface into the
// session until a cap stops it. Needs CAP_NET_RAW; refusal surfaces
// to the operator as a failed start, never as an empty capture.
func openCaptureSocket(ifaceName string) (int, error) {
	if ifaceName == "" {
		ifaceName = "lo"
	}
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return -1, fmt.Errorf("capture interface %q: %w", ifaceName, err)
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(captureHtons(unix.ETH_P_ALL)))
	if err != nil {
		return -1, fmt.Errorf("capture socket: %w", err)
	}
	sockaddr := &unix.SockaddrLinklayer{Protocol: captureHtons(unix.ETH_P_ALL), Ifindex: iface.Index}
	if err := unix.Bind(fd, sockaddr); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("capture bind: %w", err)
	}
	return fd, nil
}

func (a *Agent) startCaptureTap(ctx context.Context, session *capture.Session) error {
	fd, err := openCaptureSocket(session.Iface)
	if err != nil {
		return err
	}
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
			if !session.WriteFrame(time.Now(), buf[:n]) {
				return
			}
		}
	}()
	return nil
}

// startContinuousCaptureTap feeds raw frames into the bounded ring until the
// ring stops (error) or the agent context ends. It uses the same CAP_NET_RAW
// path as on-demand capture; a refusal is returned to the caller and surfaced
// in the heartbeat as tap_unavailable.
func (a *Agent) startContinuousCaptureTap(ctx context.Context, ring *capture.Ring) error {
	fd, err := openCaptureSocket(ring.Iface())
	if err != nil {
		return err
	}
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
			if !ring.WriteFrame(time.Now(), buf[:n]) {
				return
			}
		}
	}()
	return nil
}
