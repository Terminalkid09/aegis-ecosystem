//go:build linux

package flow

import "golang.org/x/sys/unix"

// conntrackEventFilter coalesces two redundant ctnetlink notifications
// that match the verified IPv4 TCP layouts:
//   - the SYN_RECV update (the creation event already admitted the flow,
//     and ESTABLISHED or CLOSE carries the next state change);
//   - the DESTROY notification for TCP entries in TIME_WAIT or CLOSE
//     (the matching close update already emitted the closed flow).
//
// In aggressive mode, used while the live table is small and counters are
// refreshed every second, the ESTABLISHED update is also coalesced: the
// creation event already admitted the flow, counters are absent from that
// event, and the next GET refresh derives the state (within one second)
// without losing any flow lifecycle event.
//
// Every other message, and any message whose bytes do not match the
// template, is accepted. No lifecycle or state change is discarded for
// unknown layouts.
func conntrackEventFilter(aggressive bool) []unix.SockFilter {
	const accept = uint32(0xffffffff)
	jeqK := uint16(unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K)
	var prog []unix.SockFilter
	labels := map[string]int{}
	fixups := map[int]string{}
	emit := func(code uint16, jt, jf uint8, k uint32) int {
		prog = append(prog, unix.SockFilter{Code: code, Jt: jt, Jf: jf, K: k})
		return len(prog) - 1
	}
	label := func(name string) { labels[name] = len(prog) }
	ja := func(name string) {
		idx := emit(unix.BPF_JMP|unix.BPF_JA, 0, 0, 0)
		fixups[idx] = name
	}
	retAccept := func() { emit(unix.BPF_RET|unix.BPF_K, 0, 0, accept) }
	retDrop := func() { emit(unix.BPF_RET|unix.BPF_K, 0, 0, 0) }
	requireJEQ := func(k uint32) {
		emit(jeqK, 1, 0, k)
		retAccept()
	}
	loadByte := func(off uint32) { emit(unix.BPF_LD|unix.BPF_B|unix.BPF_ABS, 0, 0, off) }
	loadHalfBE := func(off uint32) { emit(unix.BPF_LD|unix.BPF_H|unix.BPF_ABS, 0, 0, off) }
	requireHalf := func(off, k uint32) {
		loadHalfBE(off)
		requireJEQ(k)
	}
	requireByte := func(off, k uint32) {
		loadByte(off)
		requireJEQ(k)
	}

	// Dispatch by exact datagram size: 196 is an IPv4 TCP update event
	// without counters, 212 is a DESTROY event with accounting counters.
	// Halfword packet loads are big-endian, so little-endian bytes are
	// compared in swapped form (34 00 -> 0x3400).
	emit(unix.BPF_LD|unix.BPF_W|unix.BPF_LEN, 0, 0, 0)
	emit(jeqK, 0, 1, 196)
	ja("syn")
	emit(jeqK, 0, 1, 212)
	ja("destroy")
	retAccept()

	// SYN_RECV update template: nlmsg type 0x0100, flags 0, AF_INET,
	// TCP tuple + protoinfo, state 2 at offset 160.
	label("syn")
	requireHalf(4, 0x0001)
	requireHalf(6, 0x0000)
	requireByte(16, 2)
	requireHalf(20, 0x3400)
	requireHalf(22, 0x0180)
	requireHalf(44, 0x1c00)
	requireHalf(46, 0x0280)
	requireHalf(48, 0x0500)
	requireHalf(50, 0x0100)
	requireByte(52, 6)
	requireHalf(72, 0x3400)
	requireHalf(74, 0x0280)
	requireHalf(148, 0x3000)
	requireHalf(150, 0x0480)
	requireHalf(152, 0x2c00)
	requireHalf(154, 0x0180)
	requireHalf(156, 0x0500)
	requireHalf(158, 0x0100)
	loadByte(160)
	if aggressive {
		emit(jeqK, 0, 1, tcpConntrackSynRecv)
		retDrop()
		emit(jeqK, 0, 1, tcpConntrackEstablished)
		retDrop()
		retAccept()
	} else {
		emit(jeqK, 1, 0, tcpConntrackSynRecv)
		retAccept()
		retDrop()
	}

	// DESTROY template with accounting counters: nlmsg type 0x0102,
	// flags 0, AF_INET, counters orig/reply, TCP protoinfo; drop only
	// TIME_WAIT (7) and CLOSE (8).
	label("destroy")
	requireHalf(4, 0x0201)
	requireHalf(6, 0x0000)
	requireByte(16, 2)
	requireHalf(20, 0x3400)
	requireHalf(22, 0x0180)
	requireHalf(44, 0x1c00)
	requireHalf(46, 0x0280)
	requireHalf(48, 0x0500)
	requireHalf(50, 0x0100)
	requireByte(52, 6)
	requireHalf(72, 0x3400)
	requireHalf(74, 0x0280)
	requireHalf(124, 0x0800)
	requireHalf(126, 0x0c00)
	requireHalf(132, 0x0800)
	requireHalf(134, 0x0300)
	requireHalf(140, 0x1c00)
	requireHalf(142, 0x0980)
	requireHalf(168, 0x1c00)
	requireHalf(170, 0x0a80)
	requireHalf(196, 0x1000)
	requireHalf(198, 0x0480)
	requireHalf(200, 0x0c00)
	requireHalf(202, 0x0180)
	requireHalf(204, 0x0500)
	requireHalf(206, 0x0100)
	loadByte(208)
	emit(jeqK, 2, 0, tcpConntrackClose)
	emit(jeqK, 1, 0, tcpConntrackTimeWait)
	retAccept()
	retDrop()

	for idx, name := range fixups {
		target, ok := labels[name]
		if !ok || target <= idx {
			return []unix.SockFilter{{Code: unix.BPF_RET | unix.BPF_K, K: accept}}
		}
		prog[idx].K = uint32(target - (idx + 1))
	}
	return prog
}

func attachConntrackEventFilter(fd int, aggressive bool) error {
	filters := conntrackEventFilter(aggressive)
	prog := &unix.SockFprog{Len: uint16(len(filters)), Filter: &filters[0]}
	return unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, prog)
}
