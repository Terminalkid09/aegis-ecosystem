package flow

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	// maxOwnerPIDs and maxOwnerFDs bound one /proc scan so a busy or hostile
	// host cannot turn best-effort owner attribution into an unbounded walk.
	maxOwnerPIDs = 4096
	maxOwnerFDs  = 65536
)

// SocketKey is the local/remote 5-tuple of a socket as reported by
// /proc/net/{tcp,tcp6,udp,udp6}. It matches a flow entry in either
// direction: an accepted inbound flow has the socket tuple reversed.
type SocketKey struct {
	Proto   string
	SrcIP   string
	SrcPort int
	DstIP   string
	DstPort int
}

// SocketOwner is the process identity found for a socket inode.
type SocketOwner struct {
	PID     int
	Process string
}

// SocketOwnerIndex maps proc-reported socket tuples to process owners.
// It is built from one bounded /proc snapshot and applied only to live
// entries, so a reused tuple cannot inherit an old owner from the cache.
type SocketOwnerIndex map[SocketKey]SocketOwner

type procNetSocket struct {
	proto      string
	localIP    string
	localPort  int
	remoteIP   string
	remotePort int
	inode      uint64
}

// parseProcNetInodes parses the local/remote tuple and inode of one
// /proc/net/{tcp,tcp6,udp,udp6} table. LISTEN and dead sockets have no
// usable peer and are skipped; rows without a positive inode are ignored.
func parseProcNetInodes(content, proto string) []procNetSocket {
	proto = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(proto)), "6")
	proto = NormalizeProto(proto)
	if proto == "" {
		return nil
	}
	var out []procNetSocket
	for i, line := range strings.Split(content, "\n") {
		if i == 0 {
			continue // header
		}
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 10 {
			continue
		}
		localIP, localPort, okLocal := parseProcAddr(fields[1])
		if !okLocal {
			continue
		}
		remoteIP, remotePort, okRemote := parseProcAddr(fields[2])
		if !okRemote || remotePort == 0 || localPort == 0 {
			continue
		}
		if remoteIP == "0.0.0.0" || remoteIP == "::" {
			continue
		}
		switch fields[3] {
		case "06", "07", "0A": // TIME_WAIT, CLOSE, LISTEN
			continue
		}
		inode, err := strconv.ParseUint(fields[9], 10, 64)
		if err != nil || inode == 0 {
			continue
		}
		out = append(out, procNetSocket{
			proto: proto, localIP: localIP, localPort: localPort,
			remoteIP: remoteIP, remotePort: remotePort, inode: inode,
		})
	}
	return out
}

func procSocketKey(proto, localIP string, localPort int, remoteIP string, remotePort int) (SocketKey, bool) {
	proto = NormalizeProto(proto)
	localIP = canonicalIP(localIP)
	remoteIP = canonicalIP(remoteIP)
	if proto == "" || localIP == "" || remoteIP == "" || localPort <= 0 || localPort > 65535 || remotePort <= 0 || remotePort > 65535 {
		return SocketKey{}, false
	}
	return SocketKey{
		Proto: proto, SrcIP: localIP, SrcPort: localPort,
		DstIP: remoteIP, DstPort: remotePort,
	}, true
}

// ScanProcSocketOwners reads /proc net tables and walks numeric PID fd links to
// map socket inodes to (PID, comm). It is best effort: permission errors on
// another user's task are ignored and that socket stays unknown. The PID and
// fd walk is bounded and never touches socket data.
func ScanProcSocketOwners(procRoot string) SocketOwnerIndex {
	return scanProcSocketOwners(procRoot, os.ReadFile, os.ReadDir, os.Readlink)
}

func scanProcSocketOwners(
	procRoot string,
	readFile func(string) ([]byte, error),
	readDir func(string) ([]os.DirEntry, error),
	readlink func(string) (string, error),
) SocketOwnerIndex {
	tables := []struct{ name, proto string }{
		{"tcp", "tcp"},
		{"tcp6", "tcp"},
		{"udp", "udp"},
		{"udp6", "udp"},
	}
	var sockets []procNetSocket
	wanted := make(map[uint64]struct{})
	for _, table := range tables {
		data, err := readFile(filepath.Join(procRoot, "net", table.name))
		if err != nil {
			continue
		}
		for _, sock := range parseProcNetInodes(string(data), table.proto) {
			sockets = append(sockets, sock)
			wanted[sock.inode] = struct{}{}
		}
	}
	if len(wanted) == 0 {
		return SocketOwnerIndex{}
	}

	entries, err := readDir(procRoot)
	if err != nil {
		return SocketOwnerIndex{}
	}
	inodeOwner := make(map[uint64]SocketOwner)
	names := make(map[int]string)
	pidsSeen := 0
	fdsSeen := 0
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 {
			continue
		}
		pidsSeen++
		if pidsSeen > maxOwnerPIDs {
			break
		}
		fdDir := filepath.Join(procRoot, entry.Name(), "fd")
		fds, err := readDir(fdDir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			fdsSeen++
			if fdsSeen > maxOwnerFDs {
				break
			}
			target, err := readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil {
				continue
			}
			const prefix = "socket:["
			if !strings.HasPrefix(target, prefix) || !strings.HasSuffix(target, "]") {
				continue
			}
			inode, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(target, prefix), "]"), 10, 64)
			if err != nil {
				continue
			}
			if _, ok := wanted[inode]; !ok {
				continue
			}
			if _, ok := inodeOwner[inode]; ok {
				continue
			}
			name, ok := names[pid]
			if !ok {
				if data, err := readFile(filepath.Join(procRoot, entry.Name(), "comm")); err == nil {
					name = boundedProcessName(string(data))
				}
				names[pid] = name
			}
			inodeOwner[inode] = SocketOwner{PID: pid, Process: name}
		}
		if fdsSeen > maxOwnerFDs {
			break
		}
	}

	out := SocketOwnerIndex{}
	for _, sock := range sockets {
		owner, ok := inodeOwner[sock.inode]
		if !ok {
			continue
		}
		key, ok := procSocketKey(sock.proto, sock.localIP, sock.localPort, sock.remoteIP, sock.remotePort)
		if !ok {
			continue
		}
		if _, exists := out[key]; exists {
			continue
		}
		out[key] = owner
	}
	return out
}

func boundedProcessName(raw string) string {
	name := strings.TrimSpace(raw)
	if name == "" {
		return ""
	}
	// comm is a single line up to TASK_COMM_LEN (16 bytes including NUL).
	// Trim control characters so a malformed proc entry cannot poison the
	// JSON event with newlines or separators.
	name = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, name)
	if len(name) > 128 {
		name = name[:128]
	}
	return name
}
