package flow

import (
	"os"
	"strings"
	"testing"
	"time"
)

func fakeProcEntry(name string, dir bool) os.DirEntry {
	return fakeDirEntry{name: name, dir: dir}
}

type fakeDirEntry struct {
	name string
	dir  bool
}

func (e fakeDirEntry) Name() string { return e.name }
func (e fakeDirEntry) IsDir() bool  { return e.dir }
func (e fakeDirEntry) Type() os.FileMode {
	if e.dir {
		return os.ModeDir
	}
	return 0
}
func (e fakeDirEntry) Info() (os.FileInfo, error) { return nil, os.ErrNotExist }

// TestParseProcNetInodesKeepsTupleAndInode verifies the /proc/net parser for
// IPv4 and IPv6 TCP/UDP rows and that LISTEN/dead rows with no peer are
// skipped instead of inventing an owner mapping.
func TestParseProcNetInodesKeepsTupleAndInode(t *testing.T) {
	tcp := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 0200007F:C350 01 00000000:00000000 00:00000000 00000000     0        0 4242 1 0 100 0 0 10 0
   1: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 9999 1 0 100 0 0 10 0
   2: 0100007F:1F91 0200007F:C351 06 00000000:00000000 00:00000000 00000000     0        0 0 1 0 100 0 0 10 0
`
	rows := parseProcNetInodes(tcp, "tcp")
	if len(rows) != 1 {
		t.Fatalf("parsed rows = %d, want 1: %+v", len(rows), rows)
	}
	got := rows[0]
	if got.proto != "tcp" || got.localIP != "127.0.0.1" || got.localPort != 8080 ||
		got.remoteIP != "127.0.0.2" || got.remotePort != 50000 || got.inode != 4242 {
		t.Fatalf("row = %+v", got)
	}

	v6 := `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:1F90 00000000000000000000000002000000:C350 01 00000000:00000000 00:00000000 00000000     0        0 7777 1 0 100 0 0 10 0
`
	rows = parseProcNetInodes(v6, "tcp6")
	if len(rows) != 1 || rows[0].localIP != "::1" || rows[0].remoteIP != "::2" || rows[0].inode != 7777 {
		t.Fatalf("v6 rows = %+v", rows)
	}

	udp := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 0100007F:0035 0100007F:9999 01 00000000:00000000 00:00000000 00000000     0        0 5555 1 0 0 0
   1: 0100007F:0036 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 5556 1 0 0 0
`
	rows = parseProcNetInodes(udp, "udp")
	if len(rows) != 1 || rows[0].proto != "udp" || rows[0].inode != 5555 {
		t.Fatalf("udp rows = %+v", rows)
	}
}

func TestScanProcSocketOwnersMapsInodeToPIDAndComm(t *testing.T) {
	tcp := "h\n   0: 0100007F:1F90 0100007F:C350 01 00000000:00000000 00:00000000 00000000 0 0 4242 1 0 100 0 0 10 0\n"
	files := map[string]string{
		"proc/net/tcp":   tcp,
		"proc/123/fd/3":  "socket:[4242]",
		"proc/123/comm":  "python3\n",
		"proc/124/fd/5":  "pipe:[1]",
		"proc/self/comm": "ignored",
	}
	readFile := func(path string) ([]byte, error) {
		value, ok := files[strings.ReplaceAll(path, "\\", "/")]
		if !ok {
			return nil, os.ErrNotExist
		}
		return []byte(value), nil
	}
	readDir := func(path string) ([]os.DirEntry, error) {
		switch strings.ReplaceAll(path, "\\", "/") {
		case "proc":
			return []os.DirEntry{fakeProcEntry("123", true), fakeProcEntry("124", true), fakeProcEntry("self", true), fakeProcEntry("net", true)}, nil
		case "proc/123/fd":
			return []os.DirEntry{fakeProcEntry("3", false)}, nil
		case "proc/124/fd":
			return []os.DirEntry{fakeProcEntry("5", false)}, nil
		default:
			return nil, os.ErrPermission
		}
	}
	readlink := func(path string) (string, error) {
		value, ok := files[strings.ReplaceAll(path, "\\", "/")]
		if !ok {
			return "", os.ErrNotExist
		}
		return value, nil
	}
	idx := scanProcSocketOwners("proc", readFile, readDir, readlink)
	key := SocketKey{Proto: "tcp", SrcIP: "127.0.0.1", SrcPort: 8080, DstIP: "127.0.0.1", DstPort: 50000}
	owner, ok := idx[key]
	if !ok || owner.PID != 123 || owner.Process != "python3" {
		t.Fatalf("owner index = %+v, want pid 123 python3", idx)
	}
	if len(idx) != 1 {
		t.Fatalf("index size = %d, want 1", len(idx))
	}
}

func TestEnrichOwnersMatchesForwardAndReverseAndPreservesConflicts(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	var emitted []Record
	table := NewTable(16, func(r Record) { emitted = append(emitted, r) })
	// Inbound flow: socket local tuple is the flow's reverse tuple.
	table.Observe(Record{
		Proto: "tcp", SrcIP: "10.0.0.2", SrcPort: 50000, DstIP: "10.0.0.1", DstPort: 443,
		State: StateEstablished, Sensor: SensorConntrack,
	}, t0)
	owner := SocketOwnerIndex{
		{SrcIP: "10.0.0.1", SrcPort: 443, DstIP: "10.0.0.2", DstPort: 50000, Proto: "tcp"}: {PID: 4242, Process: "curl"},
	}
	if got := table.EnrichOwners(owner); got != 1 {
		t.Fatalf("EnrichOwners reverse = %d, want 1", got)
	}
	if got := table.EnrichOwners(owner); got != 0 {
		t.Fatalf("second EnrichOwners = %d, want 0", got)
	}
	// A conflicting PID must not overwrite the owner already learned.
	conflict := SocketOwnerIndex{
		{SrcIP: "10.0.0.2", SrcPort: 50000, DstIP: "10.0.0.1", DstPort: 443, Proto: "tcp"}: {PID: 99, Process: "other"},
	}
	if got := table.EnrichOwners(conflict); got != 0 {
		t.Fatalf("conflicting EnrichOwners = %d, want 0", got)
	}
	if stats := table.Stats(); stats.OwnerEnriched != 1 {
		t.Fatalf("OwnerEnriched = %d, want 1", stats.OwnerEnriched)
	}
	table.Observe(Record{
		Proto: "tcp", SrcIP: "10.0.0.2", SrcPort: 50000, DstIP: "10.0.0.1", DstPort: 443,
		CloseSeen: true, State: StateEstablished, Sensor: SensorConntrack,
	}, t0.Add(time.Second))
	if len(emitted) != 1 || emitted[0].State != StateClosed || emitted[0].OwnerPID != 4242 || emitted[0].OwnerProcess != "curl" {
		t.Fatalf("closed flow lost owner: %+v", emitted)
	}
}

func TestEnrichOwnersIPv6ForwardTuple(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	table := NewTable(8, func(Record) {})
	table.Observe(Record{Proto: "udp", SrcIP: "2001:db8::1", SrcPort: 5353, DstIP: "2001:db8::2", DstPort: 53, State: StateEstablished, Sensor: SensorConntrack}, t0)
	owner := SocketOwnerIndex{
		{SrcIP: "2001:db8::1", SrcPort: 5353, DstIP: "2001:db8::2", DstPort: 53, Proto: "udp"}: {PID: 7, Process: "resolver"},
	}
	if got := table.EnrichOwners(owner); got != 1 {
		t.Fatalf("EnrichOwners IPv6 = %d, want 1", got)
	}
	table.Observe(Record{Proto: "udp", SrcIP: "2001:db8::1", SrcPort: 5353, DstIP: "2001:db8::2", DstPort: 53, CloseSeen: true, State: StateEstablished, Sensor: SensorConntrack}, t0.Add(time.Second))
	if st := table.Stats(); st.OwnerEnriched != 1 {
		t.Fatalf("OwnerEnriched = %d", st.OwnerEnriched)
	}
}
