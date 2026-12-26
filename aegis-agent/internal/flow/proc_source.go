package flow

import "time"

// ProcRecords reads the kernel flow snapshots available to an
// unprivileged process, in preference order: nf_conntrack (richest,
// root-readable only) then /proc/net/tcp + udp for IPv4 and IPv6. The
// returned sensor tag says which source actually answered, so
// degradation is visible in every emitted record and in the heartbeat
// summary.
func ProcRecords(readFile func(string) ([]byte, error)) (string, []Record, error) {
	if data, err := readFile("/proc/net/nf_conntrack"); err == nil {
		if recs := ParseNfConntrack(string(data)); len(recs) > 0 {
			return SensorProc, recs, nil
		}
	}
	var out []Record
	var firstErr error
	for _, spec := range []struct{ path, proto string }{
		{"/proc/net/tcp", "tcp"},
		{"/proc/net/tcp6", "tcp"},
		{"/proc/net/udp", "udp"},
		{"/proc/net/udp6", "udp"},
	} {
		data, err := readFile(spec.path)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		out = append(out, ParseProcNet(string(data), spec.proto)...)
	}
	if len(out) == 0 && firstErr != nil {
		return SensorProc, nil, firstErr
	}
	return SensorProc, out, nil
}

// PollProcOnce folds one proc snapshot into the table.
func PollProcOnce(readFile func(string) ([]byte, error), table *Table, now time.Time, interval time.Duration) (string, error) {
	sensor, records, err := ProcRecords(readFile)
	if err != nil {
		return sensor, err
	}
	table.ObserveSnapshot(records, now, interval)
	return sensor, nil
}
