package kernel

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	auditKV     = regexp.MustCompile(`(\w+)=("[^"]*"|\S+)`)
	auditTime   = regexp.MustCompile(`audit\((\d+\.\d+):(\d+)\)`)
	auditSerial = regexp.MustCompile(`audit\((\d+\.\d+:\d+)\)`)
	// Syscall numbers are architecture-specific. Audit records carry arch=;
	// mapping x86_64 numbers for every architecture silently missed execs on
	// aarch64 and 32-bit compat tasks. Textual names stay accepted everywhere.
	execSyscallsByArch = map[string]map[string]bool{
		"c000003e": {"59": true, "322": true},  // x86_64: execve, execveat
		"40000003": {"11": true, "358": true},  // i386: execve, execveat
		"c00000b7": {"221": true, "281": true}, // aarch64: execve, execveat
		"40000028": {"11": true, "387": true},  // arm EABI: execve, execveat
	}
)

func isExecSyscall(kv map[string]string) bool {
	syscall := strings.ToLower(strings.TrimSpace(kv["syscall"]))
	if syscall == "execve" || syscall == "execveat" {
		return true
	}
	if syscall == "" {
		return false
	}
	arch := strings.ToLower(strings.TrimSpace(kv["arch"]))
	if arch == "" {
		// Legacy/synthetic records without arch keep the historical x86_64
		// numbers accepted; real auditd records always include arch=.
		arch = "c000003e"
	}
	return execSyscallsByArch[arch][syscall]
}

func ParseAuditRecord(lines []string) (map[string]any, error) {
	if len(lines) == 0 {
		return nil, nil
	}
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "type=SYSCALL") {
		return nil, nil
	}
	var syscallLine string
	for _, line := range lines {
		if strings.Contains(line, "type=SYSCALL") {
			syscallLine = line
			break
		}
	}
	if syscallLine == "" {
		return nil, nil
	}
	kv := parseAuditKV(syscallLine)
	if kv["success"] != "yes" || !isExecSyscall(kv) {
		return nil, nil
	}
	pid, _ := strconv.Atoi(kv["pid"])
	if pid < 1 {
		return nil, nil
	}
	ppid, _ := strconv.Atoi(kv["ppid"])
	uid, _ := strconv.Atoi(firstNonEmpty(kv["uid"], kv["auid"], "0"))
	exe := kv["exe"]
	comm := filepath.Base(exe)
	if comm == "." || comm == "/" || comm == "" {
		comm = "unknown"
	}
	if comm == "unknown" {
		for _, line := range lines {
			if strings.Contains(line, "type=EXECVE") {
				execKV := parseAuditKV(line)
				if a0 := execKV["a0"]; a0 != "" {
					comm = filepath.Base(a0)
					break
				}
			}
		}
	}
	tsNS := int64(0)
	if match := auditTime.FindStringSubmatch(syscallLine); len(match) == 3 {
		if seconds, err := strconv.ParseFloat(match[1], 64); err == nil {
			tsNS = int64(seconds * 1e9)
		}
	}
	serial := ""
	if match := auditSerial.FindStringSubmatch(syscallLine); len(match) == 2 {
		serial = match[1]
	}
	eventID := fmt.Sprintf("audit-%s", serial)
	if serial == "" {
		eventID = fmt.Sprintf("audit-%d-%d", pid, time.Now().UnixNano())
	}
	quality := "full"
	if strings.TrimSpace(exe) == "" {
		// The executable path is part of the process identity; an event without
		// it must not claim full quality just because comm could be recovered.
		quality = "degraded:missing-exe"
	}
	event := map[string]any{
		"schema_version": 2,
		"event_id":       eventID,
		"pid":            pid,
		"ppid":           ppid,
		"uid":            uid,
		"comm":           comm,
		"filename":       exe,
		"event_type":     "PROCESS_CREATED",
		"provenance":     "auditd",
		"quality":        quality,
	}
	if tsNS > 0 {
		event["ts_wall_ns"] = tsNS
	}
	return event, nil
}

func parseAuditKV(line string) map[string]string {
	out := make(map[string]string)
	for _, match := range auditKV.FindAllStringSubmatch(line, -1) {
		if len(match) >= 3 {
			out[match[1]] = strings.Trim(match[2], `"`)
		}
	}
	return out
}

type AuditdTailer struct {
	Path   string
	offset int64
	info   os.FileInfo
}

func NewAuditdTailer(path string) *AuditdTailer {
	return &AuditdTailer{Path: path}
}

// SeekEnd positions the tailer at the current end of the file. It is used when
// a kernel collector fails mid-run and the auditd tailer starts as a
// replacement: old audit history must not be replayed as fresh events.
func (t *AuditdTailer) SeekEnd() error {
	info, err := os.Stat(t.Path)
	if os.IsNotExist(err) {
		t.offset = 0
		t.info = nil
		return nil
	}
	if err != nil {
		return err
	}
	t.info = info
	t.offset = info.Size()
	return nil
}

// Poll reads at most 1 MiB and returns only successful exec records. Only
// newline-terminated records are consumed: a partial trailing line stays
// unread so the next poll can assemble it instead of losing the record. A
// replaced file (new inode) is detected with SameFile and read from the start,
// even when the new file is not smaller than the old offset.
func (t *AuditdTailer) Poll() []map[string]any {
	events := make([]map[string]any, 0)
	file, err := os.Open(t.Path)
	if err != nil {
		t.offset = 0
		t.info = nil
		return events
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return events
	}
	if t.info != nil && !os.SameFile(t.info, info) {
		t.offset = 0
	}
	if info.Size() < t.offset {
		t.offset = 0
	}
	t.info = info
	if _, err := file.Seek(t.offset, 0); err != nil {
		t.offset = 0
		t.info = nil
		return events
	}
	buffer := make([]byte, 1<<20)
	n, readErr := io.ReadFull(file, buffer)
	if readErr != nil && readErr != io.EOF && readErr != io.ErrUnexpectedEOF {
		return events
	}
	if n == 0 {
		return events
	}
	chunk := buffer[:n]
	cut := bytes.LastIndexByte(chunk, '\n')
	if cut < 0 {
		if n < len(buffer) {
			// The only bytes available are an incomplete record. Do not move the
			// offset: a later poll sees the complete line.
			return events
		}
		// A single record longer than the poll window would block the tailer
		// forever; skip this window so the next record can be reached.
		t.offset += int64(n)
		return events
	}
	t.offset += int64(cut + 1)
	records := groupAuditRecords(strings.Split(string(chunk[:cut+1]), "\n"))
	for _, record := range records {
		event, err := ParseAuditRecord(record)
		if err == nil && event != nil {
			events = append(events, event)
		}
	}
	return events
}

func groupAuditRecords(lines []string) [][]string {
	groups := make(map[string][]string)
	order := make([]string, 0)
	for _, line := range lines {
		if !strings.HasPrefix(line, "type=") {
			continue
		}
		serial := ""
		if match := auditSerial.FindStringSubmatch(line); len(match) == 2 {
			serial = match[1]
		}
		if serial == "" {
			continue
		}
		if _, ok := groups[serial]; !ok {
			order = append(order, serial)
		}
		groups[serial] = append(groups[serial], line)
	}
	records := make([][]string, 0, len(order))
	for _, serial := range order {
		records = append(records, groups[serial])
	}
	return records
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}
