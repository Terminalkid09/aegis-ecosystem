//go:build windows

package honeytoken

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/xml"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// FileSystemAuditGUID is the Windows audit subcategory GUID for "File System"
// (auditpol /get /subcategory:{GUID}); it is locale independent.
const FileSystemAuditGUID = "{0CCE921D-69AE-11D9-BED3-505054503030}"

var (
	advapi32    = windows.NewLazySystemDLL("advapi32.dll")
	procGetSacl = advapi32.NewProc("GetSecurityDescriptorSacl")
)

func (d *winDetector) debugf(msg string, args ...any) {
	if os.Getenv("AEGIS_HONEYTOKEN_DEBUG") != "1" || d.log == nil {
		return
	}
	d.log.Warn("honeytoken-debug "+msg, args...)
}

func baseName(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	p = strings.TrimRight(p, "/")
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[i+1:]
	}
	return p
}

// enablePrivilege turns on a token privilege (SeSecurityPrivilege for SACL).
func enablePrivilege(name string) error {
	var token windows.Token
	err := windows.OpenProcessToken(
		windows.CurrentProcess(),
		windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY,
		&token,
	)
	if err != nil {
		return err
	}
	defer token.Close()
	privName, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, privName, &luid); err != nil {
		return err
	}
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	tp.Privileges[0].Luid = luid
	tp.Privileges[0].Attributes = windows.SE_PRIVILEGE_ENABLED
	return windows.AdjustTokenPrivileges(token, false, &tp, 0, nil, nil)
}

// setReadAuditSACL adds a success audit ACE for Everyone on read data (0x1).
func setReadAuditSACL(path string) error {
	if err := enablePrivilege("SeSecurityPrivilege"); err != nil {
		return fmt.Errorf("enable SeSecurityPrivilege: %w", err)
	}
	sd, err := windows.SecurityDescriptorFromString("S:(AU;SA;0x1;;;WD)")
	if err != nil {
		return fmt.Errorf("build SACL SDDL: %w", err)
	}
	var present int32
	var sacl *windows.ACL
	var defaulted int32
	r1, _, e1 := procGetSacl.Call(
		uintptr(unsafe.Pointer(sd)),
		uintptr(unsafe.Pointer(&present)),
		uintptr(unsafe.Pointer(&sacl)),
		uintptr(unsafe.Pointer(&defaulted)),
	)
	if r1 == 0 {
		return fmt.Errorf("GetSecurityDescriptorSacl: %v", e1)
	}
	if present == 0 || sacl == nil {
		return fmt.Errorf("SACL missing from security descriptor")
	}
	if err := windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.SACL_SECURITY_INFORMATION,
		nil, nil, nil, sacl,
	); err != nil {
		return fmt.Errorf("SetNamedSecurityInfo SACL: %w", err)
	}
	return nil
}

// auditFileSystemEnabled is true only when auditpol reports "File System"
// success auditing is enabled for the current host. Failure (for example a
// non-elevated agent) is reported as false, so the heartbeat says "none"
// instead of claiming a mechanism that cannot deliver events.
func auditFileSystemEnabled() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(
		ctx, "auditpol", "/get", "/subcategory:"+FileSystemAuditGUID, "/r",
	).Output()
	if err != nil {
		return false
	}
	reader := csv.NewReader(strings.NewReader(string(out)))
	records, err := reader.ReadAll()
	if err != nil {
		return false
	}
	for _, rec := range records {
		hasGUID := false
		for _, field := range rec {
			if strings.EqualFold(strings.TrimSpace(field), FileSystemAuditGUID) {
				hasGUID = true
				break
			}
		}
		if !hasGUID || len(rec) < 5 {
			continue
		}
		setting := strings.ToLower(strings.TrimSpace(rec[4]))
		if setting == "" {
			return false
		}
		for _, off := range []string{"no auditing", "nessun", "keine", "aucun", "sin ", "não", "non "} {
			if strings.HasPrefix(setting, off) {
				return false
			}
		}
		return true
	}
	return false
}

type winDetector struct {
	sink *Manager
	log  *slog.Logger

	mu           sync.Mutex
	files        map[string]File
	policyOn     bool
	saclFailed   bool
	policyCheck  time.Time
	closed       bool
	started      bool
	cancel       context.CancelFunc
	lastRecordID uint64
	baselineDone bool
}

func newDetector(sink *Manager, log *slog.Logger) detector {
	d := &winDetector{
		sink:  sink,
		log:   log,
		files: map[string]File{},
	}
	d.policyOn = auditFileSystemEnabled()
	d.policyCheck = time.Now()
	return d
}

func (d *winDetector) refreshPolicy() bool {
	d.mu.Lock()
	now := time.Now()
	if now.Sub(d.policyCheck) < 15*time.Second {
		out := d.policyOn
		d.mu.Unlock()
		return out
	}
	d.mu.Unlock()
	value := auditFileSystemEnabled()
	d.mu.Lock()
	d.policyOn = value
	d.policyCheck = time.Now()
	d.mu.Unlock()
	return value
}

func (d *winDetector) Mechanism() string {
	if d.refreshPolicy() && !d.isSACLFailed() {
		return "audit-4663"
	}
	return "none"
}

func (d *winDetector) isSACLFailed() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.saclFailed
}

func (d *winDetector) Update(files map[string]File) error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return fmt.Errorf("detector closed")
	}
	d.files = make(map[string]File, len(files))
	for _, f := range files {
		d.files[filepath.Clean(f.Path)] = f
	}
	paths := make([]string, 0, len(files))
	for path := range d.files {
		paths = append(paths, path)
	}
	policyOn := d.policyOn
	d.mu.Unlock()

	if !policyOn {
		policyOn = d.refreshPolicy()
	}
	if !policyOn {
		d.debugf("policy off; watcher not started")
		return nil
	}
	anyOK := false
	failed := 0
	for _, path := range paths {
		if err := setReadAuditSACL(path); err != nil {
			failed++
			d.debugf("SACL failed", "path", path, "error", err)
			if d.log != nil {
				d.log.Warn("honeytoken SACL not set", "path", path, "error", err)
			}
			continue
		}
		anyOK = true
		d.debugf("SACL set", "path", path)
	}
	d.mu.Lock()
	if len(paths) > 0 {
		d.saclFailed = failed == len(paths) && !anyOK
	}
	if !d.started {
		ctx, cancel := context.WithCancel(context.Background())
		d.cancel = cancel
		d.started = true
		go d.poll(ctx)
	}
	d.mu.Unlock()
	return nil
}

func (d *winDetector) Close() {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	d.closed = true
	cancel := d.cancel
	d.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (d *winDetector) poll(ctx context.Context) {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	loggedError := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			out, err := d.query()
			if err != nil {
				d.debugf("query error", "error", err)
				if !loggedError && d.log != nil {
					d.log.Warn("honeytoken Security 4663 query failed", "error", err)
				}
				loggedError = true
				continue
			}
			loggedError = false
			d.debugf("query bytes", "bytes", len(out))
			d.processXML(out)
		}
	}
}

func (d *winDetector) query() ([]byte, error) {
	qctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	return exec.CommandContext(
		qctx,
		"wevtutil", "qe", "Security",
		"/q:*[System[(EventID=4663)]]",
		"/rd:true", "/f:xml", "/c:200",
	).Output()
}

type winEvent struct {
	System struct {
		EventID       int    `xml:"EventID"`
		EventRecordID uint64 `xml:"EventRecordID"`
	} `xml:"System"`
	EventData struct {
		Items []winDataItem `xml:"Data"`
	} `xml:"EventData"`
}

type winDataItem struct {
	Name  string `xml:"Name,attr"`
	Value string `xml:",chardata"`
}

type winEvents struct {
	Events []winEvent `xml:"Event"`
}

func parse4663(raw []byte) ([]winEvent, error) {
	// wevtutil /f:xml streams concatenated <Event> roots (no <Events> wrapper
	// on current Windows); accept both that and a wrapped <Events> document.
	dec := xml.NewDecoder(bytes.NewReader(raw))
	var events []winEvent
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != "Event" {
			continue
		}
		var ev winEvent
		if err := dec.DecodeElement(&ev, &se); err != nil {
			return nil, err
		}
		events = append(events, ev)
	}
	return events, nil
}

func (d *winDetector) processXML(raw []byte) {
	events, err := parse4663(raw)
	d.debugf("parsed events", "count", len(events), "error", err)
	if err != nil {
		if d.log != nil {
			d.log.Warn("honeytoken 4663 XML parse failed", "error", err)
		}
		return
	}
	sort.Slice(events, func(i, j int) bool {
		return events[i].System.EventRecordID < events[j].System.EventRecordID
	})
	d.mu.Lock()
	files := make(map[string]File, len(d.files))
	for path, f := range d.files {
		files[path] = f
	}
	baseline := !d.baselineDone
	maxID := d.lastRecordID
	d.mu.Unlock()
	d.debugf("baseline state", "baseline", baseline, "last_id", d.lastRecordID, "max_batch", maxID)
	for _, ev := range events {
		if ev.System.EventRecordID > maxID {
			maxID = ev.System.EventRecordID
		}
		if baseline || ev.System.EventRecordID <= d.lastRecordID {
			continue
		}
		d.handleEvent(ev, files)
	}
	d.debugf("new last_id", "value", maxID)
	d.mu.Lock()
	d.lastRecordID = maxID
	d.baselineDone = true
	d.mu.Unlock()
}

func (d *winDetector) handleEvent(ev winEvent, files map[string]File) {
	data := map[string]string{}
	for _, item := range ev.EventData.Items {
		if item.Name != "" {
			data[item.Name] = strings.TrimSpace(item.Value)
		}
	}
	objectName := data["ObjectName"]
	d.debugf("event4663", "record", ev.System.EventRecordID, "object", objectName, "process", data["ProcessName"])
	if objectName == "" {
		return
	}
	file, ok := matchWatchedPath(objectName, files)
	if !ok {
		return
	}
	process := data["ProcessName"]
	if process != "" {
		process = baseName(process)
	} else if pid := data["ProcessId"]; pid != "" && pid != "0x0" {
		process = "pid:" + pid
	} else {
		process = "unknown"
	}
	d.sink.onAccess(file.CanaryID, process)
}

func matchWatchedPath(objectName string, files map[string]File) (File, bool) {
	obj := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(objectName), "/", "\\"))
	for path, f := range files {
		p := strings.ToLower(strings.ReplaceAll(filepath.Clean(path), "/", "\\"))
		if obj == p {
			return f, true
		}
		// Event ObjectName can carry a \Device\HarddiskVolumeN prefix.
		if len(p) >= 3 && p[1] == ':' {
			if strings.HasSuffix(obj, p[2:]) {
				return f, true
			}
		}
	}
	return File{}, false
}
