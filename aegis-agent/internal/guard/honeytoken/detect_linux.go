//go:build linux

package honeytoken

import (
	"encoding/binary"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// linuxDetector uses inotify IN_OPEN on the parent directory of each decoy
// file and attributes the reader by scanning /proc/<pid>/fd for an open fd on
// the decoy path. Attribution failure still emits the hit with "unknown".
type linuxDetector struct {
	sink *Manager
	log  *slog.Logger

	mu      sync.Mutex
	fd      int
	files   map[string]File // normalized path -> File
	wds     map[int]string  // watch descriptor -> directory
	dirWds  map[string]int
	closed  bool
	started bool
}

func newDetector(sink *Manager, log *slog.Logger) detector {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC)
	if err != nil {
		if log != nil {
			log.Warn("honeytoken inotify unavailable", "error", err)
		}
		return &noneDetector{}
	}
	d := &linuxDetector{
		sink:   sink,
		log:    log,
		fd:     fd,
		files:  map[string]File{},
		wds:    map[int]string{},
		dirWds: map[string]int{},
	}
	d.started = true
	go d.loop()
	return d
}

func (d *linuxDetector) Mechanism() string { return "open-inotify" }

func (d *linuxDetector) Update(files map[string]File) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return fmt.Errorf("detector closed")
	}
	d.files = make(map[string]File, len(files))
	for _, f := range files {
		d.files[filepath.Clean(f.Path)] = f
	}
	// Re-arm watches from scratch: the set is small (fixed profile) and this
	// avoids stale descriptors after remove/retarget.
	for wd := range d.wds {
		_, _ = unix.InotifyRmWatch(d.fd, uint32(wd))
	}
	d.wds = map[int]string{}
	d.dirWds = map[string]int{}
	for path := range d.files {
		dir := filepath.Dir(path)
		if _, ok := d.dirWds[dir]; ok {
			continue
		}
		wd, err := unix.InotifyAddWatch(d.fd, dir, unix.IN_OPEN|unix.IN_ONLYDIR)
		if err != nil {
			if d.log != nil {
				d.log.Warn("honeytoken inotify watch failed", "dir", dir, "error", err)
			}
			continue
		}
		d.dirWds[dir] = wd
		d.wds[wd] = dir
	}
	return nil
}

func (d *linuxDetector) Close() {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	d.closed = true
	fd := d.fd
	d.mu.Unlock()
	_ = unix.Close(fd)
}

func (d *linuxDetector) loop() {
	buf := make([]byte, 64*1024)
	for {
		n, err := unix.Read(d.fd, buf)
		if err != nil {
			if err == unix.EINTR {
				continue
			}
			return
		}
		if n <= 0 {
			continue
		}
		offset := 0
		for offset+unix.SizeofInotifyEvent <= n {
			raw := buf[offset : offset+unix.SizeofInotifyEvent]
			wd := int(int32(binary.LittleEndian.Uint32(raw[0:4])))
			mask := binary.LittleEndian.Uint32(raw[4:8])
			nameLen := int(binary.LittleEndian.Uint32(raw[12:16]))
			offset += unix.SizeofInotifyEvent
			if nameLen > 0 && offset+nameLen <= n {
				nameBytes := buf[offset : offset+nameLen]
				offset += nameLen
				if mask&unix.IN_OPEN == 0 {
					continue
				}
				name := strings.TrimRight(string(nameBytes), "\x00")
				if name == "" {
					continue
				}
				d.mu.Lock()
				dir, ok := d.wds[wd]
				var f File
				if ok {
					f, ok = d.files[filepath.Join(dir, name)]
				}
				d.mu.Unlock()
				if !ok {
					continue
				}
				process := attributeProcess(f.Path)
				d.sink.onAccess(f.CanaryID, process)
			} else {
				offset += nameLen
				if mask&unix.IN_IGNORED != 0 {
					d.mu.Lock()
					if dir, ok := d.wds[wd]; ok {
						delete(d.wds, wd)
						delete(d.dirWds, dir)
					}
					d.mu.Unlock()
				}
			}
		}
	}
}

// attributeProcess finds a process with an open fd on path. It skips the agent
// itself; if no process is found (reader closed between inotify event and
// scan) it returns "unknown" rather than guessing.
func attributeProcess(path string) string {
	self := os.Getpid()
	clean := filepath.Clean(path)
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return "unknown"
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid == self {
			continue
		}
		fdDir := filepath.Join("/proc", entry.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil {
				continue
			}
			if filepath.Clean(target) == clean {
				if name := readComm(pid); name != "" {
					return name
				}
				return fmt.Sprintf("pid:%d", pid)
			}
		}
	}
	return "unknown"
}

func readComm(pid int) string {
	data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "comm"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}
