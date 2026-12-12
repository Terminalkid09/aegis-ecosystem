package monitor

import (
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/guard/platform"
)

// diffProcesses reconciles one snapshot with the previous identity set and
// returns the events that are genuinely new. A process is the pair
// (pid, start time); start time 0 means "not read yet" and must not create a
// second identity when the real value arrives on a later snapshot.
//
// The previous key set is the only source of "already seen", so a process
// that disappears and later reuses the PID is new even when its start time is
// unavailable. lastStart carries the most recent known start time per PID and
// lets a transient 0 fall back to it instead of churning the key.
func diffProcesses(previous map[string]string, lastStart map[int]int64, infos []processInfo) (map[string]string, map[int]int64, []processInfo) {
	current := make(map[string]string, len(infos))
	starts := make(map[int]int64, len(infos))
	created := make([]processInfo, 0)
	live := make(map[int]bool, len(infos))

	for _, info := range infos {
		pid := int(info.PID)
		live[pid] = true
		prevStart, seen := lastStart[pid]
		effective := info.StartNS
		if seen {
			if effective == 0 {
				// The cache lost the start time for a moment: keep the
				// identity we already had instead of emitting a duplicate.
				effective = prevStart
			} else if prevStart == 0 {
				// The start time was unknown when the process was first
				// seen and is available now. This is the same process if it
				// was continuously present under the pid-only key.
				if _, existed := previous[platform.ProcessKey(pid, 0)]; existed {
					current[platform.ProcessKey(pid, effective)] = info.Name
					starts[pid] = effective
					continue
				}
			}
		}
		key := platform.ProcessKey(pid, effective)
		current[key] = info.Name
		starts[pid] = effective
		if _, existed := previous[key]; existed {
			continue
		}
		created = append(created, info)
	}

	for pid := range starts {
		if !live[pid] {
			delete(starts, pid)
		}
	}
	return current, starts, created
}
