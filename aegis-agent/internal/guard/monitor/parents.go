package monitor

import "github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/event"

// maxParentChain bounds the ancestor walk. Eight links cover the interactive
// chains this product cares about (shell -> terminal -> session manager ->
// service manager); the event carries the depth actually found.
const maxParentChain = 8

// buildParentChain walks the current snapshot from ppid upwards and returns
// the immediate parent first. Every link carries its start time, so a
// consumer can distinguish two processes that shared a PID. The bool is false
// when an ancestor is missing from the snapshot or the chain hit its bound,
// which is reported in quality instead of being hidden.
func buildParentChain(ppid int32, byPID map[int32]processInfo) ([]event.ParentProcess, bool) {
	chain := make([]event.ParentProcess, 0, maxParentChain)
	seen := make(map[int32]struct{}, maxParentChain)
	current := ppid
	for len(chain) < maxParentChain {
		if current <= 0 {
			return chain, true
		}
		if _, exists := seen[current]; exists {
			return chain, false
		}
		seen[current] = struct{}{}
		parent, ok := byPID[current]
		if !ok {
			return chain, false
		}
		link := event.ParentProcess{
			PID:         int(parent.PID),
			ProcessName: parent.Name,
			ProcStartNS: parent.StartNS,
		}
		if parent.Path != "" {
			link.ProcessPath = parent.Path
		}
		chain = append(chain, link)
		current = parent.PPID
	}
	return chain, current <= 0
}
