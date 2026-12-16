package kernel

import "sort"

// Module change actions accepted by the contract. The set is closed because a
// consumer maps it directly to a timeline label.
const (
	ModuleAdded   = "added"
	ModuleRemoved = "removed"
)

// ModuleChange is one entry of a kernel module diff. LoadPath is empty when the
// OS does not expose where a module was loaded from: /proc/modules lists the
// module name, size, reference count, dependencies, state and address, but not
// the file path, so an empty value is the honest answer rather than a guess.
type ModuleChange struct {
	Name     string
	Action   string
	LoadPath string
}

// ReadModuleSnapshot reads a /proc/modules-shaped file and returns the module
// names. It is a separate function so the parser and the diff are testable on
// every OS, including the Windows CI host where /proc does not exist.
func ReadModuleSnapshot(path string) ([]string, error) {
	content, err := readLimited(path, 1<<20)
	if err != nil {
		return nil, err
	}
	return ParseLsmod(content), nil
}

// DiffModules returns the modules added or removed between two snapshots.
// Ordering is deterministic (name, then action) so two identical changes
// produce the same event sequence.
func DiffModules(before, after []string) []ModuleChange {
	beforeSet := make(map[string]struct{}, len(before))
	for _, name := range before {
		beforeSet[name] = struct{}{}
	}
	afterSet := make(map[string]struct{}, len(after))
	for _, name := range after {
		afterSet[name] = struct{}{}
	}

	changes := make([]ModuleChange, 0)
	for _, name := range after {
		if name == "" {
			continue
		}
		if _, ok := beforeSet[name]; !ok {
			changes = append(changes, ModuleChange{Name: name, Action: ModuleAdded})
			beforeSet[name] = struct{}{} // one event per name, even in a malformed list
		}
	}
	for _, name := range before {
		if name == "" {
			continue
		}
		if _, ok := afterSet[name]; !ok {
			changes = append(changes, ModuleChange{Name: name, Action: ModuleRemoved})
			afterSet[name] = struct{}{}
		}
	}
	sort.Slice(changes, func(i, j int) bool {
		if changes[i].Name == changes[j].Name {
			return changes[i].Action < changes[j].Action
		}
		return changes[i].Name < changes[j].Name
	})
	return changes
}
