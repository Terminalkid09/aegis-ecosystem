//go:build windows

package honeytoken

import (
	"fmt"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// Windows Search honors the PreventIndexingCertainPaths policy (Search.admx):
// each REG_SZ value name/data is a path prefix excluded from the index. The
// key lives under HKLM policies and is writable by the elevated agent service.
var (
	searchPolicyRoot   = registry.LOCAL_MACHINE
	searchPolicySubkey = `SOFTWARE\Policies\Microsoft\Windows\Windows Search\PreventIndexingCertainPaths`
)

func excludeIndexerPath(path string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil
	}
	key, _, err := registry.CreateKey(searchPolicyRoot, searchPolicySubkey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open Windows Search policy key: %w", err)
	}
	defer key.Close()
	if err := key.SetStringValue(path, path); err != nil {
		return fmt.Errorf("set Windows Search exclusion: %w", err)
	}
	return nil
}

func unexcludeIndexerPath(path string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil
	}
	key, err := registry.OpenKey(searchPolicyRoot, searchPolicySubkey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		if err == registry.ErrNotExist {
			return nil
		}
		return fmt.Errorf("open Windows Search policy key: %w", err)
	}
	defer key.Close()
	if err := key.DeleteValue(path); err != nil && err != registry.ErrNotExist {
		return fmt.Errorf("delete Windows Search exclusion: %w", err)
	}
	return nil
}
