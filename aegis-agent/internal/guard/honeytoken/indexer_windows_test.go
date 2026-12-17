//go:build windows

package honeytoken

import (
	"fmt"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/windows/registry"
)

func TestWindowsSearchIndexerExclusion(t *testing.T) {
	oldRoot, oldKey := searchPolicyRoot, searchPolicySubkey
	searchPolicyRoot = registry.CURRENT_USER
	searchPolicySubkey = fmt.Sprintf(`Software\AegisTest\Honeytoken\Indexer\%d`, time.Now().UnixNano())
	defer func() {
		searchPolicyRoot, searchPolicySubkey = oldRoot, oldKey
		_ = registry.DeleteKey(registry.CURRENT_USER, searchPolicySubkey)
		_ = registry.DeleteKey(registry.CURRENT_USER, `Software\AegisTest\Honeytoken\Indexer`)
		_ = registry.DeleteKey(registry.CURRENT_USER, `Software\AegisTest\Honeytoken`)
	}()
	path := `C:\Users\lab\Desktop\passwords.txt`
	if err := excludeIndexerPath(path); err != nil {
		t.Fatalf("exclude: %v", err)
	}
	key, err := registry.OpenKey(registry.CURRENT_USER, searchPolicySubkey, registry.QUERY_VALUE)
	if err != nil {
		t.Fatalf("open policy key: %v", err)
	}
	value, _, err := key.GetStringValue(path)
	key.Close()
	if err != nil || value != path {
		t.Fatalf("policy value = %q err=%v", value, err)
	}
	if err := unexcludeIndexerPath(path); err != nil {
		t.Fatalf("unexclude: %v", err)
	}
	key, err = registry.OpenKey(registry.CURRENT_USER, searchPolicySubkey, registry.QUERY_VALUE)
	if err != nil {
		t.Fatalf("reopen policy key: %v", err)
	}
	_, _, err = key.GetStringValue(path)
	key.Close()
	if err != registry.ErrNotExist {
		t.Fatalf("policy value still present: %v", err)
	}
}

func TestWindowsSearchIndexerLivePolicy(t *testing.T) {
	if os.Getenv("AEGIS_HONEYTOKEN_LIVE") != "1" {
		t.Skip("set AEGIS_HONEYTOKEN_LIVE=1 in an elevated test run")
	}
	path := fmt.Sprintf(`C:\Users\lab\Desktop\passwords-live-%d.txt`, time.Now().UnixNano())
	if err := excludeIndexerPath(path); err != nil {
		t.Fatalf("exclude live policy: %v", err)
	}
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, searchPolicySubkey, registry.QUERY_VALUE)
	if err != nil {
		t.Fatalf("open live policy key: %v", err)
	}
	value, _, err := key.GetStringValue(path)
	key.Close()
	if err != nil || value != path {
		t.Fatalf("live policy value = %q err=%v", value, err)
	}
	if err := unexcludeIndexerPath(path); err != nil {
		t.Fatalf("unexclude live policy: %v", err)
	}
	key, err = registry.OpenKey(registry.LOCAL_MACHINE, searchPolicySubkey, registry.QUERY_VALUE)
	if err != nil {
		t.Fatalf("reopen live policy key: %v", err)
	}
	_, _, err = key.GetStringValue(path)
	key.Close()
	if err != registry.ErrNotExist {
		t.Fatalf("live policy value still present: %v", err)
	}
}
