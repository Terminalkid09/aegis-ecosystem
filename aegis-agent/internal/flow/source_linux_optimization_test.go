//go:build linux

package flow

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestConntrackAccountingModeProbe(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name string
		body string
		want string
	}{
		{"enabled", "1\n", "conntrack_dump_refresh"},
		{"disabled", "0\n", "unavailable_acct_off"},
		{"other", "2\n", "unavailable_acct_off"},
		{"empty", "", "unavailable_acct_off"},
	}
	for _, tc := range cases {
		path := filepath.Join(dir, tc.name)
		if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := conntrackAccountingMode(path); got != tc.want {
			t.Errorf("%s: mode = %q, want %q", tc.name, got, tc.want)
		}
	}
	if got := conntrackAccountingMode(filepath.Join(dir, "missing")); got != "unknown" {
		t.Errorf("missing file mode = %q, want unknown", got)
	}
}

func TestLinuxAFPacketFilterAttach(t *testing.T) {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(unix.ETH_P_ALL)))
	if err == unix.EPERM || err == unix.EACCES {
		t.Skip("requires root/CAP_NET_RAW for AF_PACKET filter attach")
	}
	if err != nil {
		t.Skipf("AF_PACKET socket unavailable: %v", err)
	}
	defer unix.Close(fd)
	if len(afPacketIPv4Filter()) == 0 {
		t.Fatal("empty BPF filter")
	}
	if err := attachAFPacketIPv4Filter(fd); err != nil {
		t.Fatalf("SO_ATTACH_FILTER rejected classic BPF program: %v", err)
	}
}
