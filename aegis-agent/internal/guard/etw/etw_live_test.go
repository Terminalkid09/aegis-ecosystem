package etw

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/event"
)

// TestETWLiveHelperBurstAndSupervisor is the opt-in lab gate for the real
// aegis-etw.exe helper. It is skipped in normal test runs. Run it elevated
// with AEGIS_ETW_LIVE_TEST=1 and the documented process-scoped variables:
//
//	AEGIS_ETW_ENABLED=true
//	AEGIS_ETW_PATH=<absolute path to verified helper>
//	AEGIS_ETW_ALLOW_UNSIGNED=true
//	AEGIS_ETW_SHA256=<matching sha256 pin>
//
// It uses a unique lab session name so it never replaces a real agent session.
// The test verifies the helper hash through Source.Available, captures a
// 50-process cmd.exe burst, kills the helper, and checks that the supervisor
// restarts it (--replace on the stale lab session) and captures another burst.
func TestETWLiveHelperBurstAndSupervisor(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("live ETW helper test requires Windows")
	}
	if os.Getenv("AEGIS_ETW_LIVE_TEST") != "1" {
		t.Skip("set AEGIS_ETW_LIVE_TEST=1 and the documented AEGIS_ETW_* lab variables")
	}
	enabled := strings.EqualFold(strings.TrimSpace(os.Getenv("AEGIS_ETW_ENABLED")), "true")
	allowUnsigned := strings.EqualFold(strings.TrimSpace(os.Getenv("AEGIS_ETW_ALLOW_UNSIGNED")), "true")
	helper := strings.TrimSpace(os.Getenv("AEGIS_ETW_PATH"))
	pin := strings.TrimSpace(os.Getenv("AEGIS_ETW_SHA256"))
	if !enabled || !allowUnsigned || helper == "" || pin == "" {
		t.Fatal("live test requires AEGIS_ETW_ENABLED=true, AEGIS_ETW_ALLOW_UNSIGNED=true, AEGIS_ETW_PATH and AEGIS_ETW_SHA256")
	}
	if !filepath.IsAbs(helper) {
		t.Fatalf("AEGIS_ETW_PATH must be absolute: %q", helper)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	session := fmt.Sprintf("AegisEtwLab-%d-%d", os.Getpid(), time.Now().UnixNano()%1_000_000_000)
	src := New("lab-agent", "Windows", "lab", true, helper, true, pin)
	src.sessionName = session
	if ok, why := src.Available(ctx); !ok {
		t.Fatalf("Source.Available rejected the lab helper: %s", why)
	}

	var mu sync.Mutex
	events := make([]event.Event, 0, 1024)
	emit := func(ev event.Event) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	}
	snapshot := func() []event.Event {
		mu.Lock()
		defer mu.Unlock()
		out := make([]event.Event, len(events))
		copy(out, events)
		return out
	}

	sup := NewSupervisor(src, emit, slog.Default())
	sup.backoffMin = 100 * time.Millisecond
	sup.backoffMax = 500 * time.Millisecond
	t.Cleanup(func() {
		sup.Stop()
		// Only the unique lab session is stopped; the default production
		// session AegisKernelProcess is never touched here.
		_ = exec.Command("logman", "stop", session, "-ets").Run()
	})
	sup.Start(ctx)

	waitFor := func(timeout time.Duration, desc string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(timeout)
		for {
			if cond() {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("timeout waiting for %s", desc)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	waitFor(10*time.Second, "supervisor to start the ETW lab helper", func() bool {
		if !sup.Running() {
			return false
		}
		return exec.Command("logman", "query", session, "-ets").Run() == nil
	})

	runBurst := func(n int) map[int]bool {
		t.Helper()
		pids := make(map[int]bool, n)
		started := time.Now()
		for i := 0; i < n; i++ {
			cmd := exec.Command("cmd.exe", "/c", "exit")
			if err := cmd.Start(); err != nil {
				t.Fatalf("start cmd.exe burst item %d: %v", i, err)
			}
			pid := cmd.Process.Pid
			if pids[pid] {
				t.Fatalf("duplicate PID %d in burst", pid)
			}
			pids[pid] = true
			if err := cmd.Wait(); err != nil {
				t.Fatalf("wait cmd.exe pid %d: %v", pid, err)
			}
		}
		t.Logf("burst n=%d wall=%s distinct_pids=%d", n, time.Since(started).Round(time.Millisecond), len(pids))
		return pids
	}

	burstState := func(pids map[int]bool) (created, exited map[int]bool) {
		created = make(map[int]bool, len(pids))
		exited = make(map[int]bool, len(pids))
		for _, ev := range snapshot() {
			if !pids[ev.PID] || ev.ProcessName != "cmd.exe" {
				continue
			}
			switch ev.EventType {
			case "PROCESS_CREATED":
				created[ev.PID] = true
			case "PROCESS_EXITED":
				exited[ev.PID] = true
			}
		}
		return created, exited
	}

	waitBurst := func(pids map[int]bool, timeout time.Duration) (created, exited map[int]bool) {
		t.Helper()
		waitFor(timeout, fmt.Sprintf("burst recovery for %d cmd.exe PIDs", len(pids)), func() bool {
			created, exited = burstState(pids)
			return len(created) == len(pids) && len(exited) == len(pids)
		})
		return created, exited
	}

	validateBurst := func(label string, pids map[int]bool, created, exited map[int]bool) {
		t.Helper()
		for pid := range pids {
			if !created[pid] {
				t.Fatalf("%s: missing PROCESS_CREATED for burst PID %d", label, pid)
			}
			if !exited[pid] {
				t.Fatalf("%s: missing PROCESS_EXITED for burst PID %d", label, pid)
			}
		}
		eventsSeen := 0
		for _, ev := range snapshot() {
			if !pids[ev.PID] || ev.ProcessName != "cmd.exe" {
				continue
			}
			eventsSeen++
			if ev.EventType != "PROCESS_CREATED" && ev.EventType != "PROCESS_EXITED" {
				t.Fatalf("%s: unexpected event type %q for burst PID %d", label, ev.EventType, ev.PID)
			}
			if ev.SchemaVersion != 2 {
				t.Fatalf("%s: schema_version = %d, want 2", label, ev.SchemaVersion)
			}
			if ev.Provenance != "etw" {
				t.Fatalf("%s: provenance = %q, want etw", label, ev.Provenance)
			}
			if ev.TsWallNS == nil || *ev.TsWallNS <= 0 {
				t.Fatalf("%s: pid %d event has no ts_wall_ns", label, ev.PID)
			}
			if ev.Timestamp.IsZero() || ev.Timestamp.UnixNano() != *ev.TsWallNS {
				t.Fatalf("%s: pid %d timestamp %d does not match ts_wall_ns %d", label, ev.PID, ev.Timestamp.UnixNano(), *ev.TsWallNS)
			}
		}
		if eventsSeen < len(pids)*2 {
			t.Fatalf("%s: saw %d burst events, want at least %d", label, eventsSeen, len(pids)*2)
		}
		t.Logf("%s: created=%d/%d exited=%d/%d distinct_pids=%d ts_wall_ns_ok=true schema_v2=true provenance=etw",
			label, len(created), len(pids), len(exited), len(pids), len(pids))
	}

	firstPIDs := runBurst(50)
	firstCreated, firstExited := waitBurst(firstPIDs, 60*time.Second)
	validateBurst("initial", firstPIDs, firstCreated, firstExited)
	if got := sup.StartFailures(); got != 0 {
		t.Fatalf("start failures after initial burst = %d, want 0", got)
	}

	firstHelperPID := liveStreamPID(sup)
	if firstHelperPID <= 0 {
		t.Fatal("could not read the helper PID from the running supervisor stream")
	}
	proc, err := os.FindProcess(firstHelperPID)
	if err != nil {
		t.Fatalf("find helper process %d: %v", firstHelperPID, err)
	}
	if err := proc.Kill(); err != nil {
		t.Fatalf("kill helper process %d: %v", firstHelperPID, err)
	}
	waitFor(15*time.Second, "supervisor restart after helper kill", func() bool {
		return sup.Restarts() >= 1 && sup.Running()
	})
	secondHelperPID := liveStreamPID(sup)
	if secondHelperPID <= 0 || secondHelperPID == firstHelperPID {
		t.Fatalf("helper was not restarted: first_pid=%d second_pid=%d", firstHelperPID, secondHelperPID)
	}
	if got := sup.StartFailures(); got != 0 {
		t.Fatalf("start failures after helper kill = %d, want 0", got)
	}

	// Give the replacement helper time to attach to the replaced lab session,
	// then prove events flow again through the restarted stream.
	waitFor(10*time.Second, "replacement lab session to be queryable", func() bool {
		return exec.Command("logman", "query", session, "-ets").Run() == nil
	})
	restartPIDs := runBurst(3)
	restartCreated, restartExited := waitBurst(restartPIDs, 30*time.Second)
	validateBurst("after-restart", restartPIDs, restartCreated, restartExited)

	restartsBeforeStop := sup.Restarts()
	sup.Stop()
	time.Sleep(300 * time.Millisecond)
	if got := sup.Restarts(); got != restartsBeforeStop {
		t.Fatalf("explicit Stop changed restarts from %d to %d", restartsBeforeStop, got)
	}
	if got := sup.StartFailures(); got != 0 {
		t.Fatalf("start failures after explicit Stop = %d, want 0", got)
	}
	t.Logf("live ETW PASS: initial burst 50/50 created and exited; helper killed pid=%d; restarted pid=%d; restarted stream 3/3 created and exited; restarts=%d start_failures=%d session=%s",
		firstHelperPID, secondHelperPID, restartsBeforeStop, sup.StartFailures(), session)
}

// liveStreamPID reads the helper PID from the current supervisor stream.
// It is test-only and uses the supervisor lock to avoid racing lifecycle changes.
func liveStreamPID(s *Supervisor) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stream == nil || s.stream.cmd == nil || s.stream.cmd.Process == nil {
		return 0
	}
	return s.stream.cmd.Process.Pid
}
