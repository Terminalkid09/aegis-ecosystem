package monitor

import "testing"

func TestBuildParentChainOrderAndRoot(t *testing.T) {
	byPID := map[int32]processInfo{
		10: {PID: 10, PPID: 5, Name: "agent"},
		5:  {PID: 5, PPID: 1, Name: "shell"},
		1:  {PID: 1, PPID: 0, Name: "init"},
	}
	chain, complete := buildParentChain(10, byPID)
	if !complete {
		t.Fatal("chain should be complete")
	}
	if len(chain) != 3 {
		t.Fatalf("len = %d, want 3", len(chain))
	}
	for i, want := range []int{10, 5, 1} {
		if chain[i].PID != want {
			t.Fatalf("link %d = %d, want %d", i, chain[i].PID, want)
		}
	}
	chain, complete = buildParentChain(0, byPID)
	if len(chain) != 0 || !complete {
		t.Fatalf("no parent: chain=%v complete=%v", chain, complete)
	}
}

func TestBuildParentChainStopsOnCycleAndMiss(t *testing.T) {
	cycle := map[int32]processInfo{
		10: {PID: 10, PPID: 5, Name: "a"},
		5:  {PID: 5, PPID: 10, Name: "b"},
	}
	if chain, complete := buildParentChain(10, cycle); complete || len(chain) != 2 {
		t.Fatalf("cycle: chain=%v complete=%v", chain, complete)
	}
	if chain, complete := buildParentChain(99, cycle); complete || len(chain) != 0 {
		t.Fatalf("missing: chain=%v complete=%v", chain, complete)
	}
}

func TestBuildParentChainRespectsDepth(t *testing.T) {
	byPID := make(map[int32]processInfo)
	for pid := int32(2); pid <= 20; pid++ {
		byPID[pid] = processInfo{PID: pid, PPID: pid - 1, Name: "p"}
	}
	byPID[1] = processInfo{PID: 1, PPID: 0, Name: "init"}
	chain, complete := buildParentChain(20, byPID)
	if len(chain) != maxParentChain {
		t.Fatalf("len = %d, want %d", len(chain), maxParentChain)
	}
	if complete {
		t.Fatal("a depth-limited chain must not claim completeness")
	}
}
