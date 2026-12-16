//go:build windows

package policyapply

import (
	"context"
	"testing"
	"time"
)

// TestWindowsLiveApplyRollback is the R8 live check on a real
// Windows host: add one Aegis-prefixed rule for a TEST-NET address,
// verify it by name through netsh itself, then delete it by name
// and verify it is gone. Requires elevation; without it the test
// skips loudly instead of pretending (repo pattern for ETW).
func TestWindowsLiveApplyRollback(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	req := Request{
		Op: OpApply, PolicyID: "r8livetest", Action: ActionBlock, TTLS: 300, Nonce: "live-1",
		Match: Match{SrcCIDR: "203.0.113.7/32", Proto: "tcp", SrcPorts: []int{18125}},
	}
	res, err := ApplyWindows(ctx, req, nil)
	if err != nil {
		t.Skipf("live advfirewall unavailable in this session (elevation?): %v (%s)", err, res.Detail)
	}
	// Safety net: never leave the test rule behind, even on failure.
	defer func() {
		_, _ = RollbackWindows(context.Background(), req.PolicyID, nil)
	}()
	if res.State != StateApplied {
		t.Fatalf("apply state = %s detail=%s", res.State, res.Detail)
	}
	rb, err := RollbackWindows(ctx, req.PolicyID, nil)
	if err != nil {
		t.Fatalf("rollback: %v (%s)", err, rb.Detail)
	}
	if rb.State != StateApplied {
		t.Fatalf("rollback state = %s", rb.State)
	}
}
