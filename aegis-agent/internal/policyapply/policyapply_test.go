package policyapply

import (
	"context"
	"strings"
	"testing"
)

func validReq() Request {
	return Request{
		Op: OpApply, PolicyID: "pol-1", Action: ActionBlock, TTLS: 3600, Nonce: "n-1",
		Match: Match{SrcCIDR: "203.0.113.7/32", Proto: "tcp", DstPorts: []int{443}},
	}
}

func TestValidateClosedSchema(t *testing.T) {
	if err := Validate(validReq()); err != nil {
		t.Fatalf("valid request rejected: %v", err)
	}
	bad := validReq()
	bad.Action = "nuke"
	if err := Validate(bad); err == nil {
		t.Fatal("unknown action accepted")
	}
	bad = validReq()
	bad.TTLS = 10
	if err := Validate(bad); err == nil {
		t.Fatal("ttl below floor accepted")
	}
	bad = validReq()
	bad.Match.DstPorts = []int{70000}
	if err := Validate(bad); err == nil {
		t.Fatal("port out of range accepted")
	}
	bad = validReq()
	bad.PolicyID = "bad id with spaces"
	if err := Validate(bad); err == nil {
		t.Fatal("policy_id with spaces accepted")
	}
}

func TestParseRequestRejectsUnknownKeys(t *testing.T) {
	data := []byte(`{"op":"apply","policy_id":"p1","action":"block","ttl_s":3600,"nonce":"n","evil":true}`)
	if _, err := ParseRequest(data); err == nil {
		t.Fatal("unknown top-level key accepted")
	}
}

func TestBuildNFTScriptShape(t *testing.T) {
	script, err := BuildNFTScript(validReq())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"table inet aegis", "chain inet aegis enforce", "add rule inet aegis enforce", "ip saddr 203.0.113.7/32", "tcp dport { 443 }", "counter drop", `comment "pol-1"`} {
		if !strings.Contains(script, want) {
			t.Fatalf("script missing %q:\n%s", want, script)
		}
	}
	if strings.Contains(script, "flush") {
		t.Fatalf("script flushes something:\n%s", script)
	}
}

func TestDryRunExecutesNothing(t *testing.T) {
	called := false
	runner := func(ctx context.Context, argv []string) (string, error) {
		called = true
		return "", nil
	}
	req := validReq()
	req.DryRun = true
	res, err := ApplyLinux(context.Background(), req, runner)
	if err != nil {
		t.Fatal(err)
	}
	if called {
		t.Fatal("dry-run executed the runner")
	}
	if res.State != StatePending || res.RulesetHash == "" || !strings.Contains(res.Detail, "nft -c") {
		t.Fatalf("dry-run result = %+v", res)
	}
	resW, err := ApplyWindows(context.Background(), req, runner)
	if err != nil {
		t.Fatal(err)
	}
	if called || resW.State != StatePending || !strings.Contains(resW.Detail, "netsh advfirewall") {
		t.Fatalf("windows dry-run = %+v called=%v", resW, called)
	}
}

func TestApplyLinuxRunsCheckBeforeApply(t *testing.T) {
	var calls [][]string
	runner := func(ctx context.Context, argv []string) (string, error) {
		calls = append(calls, argv)
		return "", nil
	}
	res, err := ApplyLinux(context.Background(), validReq(), runner)
	if err != nil {
		t.Fatal(err)
	}
	if res.State != StateApplied || len(calls) != 2 {
		t.Fatalf("res=%+v calls=%v", res, calls)
	}
	if calls[0][1] != "-c" {
		t.Fatalf("first invocation must be the check: %v", calls[0])
	}
	if calls[1][1] != "-f" {
		t.Fatalf("second invocation must be the apply: %v", calls[1])
	}
}

func TestRollbackLinuxDeletesByHandle(t *testing.T) {
	ruleset := "table inet aegis {\n chain policy {\n  ip saddr 203.0.113.7/32 counter packets 0 bytes 0 drop comment \"pol-1\" handle 7\n }\n}\n"
	handle, ok := FindRuleHandle(ruleset, "pol-1")
	if !ok || handle != 7 {
		t.Fatalf("handle = %d ok=%v", handle, ok)
	}
	var calls [][]string
	runner := func(ctx context.Context, argv []string) (string, error) {
		calls = append(calls, argv)
		if len(argv) > 1 && argv[1] == "-a" {
			return ruleset, nil
		}
		return "", nil
	}
	res, err := RollbackLinux(context.Background(), "pol-1", runner)
	if err != nil {
		t.Fatal(err)
	}
	if res.State != StateApplied || len(calls) != 2 || calls[1][1] != "delete" {
		t.Fatalf("rollback calls = %v res=%+v", calls, res)
	}
	joined := strings.Join(calls[1], " ")
	for _, want := range []string{"delete rule inet aegis enforce handle 7"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("rollback argv missing %q: %v", want, calls[1])
		}
	}
}

func TestNetshArgsAreArgvNotShell(t *testing.T) {
	req := validReq()
	req.Match.SrcPorts = []int{18125}
	args, err := BuildNetshAddArgs(req)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{"netsh", "advfirewall", "firewall", "add", "rule", "name=Aegis-pol-1", "dir=in", "action=block", "remoteip=203.0.113.7/32", "remoteport=18125", "localport=443"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("argv missing %q: %v", want, args)
		}
	}
	// No element may embed a shell metacharacter sequence: each
	// element is one argv token by construction.
	for _, a := range args {
		if strings.Contains(a, ";") || strings.Contains(a, "&&") || strings.Contains(a, "|") {
			t.Fatalf("shell metacharacter in argv element %q", a)
		}
	}
}
