// Package policyapply is the device half of firewall policy
// enforcement (WS-R R7/R8, wire C11): the Brain decides, this package
// validates a closed-schema request and applies it locally with
// argv-only executors. Unknown actions are rejected, never ignored.
package policyapply

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strings"
)

// Operations (C11).
const (
	OpApply    = "apply"
	OpRollback = "rollback"
	OpState    = "state"
)

// Actions (C11 closed set).
const (
	ActionBlock    = "block"
	ActionAllow    = "allow"
	ActionSinkhole = "sinkhole"
)

// TTL bounds from the WS-N invariants: nothing applies without a TTL.
const (
	MinTTLSeconds = 60
	MaxTTLSeconds = 604800
)

// Match is the C11 match block.
type Match struct {
	SrcCIDR  string `json:"src_cidr,omitempty"`
	DstCIDR  string `json:"dst_cidr,omitempty"`
	Proto    string `json:"proto,omitempty"`
	DstPorts []int  `json:"dst_ports,omitempty"`
	SrcPorts []int  `json:"src_ports,omitempty"`
	Process  string `json:"process,omitempty"`
}

// Request is the C11 policy command. Unknown JSON keys are a
// validation error (closed schema, same rule as C6).
type Request struct {
	Op       string `json:"op"`
	PolicyID string `json:"policy_id"`
	Action   string `json:"action"`
	Match    Match  `json:"match"`
	TTLS     int    `json:"ttl_s"`
	DryRun   bool   `json:"dry_run"`
	Nonce    string `json:"nonce"`
	// SinkholeIP is required for sinkhole on nftables (DNAT target).
	// Empty for block/allow. Windows sinkhole is refused explicitly:
	// advfirewall cannot redirect, and pretending otherwise would lie.
	SinkholeIP string `json:"sinkhole_ip,omitempty"`
}

// ParseRequest decodes a C11 request with unknown-key rejection.
func ParseRequest(data []byte) (Request, error) {
	var req Request
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return Request{}, fmt.Errorf("policy request: %w", err)
	}
	return req, nil
}

var policyIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// Validate checks a request against the closed C11 schema.
func Validate(req Request) error {
	switch req.Op {
	case OpApply, OpRollback, OpState:
	default:
		return fmt.Errorf("unknown op %q", req.Op)
	}
	if !policyIDPattern.MatchString(req.PolicyID) {
		return fmt.Errorf("invalid policy_id %q", req.PolicyID)
	}
	if req.Nonce == "" {
		return fmt.Errorf("nonce is required (idempotency key)")
	}
	if req.Op != OpApply {
		return nil
	}
	switch req.Action {
	case ActionBlock, ActionAllow, ActionSinkhole:
	default:
		return fmt.Errorf("unknown action %q", req.Action)
	}
	if req.TTLS < MinTTLSeconds || req.TTLS > MaxTTLSeconds {
		return fmt.Errorf("ttl_s %d outside [%d,%d]", req.TTLS, MinTTLSeconds, MaxTTLSeconds)
	}
	switch strings.ToLower(req.Match.Proto) {
	case "", "tcp", "udp", "icmp", "any":
	default:
		return fmt.Errorf("unknown proto %q", req.Match.Proto)
	}
	for _, cidr := range []string{req.Match.SrcCIDR, req.Match.DstCIDR} {
		if cidr == "" {
			continue
		}
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			if net.ParseIP(cidr) == nil {
				return fmt.Errorf("invalid cidr %q", cidr)
			}
		}
	}
	for _, port := range append(append([]int{}, req.Match.SrcPorts...), req.Match.DstPorts...) {
		if port < 1 || port > 65535 {
			return fmt.Errorf("port %d outside 1..65535", port)
		}
	}
	if req.Action == ActionSinkhole && req.SinkholeIP != "" && net.ParseIP(req.SinkholeIP) == nil {
		return fmt.Errorf("invalid sinkhole_ip %q", req.SinkholeIP)
	}
	return nil
}

// RulesetHash is the applied-ruleset identity reported to the Brain.
// A reply on applied without it does not exist in this package.
func RulesetHash(canonical string) string {
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:16])
}

// Result is the C11 reply shape.
type Result struct {
	PolicyID    string `json:"policy_id"`
	State       string `json:"state"` // applied | failed | pending
	RulesetHash string `json:"ruleset_hash,omitempty"`
	Detail      string `json:"detail,omitempty"`
}

const (
	StateApplied = "applied"
	StateFailed  = "failed"
	StatePending = "pending"
)

// Runner executes argv without a shell. Tests inject fakes; the
// production runner is ExecRunner.
type Runner func(ctx context.Context, argv []string) (string, error)

// ExecRunner is the production argv runner (no shell string ever).
func ExecRunner(ctx context.Context, argv []string) (string, error) {
	if len(argv) == 0 {
		return "", fmt.Errorf("empty argv")
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// --- Linux nftables (R7) ---

func nftAction(action string) (string, error) {
	switch action {
	case ActionBlock:
		return "drop", nil
	case ActionAllow:
		return "accept", nil
	default:
		return "", fmt.Errorf("action %q needs a target this applier does not build", action)
	}
}

func nftMatchParts(m Match) string {
	var parts []string
	if m.SrcCIDR != "" {
		parts = append(parts, "ip saddr "+m.SrcCIDR)
	}
	if m.DstCIDR != "" {
		parts = append(parts, "ip daddr "+m.DstCIDR)
	}
	proto := strings.ToLower(m.Proto)
	if proto == "" || proto == "any" {
		proto = "tcp"
	}
	if proto == "tcp" || proto == "udp" {
		if len(m.SrcPorts) > 0 {
			parts = append(parts, proto+" sport { "+joinInts(m.SrcPorts)+" }")
		}
		if len(m.DstPorts) > 0 {
			parts = append(parts, proto+" dport { "+joinInts(m.DstPorts)+" }")
		}
	}
	return strings.Join(parts, " ")
}

func joinInts(v []int) string {
	parts := make([]string, len(v))
	for i, n := range v {
		parts[i] = fmt.Sprint(n)
	}
	return strings.Join(parts, ", ")
}

// BuildNFTScript renders the file handed to `nft -c -f` then
// `nft -f`. The table/chain are fixed names this agent owns; nothing
// flushes a table it does not own.
func BuildNFTScript(req Request) (string, error) {
	if err := Validate(req); err != nil {
		return "", err
	}
	var rule string
	if req.Action == ActionSinkhole {
		if req.SinkholeIP == "" {
			return "", fmt.Errorf("sinkhole requires sinkhole_ip (DNAT target)")
		}
		match := nftMatchParts(req.Match)
		rule = fmt.Sprintf("add rule inet aegis enforce %s counter dnat to %s comment \"%s\"", match, req.SinkholeIP, req.PolicyID)
	} else {
		verb, err := nftAction(req.Action)
		if err != nil {
			return "", err
		}
		match := nftMatchParts(req.Match)
		rule = fmt.Sprintf("add rule inet aegis enforce %s counter %s comment \"%s\"", match, verb, req.PolicyID)
	}
	script := "table inet aegis\n" +
		"chain inet aegis enforce { type filter hook forward priority -100; policy accept; }\n" +
		rule + "\n"
	return script, nil
}

// FindRuleHandle extracts the nft handle of the rule carrying the
// given comment, from `nft list table inet aegis` output. Surgical
// removal deletes by handle, never by flush.
func FindRuleHandle(rulesetOutput, policyID string) (int, bool) {
	lines := strings.Split(rulesetOutput, "\n")
	handleRe := regexp.MustCompile(`handle (\d+)`)
	for _, line := range lines {
		if strings.Contains(line, "comment \""+policyID+"\"") {
			if m := handleRe.FindStringSubmatch(line); m != nil {
				var h int
				fmt.Sscanf(m[1], "%d", &h)
				return h, true
			}
		}
	}
	return 0, false
}

// ApplyLinux validates, checks with `nft -c`, applies with `nft -f`,
// and reports the ruleset hash. DryRun returns the exact invocations
// that would run and executes nothing.
func ApplyLinux(ctx context.Context, req Request, run Runner) (Result, error) {
	if run == nil {
		run = ExecRunner
	}
	if err := Validate(req); err != nil {
		return Result{PolicyID: req.PolicyID, State: StateFailed, Detail: err.Error()}, err
	}
	script, err := BuildNFTScript(req)
	if err != nil {
		return Result{PolicyID: req.PolicyID, State: StateFailed, Detail: err.Error()}, err
	}
	hash := RulesetHash(script)
	if req.DryRun {
		detail := fmt.Sprintf("dry-run: nft -c -f <script> && nft -f <script> :: %s", strings.TrimSpace(script))
		return Result{PolicyID: req.PolicyID, State: StatePending, RulesetHash: hash, Detail: detail}, nil
	}
	tmp, err := os.CreateTemp("", "aegis-policy-*.nft")
	if err != nil {
		return Result{PolicyID: req.PolicyID, State: StateFailed, Detail: err.Error()}, err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(script); err != nil {
		tmp.Close()
		return Result{PolicyID: req.PolicyID, State: StateFailed, Detail: err.Error()}, err
	}
	tmp.Close()
	if out, err := run(ctx, []string{"nft", "-c", "-f", tmp.Name()}); err != nil {
		return Result{PolicyID: req.PolicyID, State: StateFailed, Detail: fmt.Sprintf("nft -c: %v %s", err, strings.TrimSpace(out))}, fmt.Errorf("nft check: %w", err)
	}
	if out, err := run(ctx, []string{"nft", "-f", tmp.Name()}); err != nil {
		return Result{PolicyID: req.PolicyID, State: StateFailed, Detail: fmt.Sprintf("nft -f: %v %s", err, strings.TrimSpace(out))}, fmt.Errorf("nft apply: %w", err)
	}
	return Result{PolicyID: req.PolicyID, State: StateApplied, RulesetHash: hash}, nil
}

// RollbackLinux deletes exactly the rule carrying the policy comment.
func RollbackLinux(ctx context.Context, policyID string, run Runner) (Result, error) {
	if run == nil {
		run = ExecRunner
	}
	out, err := run(ctx, []string{"nft", "-a", "list", "table", "inet", "aegis"})
	if err != nil {
		return Result{PolicyID: policyID, State: StateFailed, Detail: fmt.Sprintf("nft list: %v %s", err, strings.TrimSpace(out))}, fmt.Errorf("nft list: %w", err)
	}
	handle, ok := FindRuleHandle(out, policyID)
	if !ok {
		return Result{PolicyID: policyID, State: StatePending, Detail: "rule not present (already rolled back or never applied)"}, nil
	}
	delArgv := []string{"nft", "delete", "rule", "inet", "aegis", "enforce", "handle", fmt.Sprint(handle)}
	if out, err := run(ctx, delArgv); err != nil {
		return Result{PolicyID: policyID, State: StateFailed, Detail: fmt.Sprintf("nft delete: %v %s", err, strings.TrimSpace(out))}, fmt.Errorf("nft delete: %w", err)
	}
	return Result{PolicyID: policyID, State: StateApplied, Detail: fmt.Sprintf("deleted handle %d", handle)}, nil
}

// --- Windows advfirewall (R8) ---

const windowsGroupPrefix = "Aegis-"

// WindowsRuleName is the per-policy rule name inside the group:
// removal is by this name only, never a group flush.
func WindowsRuleName(policyID string) string { return windowsGroupPrefix + policyID }

func windowsAction(action string) (string, error) {
	switch action {
	case ActionBlock:
		return "block", nil
	case ActionAllow:
		return "allow", nil
	default:
		return "", fmt.Errorf("action %q cannot be expressed in advfirewall (sinkhole needs a redirect advfirewall does not have)", action)
	}
}

// BuildNetshAddArgs renders the argv for one rule. Arguments, never
// a shell string (C8 applies to command lines too).
func BuildNetshAddArgs(req Request) ([]string, error) {
	if err := Validate(req); err != nil {
		return nil, err
	}
	verb, err := windowsAction(req.Action)
	if err != nil {
		return nil, err
	}
	proto := strings.ToLower(req.Match.Proto)
	if proto == "" || proto == "any" {
		proto = "tcp"
	}
	args := []string{"netsh", "advfirewall", "firewall", "add", "rule",
		"name=" + WindowsRuleName(req.PolicyID),
		"dir=in", "action=" + verb, "profile=any", "protocol=" + proto,
	}
	if req.Match.SrcCIDR != "" {
		args = append(args, "remoteip="+req.Match.SrcCIDR)
	}
	if req.Match.DstCIDR != "" {
		args = append(args, "localip="+req.Match.DstCIDR)
	}
	if len(req.Match.DstPorts) > 0 {
		args = append(args, "localport="+joinInts(req.Match.DstPorts))
	}
	if len(req.Match.SrcPorts) > 0 {
		args = append(args, "remoteport="+joinInts(req.Match.SrcPorts))
	}
	return args, nil
}

// BuildNetshDeleteArgs renders the removal for one policy only.
func BuildNetshDeleteArgs(policyID string) []string {
	return []string{"netsh", "advfirewall", "firewall", "delete", "rule", "name=" + WindowsRuleName(policyID)}
}

// BuildNetshShowArgs renders the read-back verification.
func BuildNetshShowArgs(policyID string) []string {
	return []string{"netsh", "advfirewall", "firewall", "show", "rule", "name=" + WindowsRuleName(policyID)}
}

// ApplyWindows adds the rule and verifies it exists by name.
// DryRun returns the exact argv and executes nothing.
func ApplyWindows(ctx context.Context, req Request, run Runner) (Result, error) {
	if run == nil {
		run = ExecRunner
	}
	args, err := BuildNetshAddArgs(req)
	if err != nil {
		return Result{PolicyID: req.PolicyID, State: StateFailed, Detail: err.Error()}, err
	}
	hash := RulesetHash(strings.Join(args, " "))
	if req.DryRun {
		return Result{PolicyID: req.PolicyID, State: StatePending, RulesetHash: hash,
			Detail: "dry-run: " + strings.Join(args, " ")}, nil
	}
	if out, err := run(ctx, args); err != nil {
		return Result{PolicyID: req.PolicyID, State: StateFailed, Detail: fmt.Sprintf("netsh add: %v %s", err, strings.TrimSpace(out))}, fmt.Errorf("netsh add: %w", err)
	}
	showOut, err := run(ctx, BuildNetshShowArgs(req.PolicyID))
	if err != nil || !strings.Contains(showOut, WindowsRuleName(req.PolicyID)) {
		return Result{PolicyID: req.PolicyID, State: StateFailed,
				Detail: fmt.Sprintf("verify by name failed: %v %s", err, strings.TrimSpace(showOut))},
			fmt.Errorf("netsh verify: %w", err)
	}
	return Result{PolicyID: req.PolicyID, State: StateApplied, RulesetHash: hash}, nil
}

// RollbackWindows deletes one named rule and verifies it is gone.
func RollbackWindows(ctx context.Context, policyID string, run Runner) (Result, error) {
	if run == nil {
		run = ExecRunner
	}
	if out, err := run(ctx, BuildNetshDeleteArgs(policyID)); err != nil {
		return Result{PolicyID: policyID, State: StateFailed, Detail: fmt.Sprintf("netsh delete: %v %s", err, strings.TrimSpace(out))}, fmt.Errorf("netsh delete: %w", err)
	}
	if out, err := run(ctx, BuildNetshShowArgs(policyID)); err == nil && strings.Contains(out, WindowsRuleName(policyID)) {
		return Result{PolicyID: policyID, State: StateFailed, Detail: "rule still present after delete"}, fmt.Errorf("rule still present after delete")
	}
	return Result{PolicyID: policyID, State: StateApplied, Detail: "deleted " + WindowsRuleName(policyID)}, nil
}
