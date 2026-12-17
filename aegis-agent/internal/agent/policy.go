package agent

import (
	"context"
	"fmt"
	"runtime"
	"strings"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/policyapply"
	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/transport"
)

// handlePolicyCommand executes one C11 policy operation on this
// device and returns the ack detail. A dry_run request executes
// nothing and reports the exact invocations (R7/R8 safety default).
func (a *Agent) handlePolicyCommand(ctx context.Context, command transport.Command) (string, error) {
	req := command.Policy
	if req == nil {
		return "", fmt.Errorf("missing policy request")
	}
	if err := policyapply.Validate(*req); err != nil {
		return "", err
	}
	var res policyapply.Result
	var err error
	switch req.Op {
	case policyapply.OpApply:
		switch runtime.GOOS {
		case "linux":
			res, err = policyapply.ApplyLinux(ctx, *req, nil)
		case "windows":
			res, err = policyapply.ApplyWindows(ctx, *req, nil)
		default:
			err = fmt.Errorf("policy applier not supported on %s", runtime.GOOS)
		}
	case policyapply.OpRollback:
		switch runtime.GOOS {
		case "linux":
			res, err = policyapply.RollbackLinux(ctx, req.PolicyID, nil)
		case "windows":
			res, err = policyapply.RollbackWindows(ctx, req.PolicyID, nil)
		default:
			err = fmt.Errorf("policy applier not supported on %s", runtime.GOOS)
		}
	case policyapply.OpState:
		res, err = a.policyState(ctx, req.PolicyID)
	default:
		err = fmt.Errorf("unknown policy op %q", req.Op)
	}
	if err != nil {
		return "", err
	}
	detail := fmt.Sprintf("policy_id=%s state=%s ruleset_hash=%s", res.PolicyID, res.State, res.RulesetHash)
	if res.Detail != "" {
		trimmed := res.Detail
		if len(trimmed) > 240 {
			trimmed = trimmed[:240]
		}
		detail += " detail=" + strings.ReplaceAll(trimmed, "\n", " ")
	}
	return detail, nil
}

// policyFailureDetail keeps the policy_id on failure acks so the Brain can
// correlate the reply with the right device rule (C11 reply shape).
func policyFailureDetail(command transport.Command, msg string) string {
	if command.Policy != nil {
		return fmt.Sprintf("policy_id=%s state=failed ruleset_hash= detail=%s", command.Policy.PolicyID, msg)
	}
	return msg
}

func (a *Agent) policyState(ctx context.Context, policyID string) (policyapply.Result, error) {
	switch runtime.GOOS {
	case "linux":
		out, err := policyapply.ExecRunner(ctx, []string{"nft", "-a", "list", "table", "inet", "aegis"})
		if err != nil {
			return policyapply.Result{PolicyID: policyID, State: policyapply.StateFailed,
				Detail: fmt.Sprintf("nft list: %v %s", err, strings.TrimSpace(out))}, fmt.Errorf("nft list: %w", err)
		}
		_, present := policyapply.FindRuleHandle(out, policyID)
		state := policyapply.StatePending
		if present {
			state = policyapply.StateApplied
		}
		return policyapply.Result{PolicyID: policyID, State: state, RulesetHash: policyapply.RulesetHash(out)}, nil
	case "windows":
		out, err := policyapply.ExecRunner(ctx, policyapply.BuildNetshShowArgs(policyID))
		present := err == nil && strings.Contains(out, policyapply.WindowsRuleName(policyID))
		state := policyapply.StatePending
		if present {
			state = policyapply.StateApplied
		}
		return policyapply.Result{PolicyID: policyID, State: state, Detail: strings.TrimSpace(out)}, nil
	default:
		return policyapply.Result{PolicyID: policyID, State: policyapply.StateFailed}, fmt.Errorf("policy applier not supported on %s", runtime.GOOS)
	}
}
