//go:build !linux

package agent

import "github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/flow"

func scanFlowSocketOwners() flow.SocketOwnerIndex { return nil }
