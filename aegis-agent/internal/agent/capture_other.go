//go:build !linux

package agent

import (
	"context"
	"fmt"

	"github.com/Terminalkid09/aegis-ecosystem/aegis-agent/internal/capture"
)

// startCaptureTap: no packet tap on this platform yet. The refusal
// is returned to the operator instead of producing an empty file.
func (a *Agent) startCaptureTap(ctx context.Context, session *capture.Session) error {
	return fmt.Errorf("capture tap not supported on this platform")
}
