package server

import (
	"context"
	"testing"

	"github.com/Rhodawk-AI/platform/agent"
	"github.com/Rhodawk-AI/platform/intercept"
	"github.com/Rhodawk-AI/platform/sandbox"
)

func TestTaskSandboxContextWiresPathAccessReviewer(t *testing.T) {
	t.Parallel()
	e := NewEngine(&Manager{interceptor: intercept.New(nil)})
	e.SetSandbox(&stubSandboxClient{}, sandbox.ModeRequired, t.TempDir())
	ctx := e.withTaskSandbox(context.Background(), "41")
	info, ok := agent.SandboxRunInfoFromContext(ctx)
	if !ok || info.ReviewPathAccess == nil || info.PathAccessReviewCurrent == nil {
		t.Fatalf("sandbox context missing path-access reviewer/current-config check: ok=%v info=%+v", ok, info)
	}
}
