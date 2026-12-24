//go:build !unix

package server

// scope_compile_other.go — non-unix fallback for the production
// scopeCompilerRunner (Stage 2, PR7). Posix process groups do not exist
// here: context cancellation / timeout falls back to the os/exec default
// (Kill of the child). The production platform is Linux, where
// scope_compile_unix.go provides the full killpg discipline.

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"time"
)

type execScopeRunner struct{}

func (execScopeRunner) runCompile(ctx context.Context, dir string, env []string, argv []string) ([]byte, []byte, error) {
	if len(argv) == 0 {
		return nil, nil, errors.New("scope compiler: empty argv")
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = dir
	cmd.Env = env
	cmd.Stdin = nil // /dev/null — the compiler never reads operator input
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.WaitDelay = 5 * time.Second
	runErr := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), runErr
}
