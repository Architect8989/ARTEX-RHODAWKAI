//go:build !unix

package verify

// runner_other.go — non-unix fallback for the production verification
// harness runner (Stage 4, PR19). Posix process groups do not exist here:
// context cancellation / timeout falls back to the os/exec default (Kill of
// the child). The production platform is Linux, where runner_unix.go
// provides the full killpg discipline.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"time"
)

type execVerifyRunner struct{}

func (execVerifyRunner) runSubprocess(ctx context.Context, dir string, env, argv []string) ([]byte, []byte, error) {
	if len(argv) == 0 {
		return nil, nil, errors.New("verify harness: empty argv")
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = dir
	cmd.Env = env
	cmd.Stdin = nil // /dev/null — the harnesses never read operator input
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.WaitDelay = 5 * time.Second
	runErr := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), runErr
}

// readAllLimited reads at most limit bytes (a receipt/report is a small JSON
// document; anything larger is not a file we are willing to parse).
func readAllLimited(r io.Reader, limit int64) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r, limit))
}
