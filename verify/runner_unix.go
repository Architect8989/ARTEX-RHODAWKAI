//go:build unix

package verify

// runner_unix.go — the production verification harness runner (Stage 4,
// PR19).
//
// Subprocess execution invariants (§2.5, non-negotiable), mirroring PR7's
// scope_compile_unix.go and PR16's finding_validation_unix.go:
//   - argv-list only: exec.CommandContext(ctx, argv[0], argv[1:]...) — the
//     command is never built through `sh -c`, so no metacharacter can change
//     its shape;
//   - stdin = /dev/null: cmd.Stdin is left nil, which os/exec documents as
//     "the process reads from the null device" — the harnesses read no
//     operator input;
//   - redacted environment: env comes verbatim from the caller's fixed
//     allowlist (subprocessEnv) — os.Environ() is never forwarded;
//   - process-group teardown: the child starts its own process group
//     (Setpgid), and context cancellation / timeout SIGKILLs the WHOLE
//     group (-pid), so python's own subprocesses cannot outlive the run;
//     WaitDelay reaps the pipe holders if the group somehow lingers.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"syscall"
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
	// Own process group: the child is the group leader, so killing -pid
	// takes the entire subtree (python + any grandchild it spawns).
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
			if errors.Is(err, syscall.ESRCH) {
				return os.ErrProcessDone
			}
			return err
		}
		return nil
	}
	cmd.WaitDelay = 5 * time.Second
	runErr := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), runErr
}

// readAllLimited reads at most limit bytes (a receipt/report is a small JSON
// document; anything larger is not a file we are willing to parse).
func readAllLimited(r io.Reader, limit int64) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r, limit))
}
