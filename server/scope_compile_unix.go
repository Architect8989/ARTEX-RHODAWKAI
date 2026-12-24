//go:build unix

package server

// scope_compile_unix.go — the production scopeCompilerRunner (Stage 2, PR7).
//
// Subprocess execution invariants (§2.1, non-negotiable):
//   - argv-list only: exec.CommandContext(ctx, argv[0], argv[1:]...) — the
//     command is never built through `sh -c`, so no metacharacter can change
//     its shape;
//   - stdin = /dev/null: cmd.Stdin is left nil, which os/exec documents as
//     "the process reads from the null device";
//   - redacted environment: env comes verbatim from the handler's fixed
//     allowlist (scopeCompilerEnv) — os.Environ() is never forwarded;
//   - process-group teardown: the child starts its own process group
//     (Setpgid), and context cancellation / timeout SIGKILLs the WHOLE
//     group (-pid), so python's own subprocesses cannot outlive the request;
//     WaitDelay reaps the pipe holders if the group somehow lingers.

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"syscall"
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
