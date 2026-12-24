//go:build unix

package server

// finding_validation_unix.go — the production findingValidatorRunner
// (Stage 3, PR16).
//
// Subprocess execution invariants (§2.5, non-negotiable), mirroring PR7's
// scope_compile_unix.go:
//   - argv-list only: exec.CommandContext(ctx, argv[0], argv[1:]...) — the
//     command is never built through `sh -c`, so no metacharacter can change
//     its shape;
//   - stdin = the serialized finding JSON bytes ONLY: the validator reads its
//     --finding-json - from the pipe; no shell interpolation ever happens;
//   - redacted environment: env comes verbatim from the handler's fixed
//     allowlist (findingValidatorEnv) — os.Environ() is never forwarded;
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

type execFindingValidator struct{}

func (execFindingValidator) runValidate(ctx context.Context, dir string, env []string, argv []string, stdin []byte) ([]byte, []byte, error) {
	if len(argv) == 0 {
		return nil, nil, errors.New("finding validator: empty argv")
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = dir
	cmd.Env = env
	// stdin = the finding JSON (the validator's --finding-json - contract).
	cmd.Stdin = bytes.NewReader(stdin)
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
