//go:build !unix

package server

// finding_validation_other.go — non-unix fallback for the production
// findingValidatorRunner (Stage 3, PR16). Posix process groups do not exist
// here: context cancellation / timeout falls back to the os/exec default
// (Kill of the child). The production platform is Linux, where
// finding_validation_unix.go provides the full killpg discipline.

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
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
	cmd.WaitDelay = 5 * time.Second
	runErr := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), runErr
}
