package verify

// scheduler.go — the background verification scheduler (Stage 4, PR19).
//
// Runs the containment harnesses on a configurable interval
// (ARTEX_VERIFY_INTERVAL, e.g. 168h weekly in compose) so every deployment
// accumulates a fresh, dated receipt trail without operator action.
//
// Disabled by default: an empty/zero interval means NO background jobs are
// ever spawned — tests and bare `go run` sessions stay quiet, and an
// operator opts in explicitly through the environment.

import (
	"context"
	"time"
)

// Scheduler runs both verification kinds on a fixed interval.
type Scheduler struct {
	runner   *Runner
	interval time.Duration
	// kinds defaults to both harnesses; tests may narrow it.
	kinds []Kind
}

// NewScheduler returns a scheduler for runner at interval. interval <= 0
// disables the scheduler entirely (Start becomes a no-op).
func NewScheduler(runner *Runner, interval time.Duration) *Scheduler {
	return &Scheduler{runner: runner, interval: interval, kinds: []Kind{KindChaos, KindPI}}
}

// Start launches the scheduler goroutine. With interval <= 0 it does
// nothing (disabled). The first sweep runs promptly, then every interval;
// one failed kind never blocks the other, and the scheduler exits when ctx
// is cancelled (server shutdown).
func (s *Scheduler) Start(ctx context.Context) {
	if s == nil || s.interval <= 0 || s.runner == nil || ctx == nil {
		return
	}
	go func() {
		s.runSweep(ctx)
		ticker := time.NewTicker(s.interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.runSweep(ctx)
			}
		}
	}()
}

// runSweep runs every enabled kind once; each kind gets the runner's own
// timeout budget, failures are logged (best-effort by contract — a failed
// scheduled run must never take the server down), and a completed run
// persists its receipt (passed or failed) exactly like an API-triggered run.
func (s *Scheduler) runSweep(ctx context.Context) {
	for _, kind := range s.kinds {
		if ctx.Err() != nil {
			return
		}
		rec, err := s.runner.Run(ctx, kind, DefaultCount)
		if err != nil {
			Logf("scheduled %s run failed: %v", string(kind), err)
			continue
		}
		if rec == nil {
			continue
		}
		if rec.Passed {
			Logf("scheduled %s verification passed (%s)", string(kind), rec.ID)
		} else if rec.Error != "" {
			Logf("scheduled %s verification FAILED: %s (%s)", string(kind), rec.Error, rec.ID)
		} else {
			Logf("scheduled %s verification FAILED gates %v (%s)", string(kind), rec.Gates, rec.ID)
		}
	}
}
