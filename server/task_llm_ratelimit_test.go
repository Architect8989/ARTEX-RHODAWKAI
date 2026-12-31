package server

// task_llm_ratelimit_test.go — regression tests for the P0 429 retry-storm
// fix observed against rate-limited providers (NVIDIA NIM's
// "openai: status 429: {"status":429,"title":"Too Many Requests"}"):
//
//   - a generic 429 must not ride the 500ms/1s transient ladder when the
//     profile configured no retry_stream_interval_ms — it gets a dedicated
//     15s/30s floor so the provider's rate window can actually clear;
//   - a task whose chain holds another healthy profile must fail over on the
//     FIRST 429 instead of burning same-provider retries against the limiter;
//   - quota-shaped 429s stay on the strict quota path (non-retryable,
//     failover-only), and non-429 transient blips keep the fast ladder.

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Rhodawk-AI/platform/agent"
	"github.com/Rhodawk-AI/platform/db"
)

func TestIsRateLimitedError(t *testing.T) {
	t.Parallel()
	positive := []string{
		`openai: status 429: {"status":429,"title":"Too Many Requests"}`,
		`openai: stream error: status 429: Too Many Requests`,
		`HTTP status 429: rate limit exceeded`,
		`anthropic: status 429: rate_limit_exceeded`,
		`429: Requests per minute limit exceeded`,
	}
	for _, message := range positive {
		if !isRateLimitedError(errors.New(message)) {
			t.Errorf("expected rate-limit classification for %q", message)
		}
	}
	negative := []string{
		// A quota-shaped 429 belongs to the strict quota classifier, which
		// already keeps it non-retryable and failover-only.
		`openai: code=insufficient_quota status=429`,
		`anthropic: overloaded_error`,
		`openai: status 502: bad gateway`,
		`openai: status 503: service unavailable`,
		`dial tcp: connection reset by peer`,
		`anthropic: status 400: messages.1: invalid request`,
		`HTTP status 402: insufficient credit balance`,
		`HTTP status 500: internal server error`,
	}
	for _, message := range negative {
		if isRateLimitedError(errors.New(message)) {
			t.Errorf("unexpected rate-limit classification for %q", message)
		}
	}
	if isRateLimitedError(nil) {
		t.Error("nil error must not be classified as rate limited")
	}
}

// With the default retry_stream_interval_ms = 0, a generic 429 uses the
// dedicated rate-limit floor (15s then 30s, capped at 60s), never the fast
// transient ladder.
func TestRetryBackoffForRateLimitUsesDedicatedFloor(t *testing.T) {
	t.Parallel()
	err429 := errors.New(`openai: status 429: {"status":429,"title":"Too Many Requests"}`)
	if got := retryBackoffFor(agent.RetryConfig{}, sameProviderRetryBackoff, 0, err429); got != rateLimitBackoffFloor {
		t.Fatalf("backoff(0) for 429 = %v, want the %v rate-limit floor", got, rateLimitBackoffFloor)
	}
	if got := retryBackoffFor(agent.RetryConfig{}, sameProviderRetryBackoff, 1, err429); got != 30*time.Second {
		t.Fatalf("backoff(1) for 429 = %v, want 30s", got)
	}
	if got := retryBackoffFor(agent.RetryConfig{}, sameProviderRetryBackoff, 6, err429); got != rateLimitBackoffCap {
		t.Fatalf("backoff(6) for 429 = %v, want the %v cap", got, rateLimitBackoffCap)
	}
}

// Non-429 transient failures — 5xx blips, overloaded_error, transport resets —
// keep the fast 500ms/1s default ladder untouched.
func TestRetryBackoffForTransientKeepsFastLadder(t *testing.T) {
	t.Parallel()
	for _, message := range []string{
		"openai: status 502: bad gateway",
		"anthropic: overloaded_error",
		"dial tcp: connection reset by peer",
	} {
		if got := retryBackoffFor(agent.RetryConfig{}, sameProviderRetryBackoff, 0, errors.New(message)); got != 500*time.Millisecond {
			t.Fatalf("backoff(0) for %q = %v, want the fast 500ms ladder", message, got)
		}
		if got := retryBackoffFor(agent.RetryConfig{}, sameProviderRetryBackoff, 1, errors.New(message)); got != time.Second {
			t.Fatalf("backoff(1) for %q = %v, want the fast 1s ladder step", message, got)
		}
	}
}

// An operator-configured retry_stream_interval_ms > 0 wins over the rate-limit
// floor: the profile asked for a specific cadence. The ladder passed here is
// built by sameProviderRetryPolicy, which already swaps in the configured
// fixed interval — exactly like the production call sites.
func TestRetryBackoffForConfiguredIntervalWins(t *testing.T) {
	t.Parallel()
	err429 := errors.New("openai: status 429: Too Many Requests")
	cfg := agent.RetryConfig{StreamInterval: 250 * time.Millisecond}
	_, ladder := sameProviderRetryPolicy(cfg)
	if got := retryBackoffFor(cfg, ladder, 0, err429); got != 250*time.Millisecond {
		t.Fatalf("the configured interval must win for a 429, got %v", got)
	}
}

// A Retry-After the provider surfaced in its error wins outright and is
// bounded to the rate-limit cap.
func TestRetryAfterFromError(t *testing.T) {
	t.Parallel()
	cases := []struct {
		message string
		want    time.Duration
		ok      bool
	}{
		{"openai: status 429: Too Many Requests (retry-after: 12)", 12 * time.Second, true},
		{"openai: status 429: Retry-After: 500ms", 500 * time.Millisecond, true},
		{"openai: status 429: please Retry-After 1 minute", time.Minute, true},
		{"openai: status 429: retry after 90", rateLimitBackoffCap, true},  // capped at 60s
		{"openai: status 429: retry after 999", rateLimitBackoffCap, true}, // hostile, capped
		{"openai: status 503: retry-after: 10", 10 * time.Second, true},    // not 429-specific
		{"openai: status 429: Too Many Requests", 0, false},
		{"openai: status 429: retry-after: 0", 0, false},
		{"openai: status 429: retry-after: -3", 0, false},
		// An int64-nanoseconds overflow guard: the clamp happens BEFORE the
		// float→Duration conversion, so a huge value clamps to the cap with
		// ok=true instead of wrapping to a negative duration.
		{"openai: status 429: retry-after: 999999999999", rateLimitBackoffCap, true},
	}
	for _, tc := range cases {
		got, ok := retryAfterFromError(errors.New(tc.message))
		if ok != tc.ok || got != tc.want {
			t.Errorf("retryAfterFromError(%q) = %v/%v, want %v/%v", tc.message, got, ok, tc.want, tc.ok)
		}
	}
}

// A chain task whose other profile is ready and breaker-healthy fails over on
// the FIRST 429: one request against the rate-limited provider, no
// same-provider retries, no sleeps — and the recorded failover reason stays
// truthful about the rate limit.
func TestTaskLLMStream429FailsOverImmediatelyWithHealthyTarget(t *testing.T) {
	defer withZeroRetryBackoff()() // safety net: the fix itself must make this test sleepless
	limited := errors.New(`openai: status 429: {"status":429,"title":"Too Many Requests"}`)
	first := &scriptedLLMProvider{err: limited}
	second := &scriptedLLMProvider{events: []llm.StreamEvent{{Type: llm.SETextDelta, Text: "fallback"}}}
	active := int64(11)
	var causes []error
	hooks := taskLLMStreamHooks{
		current: func(ctx context.Context) (taskLLMSelection, error) {
			if active == 11 {
				return taskLLMSelection{profileID: 11, provider: first}, nil
			}
			return taskLLMSelection{profileID: 22, provider: second}, nil
		},
		exhaust: func(selection taskLLMSelection, cause error) (db.TaskLLMTransition, error) {
			if selection.profileID != 11 {
				t.Errorf("unexpected exhausted profile %d", selection.profileID)
			}
			causes = append(causes, cause)
			active = 22
			next := active
			return db.TaskLLMTransition{PreviousProfileID: 11, NextProfileID: &next, Advanced: true}, nil
		},
		hasFailoverTarget: func(selection taskLLMSelection) bool {
			return selection.profileID == 11 // profile 22 is ready and healthy
		},
	}

	events, err := collectTaskLLMStream(streamTaskLLM(context.Background(), "7", llm.CompletionRequest{}, hooks))
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Text != "fallback" {
		t.Fatalf("unexpected fallback events: %+v", events)
	}
	if first.calls != 1 || second.calls != 1 {
		t.Fatalf("a 429 must fail over on the first request without same-provider retries: first=%d second=%d", first.calls, second.calls)
	}
	if len(causes) != 1 || !isRateLimitedError(causes[0]) || !strings.Contains(causes[0].Error(), "rate limited") {
		t.Fatalf("the failover reason must stay truthful about the rate limit, got: %v", causes)
	}
}

// The non-streaming path fails over on the first 429 the same way.
func TestTaskLLMComplete429FailsOverImmediatelyWithHealthyTarget(t *testing.T) {
	defer withZeroRetryBackoff()()
	limited := errors.New(`openai: status 429: Too Many Requests`)
	first := &scriptedLLMProvider{err: limited}
	second := &scriptedLLMProvider{events: []llm.StreamEvent{{Type: llm.SETextDelta, Text: "fallback"}}}
	active := int64(11)
	hooks := taskLLMStreamHooks{
		current: func(ctx context.Context) (taskLLMSelection, error) {
			if active == 11 {
				return taskLLMSelection{profileID: 11, provider: first}, nil
			}
			return taskLLMSelection{profileID: 22, provider: second}, nil
		},
		exhaust: func(taskLLMSelection, error) (db.TaskLLMTransition, error) {
			active = 22
			next := active
			return db.TaskLLMTransition{PreviousProfileID: 11, NextProfileID: &next, Advanced: true}, nil
		},
		hasFailoverTarget: func(selection taskLLMSelection) bool {
			return selection.profileID == 11
		},
	}

	msg, _, _, err := completeTaskLLM(context.Background(), "7", llm.CompletionRequest{}, hooks)
	if err != nil {
		t.Fatal(err)
	}
	if msg.Text() != "fallback" {
		t.Fatalf("unexpected fallback message: %q", msg.Text())
	}
	if first.calls != 1 || second.calls != 1 {
		t.Fatalf("a 429 must fail over on the first request without same-provider retries: first=%d second=%d", first.calls, second.calls)
	}
}

// Single-profile setup (no failover target): a generic 429 still retries on
// the same provider, but through the dedicated rate-limit floor — the fast
// transient ladder must never be consulted for a 429 when
// retry_stream_interval_ms = 0. Serial: swaps the package-level backoffs.
func TestTaskLLMStream429SingleProfileUsesRateLimitFloor(t *testing.T) {
	prevLadder, prevFloor := sameProviderRetryBackoff, sameProviderRateLimitBackoff
	t.Cleanup(func() { sameProviderRetryBackoff, sameProviderRateLimitBackoff = prevLadder, prevFloor })
	ladderCalls, floorCalls := 0, 0
	sameProviderRetryBackoff = func(int) time.Duration { ladderCalls++; return 0 }
	sameProviderRateLimitBackoff = func(int) time.Duration { floorCalls++; return 0 }
	// The saved defaults themselves: 15s, 30s, capped at 60s.
	if d := prevFloor(0); d != rateLimitBackoffFloor {
		t.Fatalf("default rate-limit backoff(0) = %v, want %v", d, rateLimitBackoffFloor)
	}
	if d := prevFloor(1); d != 30*time.Second {
		t.Fatalf("default rate-limit backoff(1) = %v, want 30s", d)
	}
	if d := prevFloor(6); d != rateLimitBackoffCap {
		t.Fatalf("default rate-limit backoff(6) = %v, want the %v cap", d, rateLimitBackoffCap)
	}

	resetLLMFailStreaksForTest()
	provider := &flakyThenOKProvider{
		failCount: 99, // never recovers
		failErr:   errors.New(`openai: status 429: {"status":429,"title":"Too Many Requests"}`),
	}
	hooks := taskLLMStreamHooks{
		current: func(context.Context) (taskLLMSelection, error) {
			return taskLLMSelection{profileID: 11, provider: provider}, nil
		},
		exhaust: func(taskLLMSelection, error) (db.TaskLLMTransition, error) {
			return db.TaskLLMTransition{}, nil
		},
	}
	if _, err := collectTaskLLMStream(streamTaskLLM(context.Background(), "7", llm.CompletionRequest{}, hooks)); err == nil {
		t.Fatal("a persistent 429 must still surface after the rate-limit retries are spent")
	}
	if provider.calls != sameProviderStreamRetries+1 {
		t.Fatalf("provider calls=%d, want %d", provider.calls, sameProviderStreamRetries+1)
	}
	if floorCalls != sameProviderStreamRetries || ladderCalls != 0 {
		t.Fatalf("429 retries must use the rate-limit floor, not the fast ladder: floor=%d ladder=%d", floorCalls, ladderCalls)
	}
}

// Mirror: a non-429 transient failure keeps consulting the fast ladder and
// never touches the rate-limit floor. Serial: swaps the package-level backoffs.
func TestTaskLLMStream502KeepsFastLadder(t *testing.T) {
	prevLadder, prevFloor := sameProviderRetryBackoff, sameProviderRateLimitBackoff
	t.Cleanup(func() { sameProviderRetryBackoff, sameProviderRateLimitBackoff = prevLadder, prevFloor })
	ladderCalls, floorCalls := 0, 0
	sameProviderRetryBackoff = func(int) time.Duration { ladderCalls++; return 0 }
	sameProviderRateLimitBackoff = func(int) time.Duration { floorCalls++; return 0 }

	resetLLMFailStreaksForTest()
	provider := &flakyThenOKProvider{
		failCount: 99,
		failErr:   errors.New("openai: status 502: bad gateway"),
	}
	hooks := taskLLMStreamHooks{
		current: func(context.Context) (taskLLMSelection, error) {
			return taskLLMSelection{profileID: 11, provider: provider}, nil
		},
		exhaust: func(taskLLMSelection, error) (db.TaskLLMTransition, error) {
			return db.TaskLLMTransition{}, nil
		},
	}
	if _, err := collectTaskLLMStream(streamTaskLLM(context.Background(), "7", llm.CompletionRequest{}, hooks)); err == nil {
		t.Fatal("a persistent 502 must still surface after the fast retries are spent")
	}
	if provider.calls != sameProviderStreamRetries+1 {
		t.Fatalf("provider calls=%d, want %d", provider.calls, sameProviderStreamRetries+1)
	}
	if ladderCalls != sameProviderStreamRetries || floorCalls != 0 {
		t.Fatalf("a 502 must keep the fast ladder and never see the rate-limit floor: ladder=%d floor=%d", ladderCalls, floorCalls)
	}
}

// A quota-shaped 429 stays on the strict quota path: not classified as a rate
// limit, not retried on the same provider, and it fails over immediately —
// the pre-existing quota semantics are untouched.
func TestTaskLLMStreamQuotaShaped429NotRetriedNorRateLimited(t *testing.T) {
	t.Parallel()
	quota := errors.New(`openai: code=insufficient_quota status=429`)
	first := &scriptedLLMProvider{err: quota}
	second := &scriptedLLMProvider{events: []llm.StreamEvent{{Type: llm.SETextDelta, Text: "fallback"}}}
	active := int64(11)
	hooks := taskLLMStreamHooks{
		current: func(ctx context.Context) (taskLLMSelection, error) {
			if active == 11 {
				return taskLLMSelection{profileID: 11, provider: first}, nil
			}
			return taskLLMSelection{profileID: 22, provider: second}, nil
		},
		exhaust: func(taskLLMSelection, error) (db.TaskLLMTransition, error) {
			active = 22
			next := active
			return db.TaskLLMTransition{PreviousProfileID: 11, NextProfileID: &next, Advanced: true}, nil
		},
	}

	events, err := collectTaskLLMStream(streamTaskLLM(context.Background(), "7", llm.CompletionRequest{}, hooks))
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Text != "fallback" {
		t.Fatalf("unexpected fallback events: %+v", events)
	}
	if first.calls != 1 || second.calls != 1 {
		t.Fatalf("a quota-shaped 429 must fail over without same-provider retries: first=%d second=%d", first.calls, second.calls)
	}
}

// chainHasHealthyFailoverTarget (the production hasFailoverTarget wiring):
// the guard rails — profile 0 (binding/global) never has a chain target, an
// unparseable task id is best-effort false, and without a pg the lookup fails
// toward the legacy same-provider behavior.
func TestChainHasHealthyFailoverTarget(t *testing.T) {
	t.Parallel()
	s := &Server{m: &Manager{}}

	if s.chainHasHealthyFailoverTarget("7", 0) {
		t.Fatal("a binding/global selection (profile 0) never has a chain target")
	}
	if s.chainHasHealthyFailoverTarget("not-a-task", 11) {
		t.Fatal("an unparseable task id is best-effort false")
	}
	if s.chainHasHealthyFailoverTarget("7", 11) {
		t.Fatal("without a pg the lookup fails closed toward the legacy behavior")
	}
}

// Backoff guards: negative attempts yield 0 (nothing shift-able), and high
// retry_stream_attempts (e.g. 30+) clamp to the cap instead of shift-
// overflowing the int64 Duration into a negative sleep.
func TestSameProviderRateLimitBackoffGuards(t *testing.T) {
	t.Parallel()
	if got := sameProviderRateLimitBackoff(-1); got != 0 {
		t.Fatalf("backoff(-1) = %v, want 0", got)
	}
	if got := sameProviderRateLimitBackoff(-99); got != 0 {
		t.Fatalf("backoff(-99) = %v, want 0", got)
	}
	for _, attempt := range []int{2, 3, 30, 40, 100} {
		if got := sameProviderRateLimitBackoff(attempt); got != rateLimitBackoffCap {
			t.Fatalf("backoff(%d) = %v, want the %v cap (never negative)", attempt, got, rateLimitBackoffCap)
		}
	}
}

// hooks.hasFailoverTarget must be evaluated exactly ONCE per failed attempt:
// the retry condition and the failover branch share one verdict, so a 429
// with a healthy target performs a single lookup (no duplicate DB hit) and
// cannot skip retries yet then fail to fail over.
func TestTaskLLMStream429SingleHasFailoverTargetCall(t *testing.T) {
	defer withZeroRetryBackoff()()
	limited := errors.New(`openai: status 429: {"status":429,"title":"Too Many Requests"}`)
	first := &scriptedLLMProvider{err: limited}
	second := &scriptedLLMProvider{events: []llm.StreamEvent{{Type: llm.SETextDelta, Text: "fallback"}}}
	active := int64(11)
	hookCalls := 0
	hooks := taskLLMStreamHooks{
		current: func(ctx context.Context) (taskLLMSelection, error) {
			if active == 11 {
				return taskLLMSelection{profileID: 11, provider: first}, nil
			}
			return taskLLMSelection{profileID: 22, provider: second}, nil
		},
		exhaust: func(taskLLMSelection, error) (db.TaskLLMTransition, error) {
			active = 22
			next := active
			return db.TaskLLMTransition{PreviousProfileID: 11, NextProfileID: &next, Advanced: true}, nil
		},
		hasFailoverTarget: func(selection taskLLMSelection) bool {
			hookCalls++
			return selection.profileID == 11
		},
	}

	events, err := collectTaskLLMStream(streamTaskLLM(context.Background(), "7", llm.CompletionRequest{}, hooks))
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Text != "fallback" {
		t.Fatalf("unexpected fallback events: %+v", events)
	}
	if first.calls != 1 || second.calls != 1 {
		t.Fatalf("calls first=%d second=%d, want one request per provider", first.calls, second.calls)
	}
	if hookCalls != 1 {
		t.Fatalf("hasFailoverTarget must be evaluated once per failed attempt, got %d calls", hookCalls)
	}
}

// The non-streaming path shares the same once-per-attempt verdict.
func TestTaskLLMComplete429SingleHasFailoverTargetCall(t *testing.T) {
	defer withZeroRetryBackoff()()
	limited := errors.New(`openai: status 429: Too Many Requests`)
	first := &scriptedLLMProvider{err: limited}
	second := &scriptedLLMProvider{events: []llm.StreamEvent{{Type: llm.SETextDelta, Text: "fallback"}}}
	active := int64(11)
	hookCalls := 0
	hooks := taskLLMStreamHooks{
		current: func(ctx context.Context) (taskLLMSelection, error) {
			if active == 11 {
				return taskLLMSelection{profileID: 11, provider: first}, nil
			}
			return taskLLMSelection{profileID: 22, provider: second}, nil
		},
		exhaust: func(taskLLMSelection, error) (db.TaskLLMTransition, error) {
			active = 22
			next := active
			return db.TaskLLMTransition{PreviousProfileID: 11, NextProfileID: &next, Advanced: true}, nil
		},
		hasFailoverTarget: func(selection taskLLMSelection) bool {
			hookCalls++
			return selection.profileID == 11
		},
	}

	msg, _, _, err := completeTaskLLM(context.Background(), "7", llm.CompletionRequest{}, hooks)
	if err != nil {
		t.Fatal(err)
	}
	if msg.Text() != "fallback" {
		t.Fatalf("unexpected fallback message: %q", msg.Text())
	}
	if first.calls != 1 || second.calls != 1 {
		t.Fatalf("calls first=%d second=%d, want one request per provider", first.calls, second.calls)
	}
	if hookCalls != 1 {
		t.Fatalf("hasFailoverTarget must be evaluated once per failed attempt, got %d calls", hookCalls)
	}
}
