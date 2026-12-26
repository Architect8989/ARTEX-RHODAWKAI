package budget

// provider_ledger_ctx_test.go — regression tests for the live-target
// "[usd-budget] ledger insert failed: context canceled" bug: every turn that
// aborted or paused canceled its context before afterTurn ran, so the USD
// ledger insert inherited the canceled context and the row was dropped —
// including the BUG-007 $0.00 error bookings that audit aborted turns.
//
// The suite in this package runs on fakes with zero skips (see
// breaker_test.go); these tests follow the same rule.

import (
	"context"
	"errors"
	"iter"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

// ctxRecordingStore records the ctx state observed at insert time.
type ctxRecordingStore struct {
	mu      sync.Mutex
	entries []Entry
	ctxErrs []error // ctx.Err() as seen inside InsertUSDLedger
	block   time.Duration
}

func (s *ctxRecordingStore) InsertUSDLedger(ctx context.Context, e Entry) error {
	if s.block > 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(s.block):
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries = append(s.entries, e)
	s.ctxErrs = append(s.ctxErrs, ctx.Err())
	return nil
}

func (s *ctxRecordingStore) TaskUSDSpend24h(context.Context, string) (float64, error) { return 0, nil }

func (s *ctxRecordingStore) booked() []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Entry(nil), s.entries...)
}

func (s *ctxRecordingStore) observedCtxErrs() []error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]error(nil), s.ctxErrs...)
}

// oneDeltaProvider yields one usage-carrying stream event and ends the turn.
type oneDeltaProvider struct{}

func (p *oneDeltaProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 100}}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p *oneDeltaProvider) Complete(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.UserText("ok"), "end_turn", llm.Usage{InputTokens: 100}, nil
}

// A canceled parent context (turn abort / pause) must still commit the ledger
// row — a BUG-007-style $0.00 error booking here — and must not fire
// OnBookError.
func TestGateBooksLedgerOnCanceledParentContext(t *testing.T) {
	store := &ctxRecordingStore{}
	var bookErrs []error
	g := NewGate(GateConfig{
		Store:       store,
		OnBookError: func(err error) { bookErrs = append(bookErrs, err) },
	})

	parent, cancel := context.WithCancel(context.Background())
	cancel() // the turn aborted before the booking runs — the live failure

	g.book(parent, Entry{
		TaskID:   "9",
		Provider: "openai",
		Model:    "test-model",
		Status:   StatusError, // BUG-007: a failed turn books $0.00 + status=error
		ErrorMsg: RedactError(context.Canceled),
	})

	booked := store.booked()
	if len(booked) != 1 {
		t.Fatalf("canceled parent context dropped the ledger row: booked %d entries, want 1", len(booked))
	}
	if booked[0].TaskID != "9" || booked[0].Status != StatusError {
		t.Fatalf("booked %+v, want task 9 / status error", booked[0])
	}
	for _, err := range store.observedCtxErrs() {
		if err != nil {
			t.Fatalf("the insert must run on a context detached from the canceled parent, saw ctx.Err()=%v", err)
		}
	}
	if len(bookErrs) != 0 {
		t.Fatalf("a committed row must not fire OnBookError, got %v", bookErrs)
	}
}

// The same guarantee through the public provider surface: a consumer that
// stops consuming after canceling its context (pause, kill) still books the
// tokens the turn consumed.
func TestWrappedStreamBooksOnCanceledContextAfterStop(t *testing.T) {
	store := &ctxRecordingStore{}
	g := NewGate(GateConfig{Store: store})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wrapped := g.Wrap(&oneDeltaProvider{}, CallMeta{TaskID: "9", Provider: "openai", Model: "m"})

	for ev, err := range wrapped.Stream(ctx, llm.CompletionRequest{}) {
		if err != nil {
			t.Fatalf("unexpected stream error: %v", err)
		}
		if ev.Type == llm.SEMessageStart {
			cancel() // abort the turn mid-stream, exactly like a pause/kill
		}
	}

	booked := store.booked()
	if len(booked) != 1 {
		t.Fatalf("mid-stream stop with a canceled context dropped the ledger row: booked %d, want 1", len(booked))
	}
	if booked[0].InputTokens != 100 {
		t.Fatalf("booked %+v, want the 100 streamed input tokens", booked[0])
	}
}

// The detached write stays bounded: a store that only ever returns through
// its context must surface the write timeout (DeadlineExceeded) — NOT the
// parent's cancellation — via OnBookError.
func TestGateLedgerWriteBoundedByTimeoutNotParentCancel(t *testing.T) {
	prev := ledgerWriteTimeout
	ledgerWriteTimeout = 50 * time.Millisecond
	t.Cleanup(func() { ledgerWriteTimeout = prev })

	store := &ctxRecordingStore{block: time.Hour} // only ever returns via ctx.Done()
	var bookErrs []error
	g := NewGate(GateConfig{
		Store:       store,
		OnBookError: func(err error) { bookErrs = append(bookErrs, err) },
	})

	parent, cancel := context.WithCancel(context.Background())
	defer cancel()

	start := time.Now()
	g.book(parent, Entry{TaskID: "9"})
	if time.Since(start) > 5*time.Second {
		t.Fatal("the write must be bounded by the short ledger timeout, not hang")
	}
	if len(bookErrs) != 1 {
		t.Fatalf("expected exactly one OnBookError, got %v", bookErrs)
	}
	if !errors.Is(bookErrs[0], context.DeadlineExceeded) {
		t.Fatalf("the write must time out (DeadlineExceeded), got %v — a parent cancel must not leak into the ledger write", bookErrs[0])
	}
}
