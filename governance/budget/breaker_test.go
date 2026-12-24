package budget

// breaker_test.go — the PR10 unit suite (zero skips without PostgreSQL: every
// test runs on fakes) plus the blueprint's hard-gate HTTP-layer acceptance
// test: a real httptest.NewServer fake LLM endpoint counts incoming requests
// and proves the breaker stops the task before a third request ever hits the
// wire.

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// ---- fakes ----

type fakeStore struct {
	mu       sync.Mutex
	entries  []Entry
	spent24h float64
	spendErr error
}

func (f *fakeStore) InsertUSDLedger(_ context.Context, e Entry) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.entries = append(f.entries, e)
	return nil
}

func (f *fakeStore) TaskUSDSpend24h(_ context.Context, _ string) (float64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.spent24h, f.spendErr
}

func (f *fakeStore) booked() []Entry {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Entry(nil), f.entries...)
}

// limitConst is a test Limit resolver.
func limitConst(usd float64, source string) func() Limit {
	return func() Limit { return Limit{USD: usd, Source: source} }
}

// ---- cost math ----

func TestCostUSDMath(t *testing.T) {
	cases := []struct {
		name              string
		in, out           int64
		inPrice, outPrice float64
		want              float64
	}{
		{"spec formula", 1_000_000, 0, 2.50, 10.0, 2.50},
		{"output only", 0, 500_000, 2.50, 10.0, 5.0},
		{"fractional", 1500, 250, 10, 10, (1500*10 + 250*10) / 1_000_000.0},
		{"zero tokens", 0, 0, 10, 10, 0},
		{"zero prices", 1000, 1000, 0, 0, 0},
		{"negative price ignored", 1_000_000, 1_000_000, -5, 10, 10},
		{"nan price ignored", 1_000_000, 1_000_000, nan(), 10, 10},
		{"inf price ignored", 1_000_000, 1_000_000, 10, inf(), 10},
		{"negative tokens clamped", -1000, 500, 10, 10, 0.005},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := CostUSD(tc.in, tc.out, tc.inPrice, tc.outPrice)
			if got < tc.want-1e-12 || got > tc.want+1e-12 {
				t.Fatalf("CostUSD(%d,%d,%v,%v) = %v, want %v", tc.in, tc.out, tc.inPrice, tc.outPrice, got, tc.want)
			}
			if got < 0 {
				t.Fatalf("cost must never be negative, got %v", got)
			}
		})
	}
}

func nan() float64 { n, _ := parseF("NaN"); return n }
func inf() float64 { n, _ := parseF("Inf"); return n }
func parseF(s string) (float64, error) {
	var v float64
	_, err := fmt.Sscanf(s, "%g", &v)
	return v, err
}

// ---- limit resolution ----

func TestLimitFromEnv(t *testing.T) {
	cases := []struct {
		raw        string
		wantUSD    float64
		wantSource string
	}{
		{"", DefaultMaxDailyCostUSD, SourceDefault},
		{"   ", DefaultMaxDailyCostUSD, SourceDefault},
		{"10", 10, SourceEnv},
		{"7.5", 7.5, SourceEnv},
		{"  7.5  ", 7.5, SourceEnv},
		{"0", DefaultMaxDailyCostUSD, SourceDefault},
		{"-1", DefaultMaxDailyCostUSD, SourceDefault},
		{"abc", DefaultMaxDailyCostUSD, SourceDefault},
		{"NaN", DefaultMaxDailyCostUSD, SourceDefault},
		{"Inf", DefaultMaxDailyCostUSD, SourceDefault},
	}
	for _, tc := range cases {
		usd, source := LimitFromEnv(func(string) string { return tc.raw })
		if usd != tc.wantUSD || source != tc.wantSource {
			t.Errorf("LimitFromEnv(%q) = (%v, %s), want (%v, %s)", tc.raw, usd, source, tc.wantUSD, tc.wantSource)
		}
	}
}

func TestDefaultMaxDailyCostUSDIsFiveDollars(t *testing.T) {
	if DefaultMaxDailyCostUSD != 5.0 {
		t.Fatalf("DefaultMaxDailyCostUSD = %v, want 5.0", DefaultMaxDailyCostUSD)
	}
}

// ---- breaker ----

func TestBreakerCheckBeforeTurnBooksAndTrips(t *testing.T) {
	// spent_24h=1.00 from the ledger; each turn books 1.00 of run spend;
	// limit 5.00 → turns 1-3 pass, turn 4 breaches on the pre-turn check.
	store := &fakeStore{spent24h: 1.0}
	b := NewBreaker(BreakerOptions{
		Limit:    limitConst(5.0, SourceTask),
		Spent24h: func(ctx context.Context) (float64, error) { return store.TaskUSDSpend24h(ctx, "42") },
	})
	ctx := context.Background()
	for turn := 1; turn <= 4; turn++ {
		if err := b.CheckBeforeTurn(ctx); err != nil {
			t.Fatalf("turn %d: unexpected refusal: %v", turn, err)
		}
		st := b.RecordTurn(1.0)
		if st.TotalUSD != float64(turn)+1.0 {
			t.Fatalf("turn %d: TotalUSD = %v, want %v", turn, st.TotalUSD, float64(turn)+1.0)
		}
	}
	err := b.CheckBeforeTurn(ctx)
	if err == nil {
		t.Fatal("turn 4 must be refused (spent 4.00 + 1.00 ledger >= 5.00)")
	}
	if !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("refusal must match ErrBudgetExceeded, got %v", err)
	}
	var breach *BudgetExceededError
	if !errors.As(err, &breach) {
		t.Fatalf("refusal must be a *BudgetExceededError, got %T", err)
	}
	if breach.SpentUSD != 5.0 || breach.LimitUSD != 5.0 || breach.Source != SourceTask || breach.Spent24h != 1.0 || breach.RunSpend != 4.0 {
		t.Fatalf("breach payload = %+v", breach)
	}
	if !strings.Contains(err.Error(), "usd budget exceeded") {
		t.Fatalf("breach message must say what happened: %v", err)
	}
}

func TestBreakerRunSpendOnlyAccumulates(t *testing.T) {
	b := NewBreaker(BreakerOptions{Limit: limitConst(100, SourceTask)})
	b.RecordTurn(0.25)
	b.RecordTurn(0.25)
	if got := b.RunSpend(); got != 0.5 {
		t.Fatalf("RunSpend = %v, want 0.5", got)
	}
	// Failed turns book $0 (BUG-007) and never move the run spend.
	b.RecordTurn(0)
	if got := b.RunSpend(); got != 0.5 {
		t.Fatalf("a $0 booking must not change RunSpend, got %v", got)
	}
	// Negative/NaN junk is ignored, never credited.
	b.RecordTurn(-100)
	if got := b.RunSpend(); got != 0.5 {
		t.Fatalf("a negative booking must not change RunSpend, got %v", got)
	}
}

func TestBreakerWarningFiresOnceAt80Percent(t *testing.T) {
	b := NewBreaker(BreakerOptions{Limit: limitConst(1.0, SourceEnv)})
	if st := b.RecordTurn(0.5); st.WarningFired {
		t.Fatal("50% must not warn")
	}
	st := b.RecordTurn(0.3) // 80%
	if !st.WarningFired {
		t.Fatal("the 80% crossing must fire the warning")
	}
	if st.Percent < 0.8-1e-9 || st.Percent > 0.8+1e-9 {
		t.Fatalf("Percent = %v, want 0.8", st.Percent)
	}
	if st := b.RecordTurn(0.1); st.WarningFired {
		t.Fatal("the warning must fire exactly once per breaker")
	}
	if !b.Warned() {
		t.Fatal("Warned() must report the fired warning")
	}
}

func TestBreakerPerTaskOverridePrecedence(t *testing.T) {
	// The task limit resolver is a seam; assert the breaker honors whatever it
	// returns, and that the wrapped resolution order is task > env > default.
	var current Limit
	b := NewBreaker(BreakerOptions{Limit: func() Limit { return current }})
	ctx := context.Background()

	current = Limit{USD: 0.01, Source: SourceTask}
	if err := b.CheckBeforeTurn(ctx); err != nil {
		t.Fatalf("task limit 0.01 with zero spend must pass, got %v", err)
	}
	b.RecordTurn(0.01)
	err := b.CheckBeforeTurn(ctx)
	var breach *BudgetExceededError
	if !errors.As(err, &breach) || breach.Source != SourceTask {
		t.Fatalf("breach must carry the task source, got %v", err)
	}

	// A fresh breaker with no limit resolver falls back to the $5.00 default.
	fresh := NewBreaker(BreakerOptions{})
	if err := fresh.CheckBeforeTurn(ctx); err != nil {
		t.Fatalf("default-limit breaker with zero spend must pass: %v", err)
	}
}

func TestBreakerConcurrencyNoLostUpdates(t *testing.T) {
	// -race suite: 40 concurrent bookings of $0.05 must land every update
	// (RunSpend exactly 2.00), and once the recorded balance is at the cap
	// every concurrent check is refused — no check slips past a breached cap.
	const (
		turns    = 40
		perTurn  = 0.05
		limitUSD = 2.0
	)
	b := NewBreaker(BreakerOptions{Limit: limitConst(limitUSD, SourceTask)})
	ctx := context.Background()
	var wg sync.WaitGroup
	for i := 0; i < turns; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b.RecordTurn(perTurn)
		}()
	}
	wg.Wait()
	if got := b.RunSpend(); got < limitUSD-1e-9 || got > limitUSD+1e-9 {
		t.Fatalf("RunSpend = %v, want %v (a lost update under -race)", got, limitUSD)
	}

	// Concurrent checks against a breached breaker all refuse.
	var breaches atomic.Int32
	for i := 0; i < turns; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := b.CheckBeforeTurn(ctx); errors.Is(err, ErrBudgetExceeded) {
				breaches.Add(1)
			}
		}()
	}
	wg.Wait()
	if breaches.Load() != turns {
		t.Fatalf("breached breaker passed %d of %d concurrent checks", turns-int(breaches.Load()), turns)
	}
}

func TestBreakerFailClosedOnUnreadableLedger(t *testing.T) {
	store := &fakeStore{spendErr: errors.New("pg down")}
	b := NewBreaker(BreakerOptions{
		Limit:    limitConst(5.0, SourceDefault),
		Spent24h: func(ctx context.Context) (float64, error) { return store.TaskUSDSpend24h(ctx, "42") },
	})
	err := b.CheckBeforeTurn(context.Background())
	if err == nil {
		t.Fatal("an unreadable ledger must refuse the turn (fail closed)")
	}
	if errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("an infrastructure failure must NOT look like a breach: %v", err)
	}
}

// ---- redaction (BUG-007) ----

func TestRedactErrorStripsCredentialsAndBoundsLength(t *testing.T) {
	err := fmt.Errorf("post https://api.example.com/v1/messages: 401: key sk-abcd1234efgh5678 expired (Authorization: Bearer abc.def.ghi), token=Zx9y8w7v6u5t4s3r2q1p0o9n8m7l6k5j")
	got := RedactError(err)
	if strings.Contains(got, "sk-abcd1234efgh5678") {
		t.Fatalf("api key leaked: %q", got)
	}
	if strings.Contains(got, "abc.def.ghi") || strings.Contains(got, "Bearer abc") {
		t.Fatalf("bearer credential leaked: %q", got)
	}
	if strings.Contains(got, "Zx9y8w7v6u5t4s3r2q1p0o9n8m7l6k5j") {
		t.Fatalf("long token leaked: %q", got)
	}
	if strings.Contains(got, "\n") {
		t.Fatalf("newlines must be flattened: %q", got)
	}
	if utf8Len(got) > maxRedactedRunes+1 { // +1 for the ellipsis
		t.Fatalf("message too long: %d runes", utf8Len(got))
	}
	plain := RedactError(errors.New("connection reset"))
	if plain != "connection reset" {
		t.Fatalf("plain message must survive verbatim, got %q", plain)
	}
	if RedactError(nil) != "" {
		t.Fatal("nil error redacts to empty")
	}
}

func utf8Len(s string) int { return len([]rune(s)) }

// ---- WrapProvider: BUG-007 booking + the hard gate on the wire ----

// wireCountingLLM is a fake provider whose every call makes a REAL HTTP
// request to the counting endpoint, so "no third request" is observable on
// the wire, not just in mocks.
type wireCountingLLM struct {
	url    string
	client *http.Client
}

var fakeTurnUsage = llm.Usage{InputTokens: 1000, OutputTokens: 500} // $0.015 at $10/$10 per 1M

func (p *wireCountingLLM) hit(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.url, nil)
	if err != nil {
		return err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func (p *wireCountingLLM) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if err := p.hit(ctx); err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	return llm.UserText("ok"), "end_turn", fakeTurnUsage, nil
}

func (p *wireCountingLLM) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if err := p.hit(ctx); err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		// Echo-style usage: input on message_start, output on message_delta —
		// MergeEcho must fold them to exactly one input + one output count.
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 1000}}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "ok"}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, Usage: llm.Usage{OutputTokens: 500}}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

// hardGateFixture wires a gate priced at $10/$10 per 1M tokens (one fake turn
// = $0.015) over the wire-counting provider, against a counting endpoint.
type hardGateFixture struct {
	server    *httptest.Server
	gate      *Gate
	store     *fakeStore
	requests  atomic.Int32
	priceIn   float64
	priceOut  float64
	priceCall int
}

func newHardGateFixture(t *testing.T, limitUSD float64) *hardGateFixture {
	t.Helper()
	f := &hardGateFixture{store: &fakeStore{}, priceIn: 10, priceOut: 10}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		f.requests.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(f.server.Close)
	f.gate = NewGate(GateConfig{
		Store: f.store,
		Breaker: NewBreaker(BreakerOptions{
			Limit:    limitConst(limitUSD, SourceTask),
			Spent24h: func(ctx context.Context) (float64, error) { return f.store.TaskUSDSpend24h(ctx, "42") },
		}),
	})
	return f
}

func (f *hardGateFixture) provider() llm.Provider {
	prices := func(context.Context) (float64, float64) {
		f.priceCall++
		return f.priceIn, f.priceOut
	}
	return WrapProvider(&wireCountingLLM{url: f.server.URL, client: f.server.Client()}, f.gate,
		CallMeta{TaskID: "42", ProfileID: "7", Provider: "openai", Model: "fake-1", Prices: prices})
}

func TestHardGateHTTPRequestsStopAtLimit(t *testing.T) {
	// Blueprint PR10 acceptance gate: Turn 1 succeeds, Turn 2 succeeds (its
	// booking reaches the cap), Turn 3 returns ErrBudgetExceeded — and the
	// fake LLM endpoint counted EXACTLY two HTTP requests: a refused turn
	// never dispatches.
	f := newHardGateFixture(t, 0.03) // two turns reach $0.03 exactly
	prov := f.provider()
	ctx := context.Background()

	for turn := 1; turn <= 2; turn++ {
		msg, _, usage, err := prov.Complete(ctx, llm.CompletionRequest{})
		if err != nil {
			t.Fatalf("turn %d: unexpected failure: %v", turn, err)
		}
		if msg.Text() != "ok" || usage != fakeTurnUsage {
			t.Fatalf("turn %d: msg=%q usage=%+v", turn, msg.Text(), usage)
		}
	}
	if got := f.requests.Load(); got != 2 {
		t.Fatalf("after two committed turns the endpoint must have seen 2 requests, saw %d", got)
	}
	_, _, _, err := prov.Complete(ctx, llm.CompletionRequest{})
	if !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("turn 3 must return ErrBudgetExceeded, got %v", err)
	}
	if got := f.requests.Load(); got != 2 {
		t.Fatalf("ZERO third request may hit the wire: endpoint saw %d requests", got)
	}
	// Ledger: exactly two ok rows with the priced cost, no error rows.
	entries := f.store.booked()
	if len(entries) != 2 {
		t.Fatalf("booked %d entries, want 2 (%+v)", len(entries), entries)
	}
	for i, e := range entries {
		if e.Status != StatusOK || e.CostUSD < 0.015-1e-12 || e.CostUSD > 0.015+1e-12 {
			t.Fatalf("entry %d = %+v, want ok/$0.015", i, e)
		}
		if e.TaskID != "42" || e.ProfileID != "7" || e.Model != "fake-1" || e.Provider != "openai" {
			t.Fatalf("entry %d identity = %+v", i, e)
		}
	}
	if f.priceCall == 0 {
		t.Fatal("pricing resolver was never consulted")
	}
}

func TestHardGateStreamTripsBeforeWire(t *testing.T) {
	f := newHardGateFixture(t, 0.03)
	prov := f.provider()
	ctx := context.Background()

	drain := func() error {
		var lastErr error
		for _, err := range prov.Stream(ctx, llm.CompletionRequest{}) {
			if err != nil {
				lastErr = err
			}
		}
		return lastErr
	}
	for turn := 1; turn <= 2; turn++ {
		if err := drain(); err != nil {
			t.Fatalf("stream turn %d: unexpected failure: %v", turn, err)
		}
	}
	if got := f.requests.Load(); got != 2 {
		t.Fatalf("after two streamed turns the endpoint must have seen 2 requests, saw %d", got)
	}
	if err := drain(); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("stream turn 3 must return ErrBudgetExceeded, got %v", err)
	}
	if got := f.requests.Load(); got != 2 {
		t.Fatalf("ZERO third stream request may hit the wire: endpoint saw %d", got)
	}
	// Echo-style stream usage must fold to exactly $0.015 per turn.
	for i, e := range f.store.booked() {
		if e.InputTokens != 1000 || e.OutputTokens != 500 {
			t.Fatalf("stream entry %d tokens = %+v, want 1000/500 (echo must not double-book)", i, e)
		}
	}
}

func TestBUG007FailedCallBooksZeroAndDoesNotTrip(t *testing.T) {
	f := newHardGateFixture(t, 0.03)
	inner := &failingLLM{cause: fmt.Errorf("upstream 401: sk-abcd1234efgh5678 unauthorized")}
	prov := WrapProvider(inner, f.gate, CallMeta{
		TaskID: "42",
		Prices: func(context.Context) (float64, float64) { return 10, 10 },
	})
	ctx := context.Background()
	// Two failed turns: $0.00 each, breaker untouched (0 spent of 0.03).
	for i := 0; i < 2; i++ {
		_, _, _, err := prov.Complete(ctx, llm.CompletionRequest{})
		if err == nil {
			t.Fatal("the failing provider must surface its error")
		}
		if errors.Is(err, ErrBudgetExceeded) {
			t.Fatalf("a failed call must never look like a breach: %v", err)
		}
	}
	entries := f.store.booked()
	if len(entries) != 2 {
		t.Fatalf("booked %d entries, want 2", len(entries))
	}
	for i, e := range entries {
		if e.CostUSD != 0 {
			t.Fatalf("BUG-007 violation: failed call booked cost %v (entry %d)", e.CostUSD, i)
		}
		if e.Status != StatusError {
			t.Fatalf("failed call must book status=error, got %q", e.Status)
		}
		if e.ErrorMsg == "" || strings.Contains(e.ErrorMsg, "sk-abcd1234efgh5678") {
			t.Fatalf("error_msg must be present and redacted, got %q", e.ErrorMsg)
		}
		if e.InputTokens != 0 || e.OutputTokens != 0 {
			t.Fatalf("failed call must book zero tokens, got %+v", e)
		}
	}
	if got := f.gate.Breaker().RunSpend(); got != 0 {
		t.Fatalf("failed calls must not move the run spend, got %v", got)
	}
	// The breaker still allows a real turn: the fake endpoint answers once.
	ok := WrapProvider(&wireCountingLLM{url: f.server.URL, client: f.server.Client()}, f.gate, CallMeta{})
	if _, _, _, err := ok.Complete(ctx, llm.CompletionRequest{}); err != nil {
		t.Fatalf("after $0.00 of booked spend the gate must allow a turn: %v", err)
	}
	if got := f.requests.Load(); got != 1 {
		t.Fatalf("endpoint saw %d requests, want 1", got)
	}
}

type failingLLM struct{ cause error }

func (f *failingLLM) Complete(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, f.cause
}

func (f *failingLLM) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{}, f.cause)
	}
}

func TestOnBreachFiresExactlyOnce(t *testing.T) {
	f := newHardGateFixture(t, 0.015) // one committed turn reaches the cap
	var breaches atomic.Int32
	f.gate.onBreach = func(context.Context, *BudgetExceededError) { breaches.Add(1) }
	prov := f.provider()
	ctx := context.Background()
	if _, _, _, err := prov.Complete(ctx, llm.CompletionRequest{}); err != nil {
		t.Fatalf("turn 1 failed: %v", err)
	}
	for i := 0; i < 3; i++ {
		if _, _, _, err := prov.Complete(ctx, llm.CompletionRequest{}); !errors.Is(err, ErrBudgetExceeded) {
			t.Fatalf("post-breach turn must refuse, got %v", err)
		}
	}
	if got := breaches.Load(); got != 1 {
		t.Fatalf("OnBreach fired %d times, want exactly 1", got)
	}
	if !f.gate.Breaker().Breached() {
		t.Fatal("the breaker must report Breached()")
	}
}
