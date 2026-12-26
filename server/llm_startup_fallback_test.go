package server

// llm_startup_fallback_test.go — regression tests for the live-target Bug 2:
// with NVIDIA NIM configured as the active DB profile, an active-profile load
// that returned ok=false (conflating "no active profile" with "the active
// profile failed to load") silently let the ARTEX_LLM_* environment config —
// an unallowlisted host.docker.internal:11434 Ollama default — become the
// global provider. Task turn-1 execution (planner/worker runtimes) and goal
// decomposition (the "goals" runtime) both posted to it and were refused per
// request with "endpoint URL host is not allowed".
//
// The fix: startup env fallback is legitimate ONLY when the DB has no active
// profile at all; a present-but-unusable active profile fails fast with a
// clear provider-configuration error, so every task role either inherits the
// active configured provider or no provider at all.

import (
	"context"
	"errors"
	"testing"

	"github.com/Rhodawk-AI/platform/agent"
	"github.com/Rhodawk-AI/platform/db"
)

// startupLLMUseEnv encodes the startup fallback decision as a pure function:
// the environment config may only serve when the DB has NO active profile
// (loadErr == nil and !loaded). A present-but-unusable active profile
// (loadErr != nil) refuses the fallback — fail fast, never silently run on a
// different provider.
func startupLLMUseEnv(loaded bool, loadErr error) (allowed bool, refuse error) {
	if loaded {
		return false, nil
	}
	if loadErr != nil {
		return false, loadErr
	}
	return true, nil
}

func TestStartupLLMUseEnvDecision(t *testing.T) {
	cases := []struct {
		name       string
		loaded     bool
		loadErr    error
		wantEnv    bool
		wantRefuse bool
	}{
		{"db active profile wins", true, nil, false, false},
		{"no active profile: env fallback is the documented precedence", false, nil, true, false},
		{"active profile exists but unusable: fail fast, refuse env", false, errors.New("no API key"), false, true},
		{"db read failed: fail fast, refuse env", false, errors.New("connection refused"), false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			allowed, refuse := startupLLMUseEnv(tc.loaded, tc.loadErr)
			if allowed != tc.wantEnv {
				t.Fatalf("allowed=%v, want %v", allowed, tc.wantEnv)
			}
			if (refuse != nil) != tc.wantRefuse {
				t.Fatalf("refuse=%v, wantRefuse=%v", refuse, tc.wantRefuse)
			}
		})
	}
}

// TestStartupRefusesEnvFallbackWhileActiveProfileUnusable drives the real
// startup wiring (New) against a database whose active profile exists but has
// no API key, while the environment advertises the blocked Ollama default
// (the live target's ARTEX_LLM_PROVIDER/ARTEX_LLM_BASE_URL pair). The engine
// must stay idle (fail fast) — before the fix, New() silently started on the
// env provider and every task role inherited it.
func TestStartupRefusesEnvFallbackWhileActiveProfileUnusable(t *testing.T) {
	// The environment still offers an env config, like the live target.
	t.Setenv("ARTEX_LLM_PROVIDER", "ollama")
	t.Setenv("ARTEX_LLM_BASE_URL", "http://host.docker.internal:11434")

	s, m := newStartupFixture(t, func(m *Manager) error {
		id, err := m.pg.SaveProfile(&db.LLMProfile{
			Name:    "startup-fallback-unusable",
			Format:  "openai",
			Model:   "test-model",
			BaseURL: "https://integrate.api.nvidia.com/v1",
			APIKey:  "", // unusable: the key-requiring format has no key
		})
		if err != nil {
			return err
		}
		return m.pg.SetActiveProfile(id)
	})
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE name='startup-fallback-unusable'`) })

	_, ok, loadErr := s.loadLLMConfig()
	if ok || loadErr == nil {
		t.Fatalf("an existing-but-unusable active profile must fail fast, got ok=%v err=%v", ok, loadErr)
	}
	// The startup decision must refuse the env fallback for this state.
	if allowed, refuse := startupLLMUseEnv(ok, loadErr); allowed || refuse == nil {
		t.Fatalf("env fallback must be refused while the active profile is unusable (allowed=%v refuse=%v)", allowed, refuse)
	}
	s.cfgMu.Lock()
	on := s.llmOn
	s.cfgMu.Unlock()
	if on {
		t.Fatal("an unusable active profile must leave the engine idle instead of silently starting on the env provider")
	}
}

// TestStartupEnvFallbackOnlyWithoutActiveProfile proves the documented
// precedence is preserved: with NO active profile in the DB and env vars set,
// the engine still starts on the environment provider.
func TestStartupEnvFallbackOnlyWithoutActiveProfile(t *testing.T) {
	t.Setenv("ARTEX_LLM_PROVIDER", "ollama")
	t.Setenv("ARTEX_LLM_BASE_URL", "") // empty base URL = built-in local default

	s, _ := newStartupFixture(t, nil)

	_, ok, loadErr := s.loadLLMConfig()
	if ok || loadErr != nil {
		t.Fatalf("no active profile must yield ok=false err=nil, got ok=%v err=%v", ok, loadErr)
	}
	envCfg, envOK := agent.FromEnv()
	if !envOK {
		t.Fatal("an ollama env config must resolve")
	}
	if envCfg.BaseURL != agent.DefaultOllamaBaseURL {
		t.Fatalf("empty env base URL must normalize to the local default, got %q", envCfg.BaseURL)
	}
	if allowed, _ := startupLLMUseEnv(ok, loadErr); !allowed {
		t.Fatal("the env fallback must be allowed when no active profile exists")
	}
	s.cfgMu.Lock()
	on := s.llmOn
	base := s.llmCfg.BaseURL
	s.cfgMu.Unlock()
	if !on {
		t.Fatal("with no active profile and a usable env config the engine must be configured (llmOn)")
	}
	if base != agent.DefaultOllamaBaseURL {
		t.Fatalf("engine must run on the env-configured local Ollama default, got %q", base)
	}
}

// TestTaskRolesInheritActiveProviderNotEnvFallback covers provider resolution
// across the task-execution roles (worker) and goal decomposition (goals):
// with a usable active profile installed as the global provider and no task
// chain or agent bindings, both role runtimes must resolve that SAME active
// profile. When nothing is configured, both must fail with a clear
// provider-configuration error (wrapped ErrGoalDecompositionNoProvider) —
// never an env-Ollama default.
func TestTaskRolesInheritActiveProviderNotEnvFallback(t *testing.T) {
	s, m := newStartupFixture(t, nil)

	// No agent bindings for the two roles under test: resolution must flow
	// binding → task chain (empty) → global.
	for _, key := range []string{"worker", "goals"} {
		if _, err := m.pg.Exec(`UPDATE agents SET llm_profile_id = NULL WHERE key=$1`, key); err != nil {
			t.Fatalf("clear %s binding: %v", key, err)
		}
	}

	task, err := m.CreateTaskWithOptions("provider-resolution-fixture", "goal", db.TaskCreateOptions{})
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	ctx := context.Background()
	// Case 1: nothing configured (llmOn=false) — both roles fail fast with
	// the clear provider-configuration error instead of an env default.
	for _, key := range []string{"worker", "goals"} {
		r := &taskLLMRuntime{s: s, taskID: task.ID, agentKey: key}
		_, err := r.currentFor(ctx)
		if err == nil {
			t.Fatalf("%s role must not resolve a provider while nothing is configured", key)
		}
		if !errors.Is(err, agent.ErrGoalDecompositionNoProvider) {
			t.Fatalf("%s role error must wrap ErrGoalDecompositionNoProvider, got: %v", key, err)
		}
	}

	// Case 2: a usable active profile applied as the global provider — both
	// roles inherit exactly that profile.
	id, err := m.pg.SaveProfile(&db.LLMProfile{
		Name:    "startup-fallback-active",
		Format:  "openai",
		Model:   "test-model",
		BaseURL: "https://integrate.api.nvidia.com/v1",
		APIKey:  "test-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })
	if err := m.pg.SetActiveProfile(id); err != nil {
		t.Fatal(err)
	}
	cfg, ok, loadErr := s.loadLLMConfig()
	if !ok || loadErr != nil {
		t.Fatalf("load usable active profile: ok=%v err=%v", ok, loadErr)
	}
	if err := s.applyLLM(cfg); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"worker", "goals"} {
		r := &taskLLMRuntime{s: s, taskID: task.ID, agentKey: key}
		sel, err := r.currentFor(ctx)
		if err != nil {
			t.Fatalf("%s role must inherit the active provider, got: %v", key, err)
		}
		if sel.provider == nil {
			t.Fatalf("%s role resolved a nil provider", key)
		}
		if sel.healthProfileID != id {
			t.Fatalf("%s role resolved profile %d, want the active profile %d", key, sel.healthProfileID, id)
		}
	}
}

// newStartupFixture builds a Server wired against the package test database,
// with llm_profiles wiped for the duration so the startup precedence tests see
// a controlled state (the package's other LLM fixtures create and delete their
// own rows). seed, when non-nil, runs after the wipe and before New — it
// installs the profile state the scenario needs. Teardown is registered via
// t.Cleanup so any row cleanups a test registers afterwards run BEFORE the
// database closes. Skips when no PostgreSQL is configured.
func newStartupFixture(t *testing.T, seed func(m *Manager) error) (*Server, *Manager) {
	t.Helper()
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	if _, err := m.pg.Exec(`DELETE FROM llm_profiles`); err != nil {
		t.Fatal(err)
	}
	if seed != nil {
		if err := seed(m); err != nil {
			t.Fatal(err)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // New's background loops stop immediately; the wiring still runs
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir(), func(s *Server) { s.modelLookupIP = publicLookup })
	t.Cleanup(func() {
		cancel()
		_ = m.Close()
	})
	return s, m
}
