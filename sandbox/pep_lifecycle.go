package sandbox

// pep_lifecycle.go — the RhodawkAI 3-plane PEP container lifecycle (S1,
// per-task Plane 1/2/3 containment), relocated out of docker.go so upstream
// BaaRai/ARTEX merges touch sandbox/docker.go only through the small hook
// call sites left there. Pure relocation: every function here is moved
// verbatim; behavior, fail-closed semantics and all pep_*_test.go suites
// are unchanged.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// PEPEnabled reports whether this backend provisions the per-task 3-plane PEP
// for every task (ARTEX_PEP_IMAGE set, PR3). The panel reads it from the
// runner health so panel-side tool egress fails closed while a task has no
// bound PEP-chaining endpoint (PEP_REQUIRED_UNAVAILABLE).
func (b *DockerBackend) PEPEnabled() bool { return b.cfg.PEPImage != "" }

// WorkerCount returns the number of tracked task workers.
func (b *DockerBackend) WorkerCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.tasks)
}

// PEPAllowPrivateCIDRs returns the operator's validated RFC1918/ULA target
// opt-in (empty = default-off posture) for /v1/health and the PEP env.
func (b *DockerBackend) PEPAllowPrivateCIDRs() []string {
	return b.cfg.PEPAllowPrivateCIDRs
}

// writePerTaskResolverFile writes one task's resolver file under
// _resolver/<task>/resolv.conf — used by per-task PEP mode, where a task's
// egress proxy (and worker) pins its DNS to that task's PEP instead of the
// shared ARTEX_TASK_DNS file. Same discipline as writeTaskResolverFile: all
// writes and renames anchored on os.Root directory descriptors, the target
// never opened by name for writing, a link at AuditRoot, _resolver or the
// task directory refused, and the task id validated before it becomes a path
// element.
func (b *DockerBackend) writePerTaskResolverFile(taskID string, servers []string) error {
	if !isValidTaskID(taskID) {
		return fmt.Errorf("per-task resolver file: invalid task id %q", taskID)
	}
	if fi, err := os.Lstat(b.cfg.AuditRoot); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return fmt.Errorf("%s is not a directory", b.cfg.AuditRoot)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(b.cfg.AuditRoot, 0o755); err != nil {
		return err
	}
	if fi, err := os.Lstat(b.cfg.AuditRoot); err != nil {
		return err
	} else if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", b.cfg.AuditRoot)
	}
	auditRoot, err := os.OpenRoot(b.cfg.AuditRoot)
	if err != nil {
		return err
	}
	defer auditRoot.Close()
	if err := auditRoot.Mkdir(resolverDirName, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	fi, err := auditRoot.Lstat(resolverDirName)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", filepath.Join(b.cfg.AuditRoot, resolverDirName))
	}
	dirRoot, err := auditRoot.OpenRoot(resolverDirName)
	if err != nil {
		return err
	}
	defer dirRoot.Close()
	if err := dirRoot.Mkdir(taskID, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	fi, err = dirRoot.Lstat(taskID)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", filepath.Join(b.cfg.AuditRoot, resolverDirName, taskID))
	}
	taskRoot, err := dirRoot.OpenRoot(taskID)
	if err != nil {
		return err
	}
	defer taskRoot.Close()
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	tmpName := ".resolv-" + hex.EncodeToString(nonce[:])
	tmp, err := taskRoot.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	_, err = tmp.Write(taskResolverFile(servers))
	if err == nil {
		err = tmp.Chmod(0o644)
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = taskRoot.Rename(tmpName, resolverFileName)
	}
	if err != nil {
		_ = taskRoot.Remove(tmpName)
	}
	return err
}

func (b *DockerBackend) localPEPDir(taskID string) string {
	return filepath.Join(b.cfg.AuditRoot, pepDirName, taskID)
}

func (b *DockerBackend) hostPEPDir(ctx context.Context, taskID string) string {
	return filepath.Join(b.resolveHostAuditRoot(ctx), pepDirName, taskID)
}

// stageTaskPEPManifest compiles the task's scope into a sealed
// CompiledScopeManifest (schema 1.0, canonical SHA-256 self-hash — see
// pep_manifest.go) and stages it at <audit-root>/_pep/<task>/compiled_scope.json
// with mode 0644 so the PEP container (uid 10003) can read it read-only.
//
// PR9: when a sealed compiled manifest is supplied (the task is bound to a
// scope_manifests row), it is used instead of a local recompile:
//
//  1. the sealed bytes are re-verified against SealedScopeManifest.SHA256
//     (VerifyManifestBytes) BEFORE anything is staged — any mismatch fails
//     closed and the worker/PEP never start;
//  2. with no extra overlay exclusions, the verified bytes are staged
//     verbatim (0644), so the staged manifest_sha256 is the bound hash
//     identically;
//  3. with overlay exclusions (deny rules) beyond the compiled manifest's
//     own, they are merged denylist-wins into a deterministically re-sealed
//     canonical manifest (SealCompiledManifestForTask — every other field
//     preserved) and the re-sealed bytes are staged and verified;
//  4. the bound hash + staged hash join the reuse fingerprint, so rebinding
//     the task to a different manifest (or changing the overlay) regenerates
//     — and the caller's scope fingerprint recreates pep + egress together.
//
// sealed == nil keeps the PR3 behavior byte-for-byte.
//
// Reuse: while the scope fingerprint is unchanged, the staged manifest and its
// generated_at are reused, so manifest_sha256 stays stable and the fingerprint
// comparison in ensureTaskStateCapture does not recreate pep + proxy on every
// exec. Generation or verification failure returns an error: callers refuse to
// start the worker (fail closed).
func (b *DockerBackend) stageTaskPEPManifest(taskID string, scopeDomains, scopeCIDRs []string, deny []DenyRule, sealed *SealedScopeManifest) (string, error) {
	dir := b.localPEPDir(taskID)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("create pep staging dir %s: %w", dir, err)
	}
	manifestPath := filepath.Join(dir, PEPManifestFile)
	fpPath := filepath.Join(dir, pepFingerprintTag)
	if sealed == nil {
		return b.stageTaskPEPManifestLegacy(taskID, manifestPath, fpPath, scopeDomains, scopeCIDRs, deny)
	}
	return b.stageTaskPEPManifestSealed(manifestPath, fpPath, scopeDomains, scopeCIDRs, deny, sealed)
}

// stageTaskPEPManifestLegacy is the PR3 path: compile from the scope lists.
func (b *DockerBackend) stageTaskPEPManifestLegacy(taskID, manifestPath, fpPath string, scopeDomains, scopeCIDRs []string, deny []DenyRule) (string, error) {
	// scopeFingerprint is length-prefixed and canonical; the manifest tag
	// version-appends so a future format change regenerates, never reuses.
	fp := scopeFingerprint(scopeDomains, scopeCIDRs, deny) + "|manifest=v1"
	if cur, rerr := os.ReadFile(fpPath); rerr == nil && string(cur) == fp {
		if sha, verr := VerifyManifestFile(manifestPath); verr == nil {
			return sha, nil
		}
		// Missing or tampered staging: fall through and regenerate.
	}
	m, err := BuildCompiledScopeManifest(ScopeManifestInput{
		Handle:       taskID,
		Sources:      []string{pepManifestSource},
		ScopeDomains: scopeDomains,
		DenyRules:    deny,
	})
	if err != nil {
		return "", fmt.Errorf("build pep manifest: %w", err)
	}
	if err := WriteManifestFile(manifestPath, m); err != nil {
		return "", fmt.Errorf("stage pep manifest %s: %w", manifestPath, err)
	}
	sha, err := VerifyManifestFile(manifestPath)
	if err != nil {
		return "", fmt.Errorf("verify staged pep manifest (fail closed): %w", err)
	}
	if sha != m.ManifestSHA256 {
		return "", fmt.Errorf("staged pep manifest hash %s does not match the built hash %s", sha[:16], m.ManifestSHA256[:16])
	}
	if err := os.WriteFile(fpPath, []byte(fp), 0o644); err != nil {
		return "", fmt.Errorf("record pep manifest fingerprint: %w", err)
	}
	return sha, nil
}

// stageTaskPEPManifestSealed is the PR9 bound-manifest path: verify the sealed
// bytes, merge overlay deny rules denylist-wins when they add anything, stage
// verbatim or re-sealed, and verify the staged artifact again.
func (b *DockerBackend) stageTaskPEPManifestSealed(manifestPath, fpPath string, scopeDomains, scopeCIDRs []string, deny []DenyRule, sealed *SealedScopeManifest) (string, error) {
	// 1. Fail closed BEFORE staging: the sealed bytes must hash exactly to
	// the SHA-256 the scope_manifests row recorded. VerifyManifestBytes
	// re-derives the embedded manifest_sha256 from the content (the same
	// derivation Python's load(require_valid_hash=True) does) and it must
	// agree with the expected hash, case-insensitively.
	boundSHA, err := VerifyManifestBytes(sealed.Bytes)
	if err != nil {
		return "", fmt.Errorf("sealed scope manifest failed verification (fail closed, refusing to start the worker): %w", err)
	}
	if !strings.EqualFold(boundSHA, sealed.SHA256) {
		return "", fmt.Errorf("sealed scope manifest hash %s does not match the bound hash %s (fail closed, refusing to start the worker)", boundSHA[:16], sealed.SHA256[:16])
	}
	// 2./3. Overlay merge — denylist wins; nothing added → stage verbatim.
	stagedBytes := sealed.Bytes
	stagedSHA := boundSHA
	if merged, changed, merr := SealCompiledManifestForTask(sealed.Bytes, deny); merr != nil {
		return "", fmt.Errorf("sealed scope manifest overlay merge (fail closed): %w", merr)
	} else if changed {
		raw, rerr := merged.MarshalCompact()
		if rerr != nil {
			return "", fmt.Errorf("marshal re-sealed pep manifest: %w", rerr)
		}
		stagedBytes, stagedSHA = raw, merged.ManifestSHA256
	}
	// 4. Reuse fingerprint includes BOTH hashes: rebinding the task (new
	// bound manifest) or changing the overlay changes it, so the staging
	// is regenerated and the caller recreates pep + egress together.
	fp := scopeFingerprint(scopeDomains, scopeCIDRs, deny) + "|manifest=v1|bound=" + boundSHA + "|staged=" + stagedSHA
	if cur, rerr := os.ReadFile(fpPath); rerr == nil && string(cur) == fp {
		if sha, verr := VerifyManifestFile(manifestPath); verr == nil && sha == stagedSHA {
			return sha, nil
		}
		// Missing or tampered staging: fall through and restage.
	}
	// Stage the verified bytes: 0644 file (PEP reads it read-only as uid
	// 10003) inside the 0700-controlled per-task PEP dir.
	tmp := manifestPath + ".tmp"
	if err := os.WriteFile(tmp, stagedBytes, 0o644); err != nil {
		return "", fmt.Errorf("stage pep manifest %s: %w", manifestPath, err)
	}
	if err := os.Chmod(tmp, 0o644); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("stage pep manifest %s: %w", manifestPath, err)
	}
	if err := os.Rename(tmp, manifestPath); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("stage pep manifest %s: %w", manifestPath, err)
	}
	sha, err := VerifyManifestFile(manifestPath)
	if err != nil {
		return "", fmt.Errorf("verify staged pep manifest (fail closed): %w", err)
	}
	if sha != stagedSHA {
		return "", fmt.Errorf("staged pep manifest hash %s does not match the sealed hash %s", sha[:16], stagedSHA[:16])
	}
	if err := os.WriteFile(fpPath, []byte(fp), 0o644); err != nil {
		return "", fmt.Errorf("record pep manifest fingerprint: %w", err)
	}
	return sha, nil
}

// pepEnv builds the artex-pep-<task> environment: the compose-equivalent
// base, the runner's runtime never_cidrs (ALWAYS forwarded, even empty — the
// PEP merges them into its excluded_cidrs unconditionally, so Docker
// gateways, control-plane subnets and the host stay blocked without a single
// hardcoded address), and the operator's private-target opt-in ONLY when
// configured (PR22: default-off, RFC1918/ULA-bounded, never agent-visible).
func pepEnv(b *DockerBackend, never string) []string {
	env := []string{
		"RHODAWK_SCOPE_MANIFEST=/etc/rhodawk/compiled_scope.json",
		"RHODAWK_PROXY_AUDIT_LOG=" + PEPAuditDir + "/audit_chain.jsonl",
		"RHODAWK_PROXY_CA_DIR=" + PEPCAKeyDir,
		"RHODAWK_PROXY_CA_PUB_DIR=" + PEPCAPubDir,
		// PR5: relax the ledger's READ side only — audit dir 0755 and
		// ledger 0644 so the artex API server (egress-audit mounted
		// read-only) can verify the hash chain. Writes stay exclusive to
		// 10003:10003 (no non-owner write bit on the dir), and the
		// private CA keeps its strict 0700.
		"RHODAWK_PROXY_AUDIT_DIR_MODE=0755",
		"RHODAWK_PROXY_AUDIT_FILE_MODE=0644",
	}
	env = append(env, EnvPEPNeverCIDRs+"="+never)
	if len(b.cfg.PEPAllowPrivateCIDRs) > 0 {
		env = append(env, EnvPEPAllowPrivateCIDRs+"="+
			strings.Join(b.cfg.PEPAllowPrivateCIDRs, ","))
	}
	return env
}

// ensureTaskPEP provisions artex-pep-<task> and waits for its strict 3-plane
// healthcheck. Caller holds tc.cleanupMu and has already staged the manifest.
//
// The container is dual-homed: NetworkMode is the task network (created with
// it, so the worker and the egress proxy reach its planes by task-network IP)
// and egress-net is connected next, where the PEP dials scoped targets. The
// image's file capability covers the :53 bind — no CapDrop, no
// no-new-privileges here (either would strip cap_net_bind_service and Plane 2
// would never come up); the container runs as the non-root 10003:10003 image
// user with restart "no", exactly like the compose service.
//
// Fail closed: every failure removes the container and returns an error, and
// the caller refuses to create the egress proxy or the worker.
func (b *DockerBackend) ensureTaskPEP(ctx context.Context, tc *taskContainers, netName, never string) (string, error) {
	taskID := tc.taskID
	pepName := PEPName(taskID)
	// The old PEP goes first: it must not outlive a failed replacement, and
	// the name must be free for the recreate (createContainer reclaims only
	// runner-owned holders; removing up front keeps that path quiet).
	if err := b.removeContainer(ctx, pepName); err != nil {
		log.Printf("[runner] remove stale pep %s before create: %v", pepName, err)
	}
	tc.pepID, tc.pepAddr = "", ""

	// Runner-local state dirs. The PEP user (10003:10003) owns them; the
	// chown is best-effort exactly like the workspace/audit chowns above —
	// the compose runner holds the CHOWN capability, and a root-less runner
	// that cannot chown fails loudly later anyway: the entrypoint's write
	// probe refuses to start and the 3-plane healthcheck never passes (fail
	// closed in waitPEPHealthy, never with a half-owned PEP). Created under
	// localPEPDir — the same runner-local root stageTaskPEPManifest writes
	// the manifest into and teardown cleans — because on a containerized
	// runner only that path is a real, shared volume; hostPEPDir is the
	// Docker-host view, used exclusively in HostConfig.Binds below.
	//
	// ca-priv stays strictly 0700: nothing but the PEP may ever read the
	// private CA key. audit is 0755 (PR5): non-owners get read+execute but
	// no directory write bit, so only the PEP can create/append files, while
	// the artex API server — which mounts the shared egress-audit volume
	// read-only — can read audit_chain.jsonl for GET
	// /api/audit/{task}/verify. The PEP normalizes the ledger file itself to
	// 0644 via RHODAWK_PROXY_AUDIT_FILE_MODE below (audit.py's writer
	// default is 0600; the env knobs only ever relax the read side).
	pepLocal := b.localPEPDir(taskID)
	pepHost := b.hostPEPDir(ctx, taskID)
	// Creates ca-priv/ca-pub/audit with their strict modes. Idempotent on
	// resume/re-entry: chmodPEPDir refuses symlinked state dirs outright,
	// skips directories that already carry containment-conforming modes
	// (exactly the required mode, or a strict subset of it for the private
	// 0700 dir — they are owned by 10003:10003 by then and the runner holds
	// no CAP_FOWNER), and fails closed with a mode/owner-uid diagnostic when a
	// genuinely non-conforming dir cannot be repaired. repairPEPDirContents
	// never re-chowns files the PEP already owns and skips unlistable
	// PEP-owned dirs (a 0700 ca-priv cannot be listed by a cap_drop: ALL
	// runner), and on initial creation each chmod still runs BEFORE the chown
	// hands the directory to the PEP user.
	if err := ensurePEPStateDirs(pepLocal); err != nil {
		return "", err
	}

	spec := map[string]any{
		"Image": b.cfg.PEPImage,
		"User":  fmt.Sprintf("%d:%d", PEPUID, PEPGID),
		"Env":   pepEnv(b, never),
		"Labels": map[string]string{
			LabelTask:      taskID,
			LabelComponent: ComponentPEP,
			LabelManagedBy: ManagedByRunner,
		},
		"HostConfig": map[string]any{
			// restart "no": a dead PEP must be re-provisioned from the staged
			// manifest by the runner, never silently resurrected with a stale
			// address baked into the egress proxy's ARTEX_UPSTREAM_PROXY.
			"RestartPolicy": map[string]any{"Name": "no"},
			"NetworkMode":   netName,
			"Binds": []string{
				filepath.Join(pepHost, PEPManifestFile) + ":/etc/rhodawk/compiled_scope.json:ro",
				filepath.Join(pepHost, "ca-priv") + ":" + PEPCAKeyDir + ":rw",
				filepath.Join(pepHost, "ca-pub") + ":" + PEPCAPubDir + ":rw",
				filepath.Join(pepHost, "audit") + ":" + PEPAuditDir + ":rw",
			},
		},
		// The exact 3-plane healthcheck of the compose services (planes accept
		// TCP, public CA exported as PEM, ledger flushed its BOOT entry).
		"Healthcheck": map[string]any{
			"Test":        []string{"CMD-SHELL", "python3 -c \"import socket; [socket.create_connection(('127.0.0.1', p), 3).close() for p in (8080, 53, 1080)]\" && grep -q 'BEGIN CERTIFICATE' /etc/rhodawk/ca-pub/mitmproxy-ca-cert.pem && [ -s /var/log/rhodawk-proxy/audit_chain.jsonl ]"},
			"Interval":    int64(5 * time.Second),
			"Timeout":     int64(5 * time.Second),
			"Retries":     12,
			"StartPeriod": int64(15 * time.Second),
		},
	}
	pid, err := b.createContainer(ctx, pepName, spec)
	if err != nil {
		return "", fmt.Errorf("create pep %s: %w", pepName, err)
	}
	if err := b.connectNetwork(ctx, b.cfg.EgressNet, pid); err != nil {
		b.removeContainer(ctx, pid)
		return "", fmt.Errorf("connect pep %s to %s: %w", pepName, b.cfg.EgressNet, err)
	}
	if err := b.startContainer(ctx, pid); err != nil {
		b.removeContainer(ctx, pid)
		return "", err
	}
	tc.pepID = pid
	if err := b.waitPEPHealthy(ctx, pepName); err != nil {
		b.removeContainer(ctx, pid)
		tc.pepID = ""
		return "", err
	}
	addr, _ := b.containerAddr(ctx, pid, netName)
	if addr == "" {
		b.removeContainer(ctx, pid)
		tc.pepID = ""
		return "", fmt.Errorf("pep %s has no address on %s (fail closed)", pepName, netName)
	}
	tc.pepAddr = addr
	return addr, nil
}

// waitPEPHealthy polls the 3-plane healthcheck until healthy, failing closed
// on an exited container (the supervisor verifies the sealed manifest BEFORE
// binding any socket and exits 3 on a missing/tampered one) or on timeout.
// The failure verdict carries the Docker healthcheck's own evidence — the
// last probe's exit code and output — so an operator sees WHY the 3-plane
// check never passed (Plane 2 :53 refused, CA not exported, ledger missing…)
// instead of a bare "wait expired". A container Docker already marked
// unhealthy keeps being polled to the same cap: a slow PEP can still flip
// back to healthy, so the wait itself never fails earlier than the cap.
//
// The caller's context (parentCtx) is kept separate from the wait's own
// deadline (waitCtx): when the loop exits, the parent verdict is checked
// FIRST, so a caller deadline shorter than PEPTLSHealthTimeout (e.g. a 20s
// HTTP/exec budget) is reported as the caller deadline plus the real elapsed
// time, never misreported as the full "not healthy after 1m30s" cap.
func (b *DockerBackend) waitPEPHealthy(ctx context.Context, pepName string) error {
	parentCtx := ctx
	waitCtx, cancel := context.WithTimeout(parentCtx, PEPTLSHealthTimeout)
	defer cancel()
	start := time.Now()
	path := "/containers/" + url.PathEscape(pepName) + "/json"
	lastProbe := ""
	for {
		resp, err := b.dockerDo(waitCtx, http.MethodGet, path, nil)
		if err != nil {
			if waitCtx.Err() != nil {
				// The wait expired or the caller gave up: verdict below.
				break
			}
			return fmt.Errorf("inspect pep %s health: %w", pepName, err)
		}
		var info struct {
			State struct {
				Status string `json:"Status"`
				Health struct {
					Status string `json:"Status"`
					Log    []struct {
						ExitCode int    `json:"ExitCode"`
						Output   string `json:"Output"`
					} `json:"Log"`
				} `json:"Health"`
			} `json:"State"`
		}
		decErr := json.NewDecoder(resp.Body).Decode(&info)
		resp.Body.Close()
		if decErr != nil {
			return fmt.Errorf("decode pep %s health: %w", pepName, decErr)
		}
		if info.State.Health.Status == "healthy" {
			return nil
		}
		if n := len(info.State.Health.Log); n > 0 {
			last := info.State.Health.Log[n-1]
			lastProbe = fmt.Sprintf("last healthcheck probe exit=%d output=%q", last.ExitCode, last.Output)
		}
		if info.State.Status == "exited" || info.State.Status == "dead" {
			return fmt.Errorf("pep %s exited before its 3-plane healthcheck passed (fail closed: an unreadable or tampered manifest exits 3); inspect its logs", pepName)
		}
		select {
		case <-waitCtx.Done():
		case <-time.After(500 * time.Millisecond):
		}
	}
	// The PARENT verdict comes first — it covers both a caller cancellation
	// and a caller deadline shorter than the wait cap (context.WithTimeout
	// propagates the parent's DeadlineExceeded into waitCtx too, so checking
	// waitCtx alone could not tell the two apart). A 20s caller deadline must
	// surface as a 20s caller deadline, never as "not healthy after 1m30s".
	if err := parentCtx.Err(); err != nil {
		if lastProbe != "" {
			return fmt.Errorf("pep %s health wait interrupted after %s (fail closed: caller context %v; %s)", pepName, time.Since(start).Round(time.Millisecond), err, lastProbe)
		}
		return fmt.Errorf("pep %s health wait interrupted after %s (fail closed: caller context %v)", pepName, time.Since(start).Round(time.Millisecond), err)
	}
	if lastProbe != "" {
		return fmt.Errorf("pep %s not healthy after %s (fail closed: %s)", pepName, PEPTLSHealthTimeout, lastProbe)
	}
	return fmt.Errorf("pep %s not healthy after %s (fail closed)", pepName, PEPTLSHealthTimeout)
}

// pepAlive reports whether the tracked PEP is running and still on the
// address the egress proxy's ARTEX_UPSTREAM_PROXY was built with. Caller
// holds tc.cleanupMu.
func (b *DockerBackend) pepAlive(ctx context.Context, tc *taskContainers, netName string) bool {
	if tc.pepID == "" {
		return false
	}
	if _, err := b.startContainerStatus(ctx, tc.pepID); err != nil {
		b.removeContainer(ctx, tc.pepID)
		tc.pepID, tc.pepAddr = "", ""
		return false
	}
	addr, _ := b.containerAddr(ctx, tc.pepID, netName)
	if addr == "" || addr != tc.pepAddr {
		return false
	}
	return true
}

// sealedManifestFromRequest extracts the PR9 binding from an ExecRequest.
// Both fields are validated together; nil keeps the legacy PR3 path.
func sealedManifestFromRequest(req *ExecRequest) *SealedScopeManifest {
	if req == nil {
		return nil
	}
	return sealedScopeManifest(req.ScopeManifestBytes, req.ScopeManifestSHA256)
}

// sealedScopeManifest builds the binding when both halves are present.
func sealedScopeManifest(raw []byte, sha string) *SealedScopeManifest {
	if len(raw) == 0 || sha == "" {
		return nil
	}
	return &SealedScopeManifest{Bytes: raw, SHA256: sha}
}

// workerExtraHosts is the effective ExtraHosts set of a task's worker: the
// operator-configured mappings plus, in PEP mode (PR4), a pin of the egress
// proxy's name to its current task-network address. The worker's resolver
// then points ONLY at the PEP's scoped DNS (Plane 2), which answers scope
// names, never Docker-internal ones — the pin keeps HTTP_PROXY's
// artex-egress-<task> resolvable through /etc/hosts. In non-PEP mode this is
// exactly the operator set, so behavior is unchanged.
func (b *DockerBackend) workerExtraHosts(tc *taskContainers, pepEnabled bool) []string {
	hosts := append([]string(nil), b.cfg.TaskExtraHosts...)
	if pepEnabled && tc.proxyAddr != "" {
		hosts = append(hosts, ProxyName(tc.taskID)+":"+tc.proxyAddr)
	}
	return hosts
}

// hostWorkerResolverFile is the host path of a task's worker resolver file.
func (b *DockerBackend) hostWorkerResolverFile(ctx context.Context, taskID string) string {
	return filepath.Join(b.resolveHostAuditRoot(ctx), resolverDirName, taskID, resolverFileName)
}

// writeWorkerResolverFile writes a task's worker resolver file (PR4): with
// the PEP active, /etc/resolv.conf inside the worker pins ONLY to the PEP's
// scoped DNS server. It is the same per-task, os.Root-anchored,
// symlink-refusing writer the PEP-mode egress proxies use
// (writePerTaskResolverFile) — one directory per task under _resolver (a
// task id starts with a letter or digit, so it can never be "_resolver"
// itself), all writes and renames anchored on directory descriptors, a link
// at any level refused.
func (b *DockerBackend) writeWorkerResolverFile(taskID string, servers []string) error {
	return b.writePerTaskResolverFile(taskID, servers)
}

// Ensure provisions a task's sandbox — per-task PEP (healthy on the strict
// 3-plane check), egress proxy chained into it, worker — WITHOUT running any
// command. It is the cold-start path of panel-side tool egress (L1/P18-1): a
// task whose first tool call is a panel-side dial has executed no Bash
// command, so no exec response has ever reported the PEP-chaining endpoint.
// The panel calls ensure before that first dial, with the SAME scope binding
// an exec would carry (allowlists, deny rules, sealed manifest, capture
// state), records the endpoint the response reports, and fails closed at the
// dialer when ensure fails — provisioning failure never widens into a direct
// dial. Re-entry is idempotent: an unchanged scope fingerprint reuses the
// running PEP/proxy/worker exactly like an unchanged exec would.
func (b *DockerBackend) Ensure(ctx context.Context, taskID string, req EnsureRequest) (ExecResponse, error) {
	capture := req.Capture != nil
	chained := capture && b.cfg.CaptureUpstream != ""
	if chained {
		if err := b.writeCaptureCA(taskID, req.Capture.CACertPEM); err != nil {
			return ExecResponse{}, fmt.Errorf("write capture CA: %w", err)
		}
	}
	state := &captureRequest{on: capture}
	if capture {
		state.token = req.Capture.Token
	}
	// No admission snapshot/fencing is needed: ensure launches no command
	// whose start must be fenced against a concurrent Kill. A Kill that
	// races ensure leaves the task deleted (or its epoch bumped), and the
	// next dial re-ensures or fails closed — never a stale provision.
	tc, err := b.ensureTaskCapture(ctx, taskID, req.ScopeDomains, req.ScopeCIDRs, req.DenyRules, state, sealedScopeManifest(req.ScopeManifestBytes, req.ScopeManifestSHA256))
	if err != nil {
		return ExecResponse{}, err
	}
	resp := ExecResponse{}
	tc.proxyMu.Lock()
	resp.ProxyHosts = []string{ProxyName(taskID)}
	if tc.proxyAddr != "" {
		resp.ProxyHosts = append(resp.ProxyHosts, tc.proxyAddr)
	}
	resp.ProxyRevision = tc.proxyStarted
	tc.proxyMu.Unlock()
	// PEP mode (L1): report the panel-dialable PEP-chaining endpoint — the
	// direct-to-PEP leg (:3129) of the task egress proxy, whose upstream
	// chain is exclusively artex-pep-<task>:8080. Same contract as Exec.
	if b.cfg.PEPImage != "" {
		resp.PEPEnabled = true
		resp.PEPProxyURL = PEPPanelProxyURL(taskID)
	}
	return resp, nil
}

// applyPEPProxyDNSTopology pins the egress proxy's DNS to the task PEP
// (Plane 2): HostConfig.Dns carries the upstreams behind Docker's embedded
// resolver (127.0.0.11 stays active on runc, so capture-net names like
// artex:8788 still resolve) while every external target check in policy.Check
// resolves through <pep-task-ip>:53. Under gVisor, 127.0.0.11 is dead, so the
// per-task PEP resolver file replaces the shared non-PEP one.
func (b *DockerBackend) applyPEPProxyDNSTopology(ctx context.Context, tc *taskContainers, taskID string, proxySpec map[string]any) error {
	hostCfg := proxySpec["HostConfig"].(map[string]any)
	hostCfg["Dns"] = []string{tc.pepAddr}
	if b.usesGVisorRuntime(ctx) {
		if err := b.writePerTaskResolverFile(taskID, []string{tc.pepAddr}); err != nil {
			return fmt.Errorf("write per-task pep resolver file: %w", err)
		}
		hostCfg["Binds"] = append(hostCfg["Binds"].([]string),
			filepath.Join(b.resolveHostAuditRoot(ctx), resolverDirName, taskID, resolverFileName)+":/etc/resolv.conf:ro")
	}
	return nil
}
