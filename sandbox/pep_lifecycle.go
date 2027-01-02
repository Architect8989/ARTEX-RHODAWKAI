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
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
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
// An existing runner-managed container whose spec still matches — including
// the stamped staged-manifest SHA label (LabelPEPManifestSHA: the PEP reads
// compiled_scope.json only at boot, so a manifest that differs from what the
// container booted with forbids reuse) — and whose healthcheck is still
// converging (health "starting", or "healthy" after an interrupted wait) is
// reused: it is waited on, not destroyed and recreated — a caller deadline
// that interrupts the wait must never turn cold start into a destroy/recreate
// thrash loop (see reusablePEPID). Exited, dead, unhealthy or spec-mismatched
// containers are still removed and recreated.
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
// the caller refuses to create the egress proxy or the worker — except that a
// wait interrupted by the CALLER's own deadline or cancellation leaves a still
// converging container in place for the next ensure to reuse.
func (b *DockerBackend) ensureTaskPEP(ctx context.Context, tc *taskContainers, netName, never string) (string, error) {
	taskID := tc.taskID
	pepName := PEPName(taskID)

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

	// The staged manifest is the single source of truth for what this PEP
	// will enforce (the same file the create below binds read-only). Read and
	// verify its SHA-256 right here and stamp it into the container labels:
	// the PEP reads the manifest only at boot, so a running PEP enforces that
	// snapshot forever, and the reuse check below must compare it against the
	// CURRENTLY staged manifest. A mid-task scope approval, revocation,
	// deny-rule update or manifest rebinding stages a new SHA — the label
	// then mismatches and the old PEP is destroyed and recreated instead of
	// silently surviving on revoked rules. Fail closed: a staged manifest
	// that does not verify disables reuse entirely (the recreate boots from
	// the same file, and the PEP itself exits 3 on a manifest that fails
	// verification — never a PEP enforcing unknown rules).
	manifestPath := filepath.Join(pepLocal, PEPManifestFile)
	manifestSHA, manifestErr := VerifyManifestFile(manifestPath)
	if manifestErr != nil {
		log.Printf("[runner] pep %s: staged manifest %s does not verify (%v); PEP reuse disabled (fail closed)", pepName, manifestPath, manifestErr)
	}
	pepLabels := map[string]string{
		LabelTask:      taskID,
		LabelComponent: ComponentPEP,
		LabelManagedBy: ManagedByRunner,
	}
	if manifestSHA != "" {
		pepLabels[LabelPEPManifestSHA] = manifestSHA
	}

	spec := map[string]any{
		"Image":  b.cfg.PEPImage,
		"User":   fmt.Sprintf("%d:%d", PEPUID, PEPGID),
		"Env":    pepEnv(b, never),
		"Labels": pepLabels,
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
		// TCP, public CA exported as PEM, ledger flushed its BOOT entry), with
		// a converged-on cold-start timing instead of compose's: Interval is
		// 1s so the FIRST probe ticks ~1s after start — compose's 5s interval
		// meant any caller budget below ~5s (fast HTTP probes, target health
		// checks, fingerprinting) always cancelled before the PEP could report
		// healthy even once. Timeout 3s still bounds a hung probe; StartPeriod
		// keeps the 15s boot grace; Retries 60 keeps the unhealthy grace
		// window at the same ~60s posture the 5s×12 compose check had.
		"Healthcheck": map[string]any{
			"Test":        []string{"CMD-SHELL", "python3 -c \"import socket; [socket.create_connection(('127.0.0.1', p), 3).close() for p in (8080, 53, 1080)]\" && grep -q 'BEGIN CERTIFICATE' /etc/rhodawk/ca-pub/mitmproxy-ca-cert.pem && [ -s /var/log/rhodawk-proxy/audit_chain.jsonl ]"},
			"Interval":    int64(1 * time.Second),
			"Timeout":     int64(3 * time.Second),
			"Retries":     60,
			"StartPeriod": int64(15 * time.Second),
		},
	}
	// Cold-start reuse (thrash fix): an artex-pep-<task> this runner created
	// with an identical spec and whose healthcheck is still converging
	// (Docker health "starting" — or already "healthy", because the previous
	// waiter was interrupted right before the flip) is WAITED ON here, never
	// destroyed and recreated. Before this block every ensure began with an
	// unconditional remove, so a wait interrupted by a short caller deadline
	// (a 3-5s probe budget) made the next probe recreate the container: one
	// fresh BOOT entry per probe, 16+ per task. A container that is exited,
	// dead, unhealthy, or spec-mismatched is still removed and recreated
	// below — the reuse never substitutes for the fail-closed verdicts.
	if manifestSHA == "" {
		log.Printf("[runner] pep %s: no verified staged manifest, skipping PEP reuse (fail closed)", pepName)
	} else if pid := b.reusablePEPID(ctx, pepName, pepReuseCheckFromSpec(spec)); pid != "" {
		tc.pepID = pid
		if err := b.waitPEPHealthy(ctx, pepName); err != nil {
			// Same keep rule as the create path below: an interrupted wait
			// (the caller's deadline or cancellation, not a PEP failure)
			// leaves the converging container for the next ensure to reuse.
			if ctx.Err() == nil || !b.pepConverging(ctx, pid) {
				b.removeContainer(ctx, pid)
				tc.pepID = ""
			}
			return "", err
		}
		addr, _ := b.containerAddr(ctx, pid, netName)
		if addr != "" {
			tc.pepAddr = addr
			return addr, nil
		}
		// Healthy on the 3 planes but addressless on the task network:
		// broken — fall through to the recreate below.
		b.removeContainer(ctx, pid)
		tc.pepID = ""
		log.Printf("[runner] reused pep %s has no address on %s (fail closed); recreating", pepName, netName)
	}

	// The old PEP goes first: it must not outlive a failed replacement, and
	// the name must be free for the recreate (createContainer reclaims only
	// runner-owned holders; removing up front keeps that path quiet).
	if err := b.removeContainer(ctx, pepName); err != nil {
		log.Printf("[runner] remove stale pep %s before create: %v", pepName, err)
	}
	tc.pepID, tc.pepAddr = "", ""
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
		// Fail closed, with one exception: an INTERRUPTED wait (the caller's
		// deadline or cancellation, not a PEP failure) keeps a container that
		// is still converging. With the caller's context already dead the
		// remove itself usually fails silently anyway, leaving a running PEP
		// the next ensure then destroyed and recreated — the recreate-per-probe
		// BOOT thrash. Reuse-by-name (above) picks it up again; the tracked
		// pepID keeps task teardown able to remove it. A wait that failed on
		// the PEP itself (cap expired, container exited) removes it as before.
		if ctx.Err() == nil || !b.pepConverging(ctx, pid) {
			b.removeContainer(ctx, pid)
			tc.pepID = ""
		}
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

// pepReuseCheck is the container identity reusablePEPID vouches for. It is
// derived from the exact create spec ensureTaskPEP is about to apply
// (pepReuseCheckFromSpec), so the reuse decision can never drift from what
// would be created: image, user, env, labels, binds, task network, restart
// policy, healthcheck test and timing — and the absence of any
// privileged/capability/DNS override.
type pepReuseCheck struct {
	image       string
	user        string
	env         []string
	labels      map[string]string
	binds       []string
	network     string
	restart     string
	healthTest  []string
	interval    int64
	timeout     int64
	startPeriod int64
	retries     int
}

// pepReuseCheckFromSpec extracts the reuse identity from the create spec map.
// The spec is built with concrete Go types ([]string, int64); a spec that
// round-tripped through encoding/json carries []any/float64 instead, so every
// list/number is coerced — a silently zeroed check would reject every reuse.
func pepReuseCheckFromSpec(spec map[string]any) pepReuseCheck {
	check := pepReuseCheck{
		image: specString(spec, "Image"),
		user:  specString(spec, "User"),
	}
	check.env = specStrings(spec["Env"])
	check.labels = specLabels(spec["Labels"])
	if hc, ok := spec["Healthcheck"].(map[string]any); ok {
		check.healthTest = specStrings(hc["Test"])
		check.interval = specInt(hc["Interval"])
		check.timeout = specInt(hc["Timeout"])
		check.startPeriod = specInt(hc["StartPeriod"])
		check.retries = int(specInt(hc["Retries"]))
	}
	if hc, ok := spec["HostConfig"].(map[string]any); ok {
		check.network = specString(hc, "NetworkMode")
		check.binds = specStrings(hc["Binds"])
		if rp, ok := hc["RestartPolicy"].(map[string]any); ok {
			check.restart = specString(rp, "Name")
		}
	}
	return check
}

// specString reads one string value from a spec map.
func specString(spec map[string]any, key string) string {
	s, _ := spec[key].(string)
	return s
}

// specStrings coerces a spec value into []string.
func specStrings(v any) []string {
	switch s := v.(type) {
	case []string:
		return s
	case []any:
		out := make([]string, 0, len(s))
		for _, e := range s {
			str, _ := e.(string)
			out = append(out, str)
		}
		return out
	}
	return nil
}

// specLabels coerces a spec value into map[string]string.
func specLabels(v any) map[string]string {
	switch m := v.(type) {
	case map[string]string:
		return m
	case map[string]any:
		out := make(map[string]string, len(m))
		for k, e := range m {
			s, _ := e.(string)
			out[k] = s
		}
		return out
	}
	return nil
}

// specInt coerces a spec number (int64 as built, float64 from JSON).
func specInt(v any) int64 {
	switch n := v.(type) {
	case int64:
		return n
	case int:
		return int64(n)
	case float64:
		return int64(n)
	}
	return 0
}

// pepInspect is the subset of Docker's container inspect the PEP reuse and
// convergence decisions read.
type pepInspect struct {
	id         string
	status     string // State.Status
	health     string // State.Health.Status
	image      string // Config.Image
	user       string // Config.User
	env        []string
	labels     map[string]string
	healthTest []string
	// Healthcheck timing as Docker stores it: nanoseconds.
	interval, timeout, startPeriod int64
	retries                        int
	network                        string
	binds                          []string
	restart                        string
	privileged                     bool
	capAdd, capDrop, dns           []string
}

var errPEPContainerMissing = errors.New("container missing")

// inspectPEPState inspects one container and decodes the pepInspect subset.
func (b *DockerBackend) inspectPEPState(ctx context.Context, idOrName string) (*pepInspect, error) {
	resp, err := b.dockerDo(ctx, http.MethodGet, "/containers/"+url.PathEscape(idOrName)+"/json", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode == http.StatusNotFound {
		return nil, errPEPContainerMissing
	}
	if resp.StatusCode >= 300 || readErr != nil {
		return nil, fmt.Errorf("inspect container %s: HTTP %d: %s", idOrName, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var decoded struct {
		ID    string `json:"Id"`
		State struct {
			Status string `json:"Status"`
			Health struct {
				Status string `json:"Status"`
			} `json:"Health"`
		} `json:"State"`
		Config struct {
			Image       string            `json:"Image"`
			User        string            `json:"User"`
			Env         []string          `json:"Env"`
			Labels      map[string]string `json:"Labels"`
			Healthcheck struct {
				Test        []string `json:"Test"`
				Interval    int64    `json:"Interval"`
				Timeout     int64    `json:"Timeout"`
				Retries     int      `json:"Retries"`
				StartPeriod int64    `json:"StartPeriod"`
			} `json:"Healthcheck"`
		} `json:"Config"`
		HostConfig struct {
			NetworkMode   json.RawMessage `json:"NetworkMode"`
			Binds         []string        `json:"Binds"`
			RestartPolicy struct {
				Name string `json:"Name"`
			} `json:"RestartPolicy"`
			Privileged bool     `json:"Privileged"`
			CapAdd     []string `json:"CapAdd"`
			CapDrop    []string `json:"CapDrop"`
			Dns        []string `json:"Dns"`
		} `json:"HostConfig"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return nil, fmt.Errorf("decode container %s inspect: %w", idOrName, err)
	}
	out := &pepInspect{
		id:          decoded.ID,
		status:      decoded.State.Status,
		health:      decoded.State.Health.Status,
		image:       decoded.Config.Image,
		user:        decoded.Config.User,
		env:         decoded.Config.Env,
		labels:      decoded.Config.Labels,
		healthTest:  decoded.Config.Healthcheck.Test,
		interval:    decoded.Config.Healthcheck.Interval,
		timeout:     decoded.Config.Healthcheck.Timeout,
		startPeriod: decoded.Config.Healthcheck.StartPeriod,
		retries:     decoded.Config.Healthcheck.Retries,
		binds:       decoded.HostConfig.Binds,
		restart:     decoded.HostConfig.RestartPolicy.Name,
		privileged:  decoded.HostConfig.Privileged,
		capAdd:      decoded.HostConfig.CapAdd,
		capDrop:     decoded.HostConfig.CapDrop,
		dns:         decoded.HostConfig.Dns,
	}
	// NetworkMode is a plain name for named networks; some API versions wrap
	// container: modes in an object carrying Name.
	var nm any
	if json.Unmarshal(decoded.HostConfig.NetworkMode, &nm) == nil {
		switch v := nm.(type) {
		case string:
			out.network = v
		case map[string]any:
			out.network, _ = v["Name"].(string)
		}
	}
	return out, nil
}

// reusablePEPID reports the id of an existing artex-pep-<task> container that
// is safe to wait on instead of recreating: runner-managed, running, its
// Docker healthcheck still converging (health "starting") or already
// "healthy", and matching the create spec on EVERY setting an inspect can
// carry — image, user, env, labels (including LabelPEPManifestSHA: the label
// pins the staged manifest the container booted with, so any mid-task scope,
// CIDR, deny-rule or manifest change that re-staged a different SHA forces a
// recreate — a running PEP re-reads compiled_scope.json never), binds, task
// network, restart policy, healthcheck test and timing, and no
// privileged/capability/DNS override.
// Anything else — missing, exited, dead, unhealthy, or mismatched (including
// a container created by an older runner with the 5s healthcheck interval, or
// one carrying no manifest SHA label at all) — returns "": the caller
// recreates from the current spec, the only state it can vouch for (the same
// never-adopt-what-you-cannot-see discipline as createContainer's 409
// reclaim). Reuse is an optimization, never a bypass: the caller still fails
// closed when the wait itself fails.
func (b *DockerBackend) reusablePEPID(ctx context.Context, pepName string, want pepReuseCheck) string {
	cur, err := b.inspectPEPState(ctx, pepName)
	if err != nil {
		if !errors.Is(err, errPEPContainerMissing) {
			log.Printf("[runner] pep %s reuse check failed (%v); recreating", pepName, err)
		}
		return ""
	}
	notReusable := func(reason string) string {
		log.Printf("[runner] pep %s not reusable (%s); recreating", pepName, reason)
		return ""
	}
	if cur.status != "running" {
		return notReusable("state " + cur.status)
	}
	if cur.health != "starting" && cur.health != "healthy" {
		return notReusable("health " + cur.health)
	}
	if cur.image != want.image {
		return notReusable("image mismatch")
	}
	if cur.user != want.user {
		return notReusable("user mismatch")
	}
	for _, kv := range want.env {
		if !pepEnvEntryMatches(cur.env, kv) {
			return notReusable("env mismatch on " + kv)
		}
	}
	for k, v := range want.labels {
		if cur.labels[k] != v {
			return notReusable("label mismatch on " + k)
		}
	}
	for _, bind := range want.binds {
		if !slices.Contains(cur.binds, bind) {
			return notReusable("bind mismatch on " + bind)
		}
	}
	if cur.network != want.network {
		return notReusable("network mismatch")
	}
	if cur.restart != want.restart {
		return notReusable("restart policy mismatch")
	}
	if cur.privileged {
		return notReusable("privileged container")
	}
	if len(cur.capAdd) > 0 || len(cur.capDrop) > 0 {
		return notReusable("capability override")
	}
	if len(cur.dns) > 0 {
		return notReusable("dns override")
	}
	if !slices.Equal(cur.healthTest, want.healthTest) {
		return notReusable("healthcheck test mismatch")
	}
	if cur.interval != want.interval || cur.timeout != want.timeout ||
		cur.startPeriod != want.startPeriod || cur.retries != want.retries {
		return notReusable("healthcheck timing mismatch")
	}
	return cur.id
}

// pepEnvEntryMatches compares one required K=V env entry against the
// container's env. The comma-separated CIDR lists (RHODAWK_PEP_NEVER_CIDRS
// and the operator's RHODAWK_PEP_ALLOW_PRIVATE_CIDRS opt-in) compare as
// canonical sets: the never-list is collected from Docker's /networks, whose
// per-request order used to re-order the identical CIDR set on every call,
// and a container created by an older runner may carry the same CIDRs in a
// different order — that is not a policy difference, so it must not reject
// reuse. Any CIDR added or removed still mismatches, and every other env
// entry compares by exact string.
func pepEnvEntryMatches(env []string, want string) bool {
	if slices.Contains(env, want) {
		return true
	}
	key, wantValue, _ := strings.Cut(want, "=")
	if key != EnvPEPNeverCIDRs && key != EnvPEPAllowPrivateCIDRs {
		return false
	}
	return pepCIDRSetEqual(wantValue, pepEnvLookup(env, key))
}

// pepEnvLookup returns the value of key in env ("" when absent).
func pepEnvLookup(env []string, key string) string {
	prefix := key + "="
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, prefix); ok {
			return v
		}
	}
	return ""
}

// pepCIDRSetEqual compares two comma-separated CIDR lists as canonical sets.
// Elements are canonicalized through netip where they parse (a container
// written by another runner version may spell the same prefix differently);
// unparseable elements keep their raw form, so anything malformed mismatches.
func pepCIDRSetEqual(a, b string) bool {
	return slices.Equal(pepCIDRSet(a), pepCIDRSet(b))
}

func pepCIDRSet(list string) []string {
	parts := strings.Split(list, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if prefix, err := netip.ParsePrefix(p); err == nil {
			p = prefix.String()
		}
		out = append(out, p)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// pepConverging reports whether the PEP container is still running with its
// Docker healthcheck in "starting" — still converging toward healthy, safe to
// leave running for the next ensure to reuse instead of destroying on an
// interrupted wait. Inspecting after a caller cancellation needs a detached,
// bounded context: the caller's own context is already done exactly when this
// check runs.
func (b *DockerBackend) pepConverging(ctx context.Context, id string) bool {
	ictx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	cur, err := b.inspectPEPState(ictx, id)
	return err == nil && cur.status == "running" && cur.health == "starting"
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
