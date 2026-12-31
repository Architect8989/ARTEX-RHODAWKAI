package sandbox

// pep_dirs.go — idempotent permission and ownership management for the
// runner-local PEP state directories (_pep/<task>/{ca-priv,ca-pub,audit}).
//
// Live-target bugs this guards against on task resume/re-entry (artex-runner
// runs as uid 0 with cap_drop: [ALL], keeping only CHOWN; the PEP state dirs
// and their contents are owned by 10003:10003 (rhodawk-pep)):
//
//   - chmod EPERM: an unconditional os.Chmod on a 10003-owned directory
//     fails with "operation not permitted" (no CAP_FOWNER) even when the mode
//     is already exactly what containment requires — "chmod pep dir
//     /app/data/egress-audit/_pep/9/ca-priv: operation not permitted" — which
//     surfaced as HTTP 500 and paused the task with sandbox_unavailable.
//     chmodPEPDir stats first and skips directories that already conform.
//
//   - read EACCES: a 0700 ca-priv owned by 10003:10003 cannot be listed by a
//     runner without CAP_DAC_READ_SEARCH — "list pep dir
//     /app/data/egress-audit/_pep/<id>/ca-priv: open ...: permission denied".
//     repairPEPDirContents skips unlistable directories that already belong
//     to the PEP user (their contents are the PEP's own and MUST stay
//     unreadable to the runner — Stage-1 containment) and only fails when the
//     unlistable directory is genuinely not PEP-owned.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Indirections over the os package so unit tests can observe the calls and
// simulate the live-target conditions (an os.Chmod that fails with EPERM on a
// directory owned by another uid, an os.ReadDir that fails with EACCES on a
// 0700 PEP-owned directory, ...).
var (
	pepChmod   = os.Chmod
	pepChown   = os.Chown
	pepReadDir = os.ReadDir
	pepLstat   = os.Lstat
	pepStat    = os.Stat
)

// chmodPEPDir sets mode on one PEP state dir unless the directory already has
// containment-conforming permissions. One os.Lstat feeds every decision — the
// symlink gate, the IsDir check, the mode comparison and the owner uid in the
// diagnostic — so there is no Lstat→Stat window in which an attacker could
// swap the entry (TOCTOU) between the symlink check and the mode/owner read.
//
// The three paths, in order:
//
//   - a symlinked entry is refused outright (fail closed). os.MkdirAll happily
//     traverses a symlink-to-dir, so this Lstat gate is the only thing keeping
//     the PEP state (the private CA key, the hash-chained audit ledger) inside
//     the runner-local _pep tree instead of silently following a planted link;
//   - a directory whose permission bits already conform never touches
//     os.Chmod. Conforming means exactly the required mode — or, for a private
//     dir (no group/world bits wanted, i.e. ca-priv's 0700), the same rwx
//     bits with ZERO group/world bits on top: owner read/write/exec must be
//     intact, so a 0000 or 0500 ca-priv (owner cannot write) is NOT conforming
//     and gets a repair attempt — silently accepting it would provision a PEP
//     whose write probe then refuses to start anyway. That is what makes
//     repeated/resumed PEP directory setup idempotent under a runner that
//     cannot chmod paths owned by another uid;
//   - a genuinely wrong mode still attempts the chmod: on initial creation the
//     runner owns the fresh directory, so it succeeds, and a real mismatch
//     (e.g. ca-priv wider than 0700, or an audit dir left at 0700 while the
//     API server's read-only audit mount needs 0755) on a PEP-owned directory
//     fails loudly — containment modes are never silently ignored. The failure
//     names the current mode, the wanted mode, and the directory's owner uid
//     so an operator can tell a uid/permission mismatch (the dir belongs to
//     the PEP user but carries non-conforming perms, and the capability-
//     dropped runner cannot repair it) from a runner-side provisioning bug at
//     a glance instead of a bare "operation not permitted".
func chmodPEPDir(dir string, mode os.FileMode) error {
	fi, err := pepLstat(dir)
	if err != nil {
		// Gone between MkdirAll and here (concurrent teardown of the same
		// task): the chmod re-asserts the mode and surfaces ENOENT fail-closed.
		return pepChmod(dir, mode)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("chmod pep dir %s: refusing symlinked PEP state dir (fail closed: containment state must stay inside _pep)", dir)
	}
	if !fi.IsDir() {
		return fmt.Errorf("chmod pep dir %s: not a directory (fail closed)", dir)
	}
	perms := fi.Mode().Perm()
	if perms == mode || (mode&0o077 == 0 && perms&mode == mode && perms&^mode == 0) {
		return nil
	}
	if err := pepChmod(dir, mode); err != nil {
		if uid, _, ok := pepFileOwner(fi); ok {
			return fmt.Errorf(
				"chmod pep dir %s: dir mode %04o, want %04o, owner uid %d (PEP user %d, runner uid %d): %w — uid/permission mismatch on a non-conforming dir; the runner holds no CAP_FOWNER and fails closed rather than leaving containment to a best-effort chmod",
				dir, perms, mode, uid, PEPUID, os.Getuid(), err)
		}
		return fmt.Errorf("chmod pep dir %s: %w", dir, err)
	}
	return nil
}

// pepDirOwnedByPEP reports whether path is owned by the PEP user (10003).
func pepDirOwnedByPEP(path string) (bool, error) {
	fi, err := pepStat(path)
	if err != nil {
		return false, err
	}
	uid, _, ok := pepFileOwner(fi)
	return ok && uid == PEPUID, nil
}

// repairPEPDirContents hands every entry inside one PEP state dir that is not
// yet owned by the PEP user (10003:10003) to the PEP user. Best-effort per
// entry, exactly like the directory chown in ensureTaskPEP: a root-less
// runner that cannot chown fails loudly later anyway (the PEP entrypoint's
// write probe refuses to start), never with a half-owned PEP here.
func repairPEPDirContents(dir string) error {
	entries, err := pepReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // gone between MkdirAll and here: nothing to repair
		}
		if errors.Is(err, os.ErrPermission) {
			owned, statErr := pepDirOwnedByPEP(dir)
			if statErr == nil && owned {
				// A 0700 dir owned by 10003:10003 cannot be listed by a
				// cap_drop: [ALL] runner — and it already belongs to the PEP
				// user, so its contents are theirs to manage. Skip cleanly;
				// Stage-1 containment requires the runner to never read them.
				return nil
			}
			return fmt.Errorf("list pep dir %s: %w", dir, err)
		}
		return fmt.Errorf("list pep dir %s: %w", dir, err)
	}
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			// The entry vanished between ReadDir and Info (the PEP writes
			// these dirs live). Nothing to repair this pass; the next ensure
			// pass re-checks.
			continue
		}
		if uid, gid, ok := pepFileOwner(info); ok && uid == PEPUID && gid == PEPGID {
			// Already the PEP user's: a redundant os.Chown would fail with
			// EPERM once CAP_CHOWN is dropped, so skip it.
			continue
		}
		_ = pepChown(filepath.Join(dir, e.Name()), PEPUID, PEPGID)
	}
	return nil
}

// ensurePEPStateDirs creates the three runner-local PEP state directories
// under pepLocal with their strict modes and repairs their contents' ownership.
// Modes are deliberately NOT uniform:
//
//   - ca-priv 0700: nothing but the PEP user may ever touch the private CA key;
//   - ca-pub 0755: the public CA cert is exported for the egress proxy's
//     read-only mount;
//   - audit 0755 (wider than 0700, deliberately): the artex API server mounts
//     the shared egress-audit volume read-only and reads audit_chain.jsonl for
//     GET /api/audit/{task}/verify, so the directory must stay readable beyond
//     uid 10003 — it can NOT be unified to 0700. A pre-existing audit dir left
//     at 0700 owned by 10003 (e.g. from a provisioning retry under a
//     restrictive umask) is stricter than wanted and containment-safe, but the
//     runner (no CAP_FOWNER) cannot widen it to 0755 either: it fails closed
//     with the chmod pep dir diagnostic naming both modes and the owner uid,
//     and the operator repairs the mode (or re-provisions the task tree).
//
// chmod always runs BEFORE the chown to 10003:10003: on initial creation the
// directory is still runner-owned, so the chmod lands, and only afterwards is
// it handed to the PEP user (once chowned, the runner without CAP_FOWNER could
// no longer correct it).
//
// Extracted from ensureTaskPEP so the resume/re-entry path is unit-testable
// without Docker. Error messages keep the exact "chmod pep dir %s" and
// "list pep dir %s" prefixes the runner logs today.
func ensurePEPStateDirs(pepLocal string) error {
	for _, d := range []struct {
		name string
		mode os.FileMode
	}{
		{"ca-priv", 0o700},
		{"ca-pub", 0o755},
		{"audit", 0o755},
	} {
		dir := filepath.Join(pepLocal, d.name)
		if err := os.MkdirAll(dir, d.mode); err != nil {
			return fmt.Errorf("create pep dir %s: %w", dir, err)
		}
		if err := chmodPEPDir(dir, d.mode); err != nil {
			return fmt.Errorf("chmod pep dir %s: %w", dir, err)
		}
		_ = pepChown(dir, PEPUID, PEPGID)
		if err := repairPEPDirContents(dir); err != nil {
			return err
		}
	}
	return nil
}
