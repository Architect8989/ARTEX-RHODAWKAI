package sandbox

// pep_dirs_test.go — regression tests for the live-target PEP resume bugs.
// artex-runner runs as uid 0 with cap_drop: [ALL] (only CHOWN added), while
// _pep/<task>/{ca-priv,ca-pub,audit} and their contents are owned by
// 10003:10003 (rhodawk-pep) on task resume:
//
//   - "chmod pep dir /app/data/egress-audit/_pep/9/ca-priv: operation not
//     permitted": an unconditional os.Chmod on an already-conforming 0700 dir
//     fails without CAP_FOWNER (Bug 1).
//   - "list pep dir /app/data/egress-audit/_pep/<id>/ca-priv: open ...:
//     permission denied": a 0700 dir owned by the PEP user cannot be listed
//     without CAP_DAC_READ_SEARCH (Bug 1b, follow-on EACCES).
//   - a redundant os.Chown on a file the PEP already owns fails with EPERM
//     once CAP_CHOWN is dropped.
//
// The tests simulate the live conditions by swapping the pepChmod/pepChown/
// pepReadDir/pepStat indirections; the filesystem state mirrors the resumed
// task (dirs already carrying the required modes).

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// pepHookError is the failure a 10003:10003-owned path produces for a runner
// whose capability set lacks CAP_FOWNER / CAP_DAC_READ_SEARCH.
var pepHookError = errors.New("operation not permitted")

type pepCallLog struct {
	chmodCalls []string
	chownCalls []string
	events     []string // ordered "chmod <name>" / "chown <name>"
}

// swapPEPHooks installs recording hooks: chmod records and then FAILS with
// EPERM (the live-target condition on a foreign-owned dir) unless apply is
// set, in which case it applies the real chmod before returning nil; chown
// only records. Restored via t.Cleanup.
func swapPEPHooks(t *testing.T, log *pepCallLog, apply bool) {
	t.Helper()
	prevChmod, prevChown := pepChmod, pepChown
	t.Cleanup(func() { pepChmod, pepChown = prevChmod, prevChown })
	pepChmod = func(path string, mode os.FileMode) error {
		log.chmodCalls = append(log.chmodCalls, path)
		log.events = append(log.events, "chmod "+filepath.Base(path))
		if apply {
			return os.Chmod(path, mode)
		}
		return pepHookError // simulate the live EPERM on a foreign-owned dir
	}
	pepChown = func(path string, uid int, gid int) error {
		log.chownCalls = append(log.chownCalls, path)
		log.events = append(log.events, "chown "+filepath.Base(path))
		return nil
	}
}

// setPEPDirMode writes dir with an exact mode regardless of umask.
func setPEPDirMode(t *testing.T, dir string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(dir, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, mode); err != nil {
		t.Fatal(err)
	}
}

func TestChmodPEPDirSkipsChmodWhenModeAlreadySet(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ca-priv")
	setPEPDirMode(t, dir, 0o700)

	log := &pepCallLog{}
	swapPEPHooks(t, log, false)

	if err := chmodPEPDir(dir, 0o700); err != nil {
		t.Fatalf("chmodPEPDir on an already-conforming dir must not fail: %v", err)
	}
	if len(log.chmodCalls) != 0 {
		t.Fatalf("os.Chmod must not be called when the perms already match, got calls on %v", log.chmodCalls)
	}
}

func TestChmodPEPDirStillChmodsWrongMode(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "audit")
	setPEPDirMode(t, dir, 0o700) // wrong: audit must be 0755

	log := &pepCallLog{}
	swapPEPHooks(t, log, false)

	if err := chmodPEPDir(dir, 0o755); err == nil {
		t.Fatal("a chmod on a dir with a genuinely wrong mode must be attempted (and here hit the simulated EPERM)")
	}
	if len(log.chmodCalls) != 1 {
		t.Fatalf("wrong mode must trigger exactly one chmod attempt, got %d", len(log.chmodCalls))
	}
}

// The live-target repro: initial PEP setup succeeds, and re-entering the task
// (resume) against directories that already carry the required modes must not
// call os.Chmod at all — otherwise the EPERM on 10003-owned dirs returns.
func TestEnsurePEPStateDirsIdempotentOnResume(t *testing.T) {
	root := t.TempDir()

	// Initial creation: no hooks, real filesystem.
	if err := ensurePEPStateDirs(root); err != nil {
		t.Fatalf("initial PEP state dir setup failed: %v", err)
	}
	for _, want := range []struct {
		name string
		mode os.FileMode
	}{
		{"ca-priv", 0o700},
		{"ca-pub", 0o755},
		{"audit", 0o755},
	} {
		fi, err := os.Stat(filepath.Join(root, want.name))
		if err != nil {
			t.Fatalf("stat %s: %v", want.name, err)
		}
		if fi.Mode().Perm() != want.mode {
			t.Fatalf("%s perm=%v, want %v", want.name, fi.Mode().Perm(), want.mode)
		}
	}

	// Resume/re-entry: from here every os.Chmod refuses with EPERM, exactly
	// like a 10003:10003-owned dir under a runner without CAP_FOWNER. The
	// second setup pass must not attempt one.
	log := &pepCallLog{}
	swapPEPHooks(t, log, false)
	if err := ensurePEPStateDirs(root); err != nil {
		t.Fatalf("resumed PEP state dir setup must be idempotent (no chmod on already-conforming dirs): %v", err)
	}
	if len(log.chmodCalls) != 0 {
		t.Fatalf("resume must not call os.Chmod on conforming dirs, got %v", log.chmodCalls)
	}

	// A dir whose mode genuinely drifted still fails closed: the chmod is
	// attempted, the simulated EPERM surfaces, and the error keeps the
	// operator-facing "chmod pep dir" wording.
	setPEPDirMode(t, filepath.Join(root, "ca-priv"), 0o755) // containment breach: wider than 0700
	err := ensurePEPStateDirs(root)
	if err == nil {
		t.Fatal("a drifted (too wide) ca-priv mode must fail loudly, not be ignored")
	}
	if !strings.Contains(err.Error(), "chmod pep dir") || !strings.Contains(err.Error(), "ca-priv") {
		t.Fatalf("error must keep the chmod pep dir wording and name the dir, got: %v", err)
	}
	if !errors.Is(err, pepHookError) {
		t.Fatalf("the underlying chmod error must be preserved, got: %v", err)
	}
}

// Initial creation ordering contract: whenever a directory's mode needs
// correcting, the chmod runs BEFORE the chown to 10003:10003 — once the chown
// lands, the runner (no CAP_FOWNER) could no longer correct a missed chmod.
// The dirs are pre-created with WRONG modes so every one of them takes the
// chmod path (a restrictive umask during real initial creation has the same
// effect); the chmod hook applies the real mode (umask-proof) and records.
func TestEnsurePEPStateDirsChmodBeforeChownOnInitialCreation(t *testing.T) {
	root := t.TempDir()
	// Deliberately wrong modes (e.g. ca-priv too wide, audit too narrow).
	setPEPDirMode(t, filepath.Join(root, "ca-priv"), 0o755)
	setPEPDirMode(t, filepath.Join(root, "ca-pub"), 0o700)
	setPEPDirMode(t, filepath.Join(root, "audit"), 0o700)

	log := &pepCallLog{}
	swapPEPHooks(t, log, true)
	if err := ensurePEPStateDirs(root); err != nil {
		t.Fatalf("setup failed: %v", err)
	}

	wantOrder := []string{
		"chmod ca-priv", "chown ca-priv",
		"chmod ca-pub", "chown ca-pub",
		"chmod audit", "chown audit",
	}
	if len(log.events) != len(wantOrder) {
		t.Fatalf("event log %v, want %v", log.events, wantOrder)
	}
	for i, want := range wantOrder {
		if log.events[i] != want {
			t.Fatalf("event %d = %q, want %q (chmod must always precede chown): full log %v", i, log.events[i], want, log.events)
		}
	}
	for _, want := range []struct {
		name string
		mode os.FileMode
	}{
		{"ca-priv", 0o700},
		{"ca-pub", 0o755},
		{"audit", 0o755},
	} {
		fi, err := os.Stat(filepath.Join(root, want.name))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != want.mode {
			t.Fatalf("%s perm=%v, want %v after the correction pass", want.name, fi.Mode().Perm(), want.mode)
		}
	}
}

// ---- Bug 1b fakes: ReadDir EACCES on a PEP-owned 0700 dir ------------------

// fakeFileInfo is an os.FileInfo whose Sys() carries a chosen *syscall.Stat_t,
// so tests can present files "owned by the PEP user" without chown privileges.
type fakeFileInfo struct {
	name string
	size int64
	st   *syscall.Stat_t
}

func (f *fakeFileInfo) Name() string       { return f.name }
func (f *fakeFileInfo) Size() int64        { return f.size }
func (f *fakeFileInfo) Mode() fs.FileMode  { return 0o644 }
func (f *fakeFileInfo) ModTime() time.Time { return time.Unix(0, 0) }
func (f *fakeFileInfo) IsDir() bool        { return false }
func (f *fakeFileInfo) Sys() any           { return f.st }

// fakeDirEntry is an fs.DirEntry backed by a fakeFileInfo.
type fakeDirEntry struct{ info os.FileInfo }

func (e fakeDirEntry) Name() string               { return e.info.Name() }
func (e fakeDirEntry) IsDir() bool                { return e.info.IsDir() }
func (e fakeDirEntry) Type() fs.FileMode          { return e.info.Mode().Type() }
func (e fakeDirEntry) Info() (os.FileInfo, error) { return e.info, nil }

// swapPEPReadDir installs a ReadDir hook. Restored via t.Cleanup.
func swapPEPReadDir(t *testing.T, hook func(dir string) ([]fs.DirEntry, error)) {
	t.Helper()
	prev := pepReadDir
	t.Cleanup(func() { pepReadDir = prev })
	pepReadDir = hook
}

// swapPEPStat installs a Stat hook returning fi for every path. Restored via
// t.Cleanup.
func swapPEPStat(t *testing.T, fi os.FileInfo) {
	t.Helper()
	prev := pepStat
	t.Cleanup(func() { pepStat = prev })
	pepStat = func(string) (os.FileInfo, error) { return fi, nil }
}

func pepEACCES(dir string) error {
	return &fs.PathError{Op: "open", Path: dir, Err: syscall.EACCES}
}

// The live-target repro: on resume, ca-priv is 0700 owned by 10003:10003, so
// the runner's ReadDir fails with EACCES ("list pep dir ...: open ...:
// permission denied"). A PEP-owned dir must be skipped cleanly — its contents
// are the PEP's own and stay unreadable to the runner (Stage-1 containment).
func TestRepairPEPDirSkipsUnlistablePEPOwnedDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ca-priv")
	setPEPDirMode(t, dir, 0o700)

	log := &pepCallLog{}
	swapPEPHooks(t, log, false)
	swapPEPReadDir(t, func(d string) ([]fs.DirEntry, error) { return nil, pepEACCES(d) })
	swapPEPStat(t, &fakeFileInfo{name: "ca-priv", st: &syscall.Stat_t{Uid: PEPUID, Gid: PEPGID}})

	if err := repairPEPDirContents(dir); err != nil {
		t.Fatalf("an unlistable 0700 dir owned by the PEP user must be skipped cleanly: %v", err)
	}
	if len(log.chownCalls) != 0 {
		t.Fatalf("no chown may be attempted for a dir whose contents we cannot list, got %v", log.chownCalls)
	}
}

// The permission error must NOT be swallowed when the unlistable dir is NOT
// PEP-owned — that is a real mid-provisioning inconsistency and fails closed.
func TestRepairPEPDirFailsOnUnlistableForeignOwnedDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ca-priv")
	setPEPDirMode(t, dir, 0o700)

	swapPEPReadDir(t, func(d string) ([]fs.DirEntry, error) { return nil, pepEACCES(d) })
	swapPEPStat(t, &fakeFileInfo{name: "ca-priv", st: &syscall.Stat_t{Uid: 1234, Gid: 1234}})

	err := repairPEPDirContents(dir)
	if err == nil {
		t.Fatal("an unlistable dir that is NOT owned by the PEP user must fail")
	}
	if !strings.Contains(err.Error(), "list pep dir") || !strings.Contains(err.Error(), "ca-priv") {
		t.Fatalf("error must keep the list pep dir wording and name the dir, got: %v", err)
	}
	if !errors.Is(err, syscall.EACCES) {
		t.Fatalf("the underlying EACCES must be preserved, got: %v", err)
	}
}

// A dir that vanished between MkdirAll and the listing is nothing to repair.
func TestRepairPEPDirMissingDirIsSkipped(t *testing.T) {
	log := &pepCallLog{}
	swapPEPHooks(t, log, false)
	swapPEPReadDir(t, func(d string) ([]fs.DirEntry, error) {
		return nil, &fs.PathError{Op: "open", Path: d, Err: fs.ErrNotExist}
	})

	if err := repairPEPDirContents(filepath.Join(t.TempDir(), "audit")); err != nil {
		t.Fatalf("a missing dir must be skipped: %v", err)
	}
	if len(log.chownCalls) != 0 {
		t.Fatalf("no chown may follow a missing dir, got %v", log.chownCalls)
	}
}

// errDirEntry is an fs.DirEntry whose Info() fails — an entry that vanished
// between ReadDir and Info (the PEP writes these dirs live).
type errDirEntry struct{ name string }

func (e errDirEntry) Name() string               { return e.name }
func (e errDirEntry) IsDir() bool                { return false }
func (e errDirEntry) Type() fs.FileMode          { return 0 }
func (e errDirEntry) Info() (os.FileInfo, error) { return nil, fs.ErrNotExist }

// Entries already owned by 10003:10003 are never re-chowned (a redundant
// chown on a PEP-owned file fails with EPERM once CAP_CHOWN is dropped);
// foreign-owned strays are handed to the PEP user; raced entries are skipped.
func TestRepairPEPDirSkipsPEPOwnedFilesAndChownsStrays(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ca-pub")
	setPEPDirMode(t, dir, 0o755)

	log := &pepCallLog{}
	swapPEPHooks(t, log, false)
	swapPEPReadDir(t, func(d string) ([]fs.DirEntry, error) {
		return []fs.DirEntry{
			fakeDirEntry{&fakeFileInfo{name: "mitmproxy-ca-cert.pem", st: &syscall.Stat_t{Uid: PEPUID, Gid: PEPGID}}},
			fakeDirEntry{&fakeFileInfo{name: "stray.txt", st: &syscall.Stat_t{Uid: 0, Gid: 0}}},
			fakeDirEntry{&fakeFileInfo{name: "half-owned.txt", st: &syscall.Stat_t{Uid: PEPUID, Gid: 54321}}},
			errDirEntry{name: "gone-midway.txt"},
		}, nil
	})

	if err := repairPEPDirContents(dir); err != nil {
		t.Fatalf("repair must not fail on raced entries: %v", err)
	}
	// The fully PEP-owned cert is skipped; both the foreign stray AND the
	// half-owned file (uid 10003 but a foreign gid) are handed to the PEP
	// user; the raced entry is skipped without a chown.
	if len(log.chownCalls) != 2 {
		t.Fatalf("exactly the stray and the half-owned file must be chowned, got %v", log.chownCalls)
	}
	got := map[string]bool{filepath.Base(log.chownCalls[0]): true, filepath.Base(log.chownCalls[1]): true}
	if !got["stray.txt"] || !got["half-owned.txt"] {
		t.Fatalf("stray.txt and half-owned.txt must be chowned, got %v", log.chownCalls)
	}
}

// Real-filesystem pass: an empty dir repairs to a no-op; a real file owned by
// the test user is a stray and gets the (hooked) chown.
func TestRepairPEPDirRealDirChownsForeignFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "audit")
	setPEPDirMode(t, dir, 0o755)

	log := &pepCallLog{}
	swapPEPHooks(t, log, false)
	// No ReadDir/Stat hooks: real syscalls exercise Info().Sys() on a real file.

	if err := repairPEPDirContents(dir); err != nil {
		t.Fatalf("empty dir repair must be a no-op: %v", err)
	}
	if len(log.chownCalls) != 0 {
		t.Fatalf("empty dir must not chown, got %v", log.chownCalls)
	}

	if err := os.WriteFile(filepath.Join(dir, "audit_chain.jsonl"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := repairPEPDirContents(dir); err != nil {
		t.Fatalf("repair failed: %v", err)
	}
	if len(log.chownCalls) != 1 || filepath.Base(log.chownCalls[0]) != "audit_chain.jsonl" {
		t.Fatalf("the test-user-owned ledger file is a stray and must be chowned once, got %v", log.chownCalls)
	}
}

// ---- Hardening: symlink rejection, stricter-private skip, uid diagnostics ----

// A symlinked PEP state dir is refused outright. os.MkdirAll happily
// traverses a symlink-to-dir, so the Lstat gate is the only thing keeping the
// private CA key and the hash-chained audit ledger inside _pep instead of
// silently following a planted link. Even a symlink whose target already
// carries the exact required mode must fail closed.
func TestChmodPEPDirRejectsSymlink(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "outside")
	setPEPDirMode(t, target, 0o700)
	dir := filepath.Join(root, "ca-priv")
	if err := os.Symlink(target, dir); err != nil {
		t.Fatal(err)
	}

	log := &pepCallLog{}
	swapPEPHooks(t, log, false)

	err := chmodPEPDir(dir, 0o700)
	if err == nil {
		t.Fatal("a symlinked PEP state dir must fail closed even when the target already has the required mode")
	}
	if !strings.Contains(err.Error(), "chmod pep dir") || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("error must keep the chmod pep dir wording and name the symlink, got: %v", err)
	}
	if len(log.chmodCalls) != 0 {
		t.Fatalf("no chmod may be attempted through the link, got %v", log.chmodCalls)
	}
}

// A private dir (0700 wanted) that is stricter but MISSING owner bits (0500
// or 0000) is NOT containment-conforming: the PEP user could never write
// there, so silently accepting it would provision a PEP whose write probe
// refuses to start anyway. The repair is attempted — a runner-owned dir is
// widened to 0700, a 10003-owned dir fails closed with the uid diagnostic.
func TestChmodPEPDirRepairsStricterPrivateDir(t *testing.T) {
	for _, broken := range []os.FileMode{0o500, 0o000} {
		dir := filepath.Join(t.TempDir(), "ca-priv")
		setPEPDirMode(t, dir, broken)

		log := &pepCallLog{}
		// apply=true: the runner owns the fresh dir, so the repair lands.
		swapPEPHooks(t, log, true)

		if err := chmodPEPDir(dir, 0o700); err != nil {
			t.Fatalf("mode %04o must be repaired, got: %v", broken, err)
		}
		if len(log.chmodCalls) != 1 {
			t.Fatalf("mode %04o must take exactly one repair chmod, got %v", broken, log.chmodCalls)
		}
		fi, err := os.Stat(dir)
		if err != nil || fi.Mode().Perm() != 0o700 {
			t.Fatalf("mode %04o must repair to 0700, got %v/%v", broken, err, fi.Mode().Perm())
		}
	}
}

// The same broken-but-stricter private dir on a foreign-owned (10003) path
// cannot be repaired without CAP_FOWNER: fail closed with the uid diagnostic.
func TestChmodPEPDirStricterPrivateDirFailsClosedOnForeignOwner(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ca-priv")
	setPEPDirMode(t, dir, 0o500)

	log := &pepCallLog{}
	swapPEPHooks(t, log, false) // simulate the live EPERM on a 10003-owned dir

	err := chmodPEPDir(dir, 0o700)
	if err == nil {
		t.Fatal("a 0500 ca-priv the runner cannot repair must fail closed")
	}
	if !errors.Is(err, pepHookError) {
		t.Fatalf("the underlying chmod error must be preserved, got: %v", err)
	}
	if len(log.chmodCalls) != 1 {
		t.Fatalf("exactly one repair attempt, got %v", log.chmodCalls)
	}
	for _, want := range []string{"chmod pep dir", "0500", "0700", "uid"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("diagnostic must contain %q, got: %v", want, err)
		}
	}
}

// The widened EPERM failure keeps the operator-facing wording and names the
// actual mode, the wanted mode, and the owner uid, so a uid/permission
// mismatch on a non-conforming 10003-owned dir is diagnosable from the log
// alone instead of a bare "operation not permitted".
func TestChmodPEPDirEPERMDiagnosticNamesModeAndOwner(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ca-priv")
	setPEPDirMode(t, dir, 0o777) // containment breach: group/world bits set

	log := &pepCallLog{}
	swapPEPHooks(t, log, false)

	err := chmodPEPDir(dir, 0o700)
	if err == nil {
		t.Fatal("a 0777 ca-priv must fail closed")
	}
	if !errors.Is(err, pepHookError) {
		t.Fatalf("the underlying chmod error must be preserved, got: %v", err)
	}
	for _, want := range []string{"chmod pep dir", "ca-priv", "0777", "0700", "uid"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("diagnostic must contain %q, got: %v", want, err)
		}
	}
	if len(log.chmodCalls) != 1 {
		t.Fatalf("the repair must be attempted exactly once, got %v", log.chmodCalls)
	}
}

// The full provisioning path refuses a symlinked state dir and stops before
// chowning anything into it.
func TestEnsurePEPStateDirsFailsClosedOnSymlink(t *testing.T) {
	root := t.TempDir()
	// Pre-create the first two dirs with their exact modes so the audit
	// symlink is the first failure regardless of the test umask.
	setPEPDirMode(t, filepath.Join(root, "ca-priv"), 0o700)
	setPEPDirMode(t, filepath.Join(root, "ca-pub"), 0o755)
	target := filepath.Join(root, "target")
	setPEPDirMode(t, target, 0o755)
	if err := os.Symlink(target, filepath.Join(root, "audit")); err != nil {
		t.Fatal(err)
	}

	log := &pepCallLog{}
	swapPEPHooks(t, log, false)

	err := ensurePEPStateDirs(root)
	if err == nil || !strings.Contains(err.Error(), "chmod pep dir") || !strings.Contains(err.Error(), "audit") {
		t.Fatalf("symlinked state dir must fail closed on provisioning, got: %v", err)
	}
	for _, path := range log.chownCalls {
		if filepath.Base(path) == "audit" {
			t.Fatalf("nothing may be chowned through the symlinked audit dir, got %v", log.chownCalls)
		}
	}
}

// ensurePEPStateDirs passes audit 0755 (the artex API server reads the ledger
// through its read-only egress-audit mount, so audit can NOT be unified to
// 0700). A pre-existing audit dir left at 0700 and owned by the PEP user —
// containment-safe but wider-mode-incompatible — cannot be repaired by the
// runner (no CAP_FOWNER): provisioning fails closed with the chmod pep dir
// diagnostic naming both modes and the owner uid, instead of silently
// accepting a mode the audit-verify path cannot traverse.
func TestEnsurePEPStateDirsAuditDriftFailsClosed(t *testing.T) {
	root := t.TempDir()
	// Pre-create the first two dirs with their exact modes so the drifted
	// audit dir is the first failure regardless of the test umask.
	setPEPDirMode(t, filepath.Join(root, "ca-priv"), 0o700)
	setPEPDirMode(t, filepath.Join(root, "ca-pub"), 0o755)
	// The live-target shape: audit at 0700 owned by 10003:10003 (simulated by
	// the EPERM hook — a foreign-owned dir under a cap_drop: ALL runner).
	setPEPDirMode(t, filepath.Join(root, "audit"), 0o700)

	log := &pepCallLog{}
	swapPEPHooks(t, log, false)

	err := ensurePEPStateDirs(root)
	if err == nil {
		t.Fatal("a 0700 audit dir that cannot be widened to 0755 must fail closed")
	}
	if !errors.Is(err, pepHookError) {
		t.Fatalf("the underlying chmod error must be preserved, got: %v", err)
	}
	for _, want := range []string{"chmod pep dir", "audit", "0700", "0755", "uid"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("diagnostic must contain %q, got: %v", want, err)
		}
	}
	if len(log.chmodCalls) != 1 || filepath.Base(log.chmodCalls[0]) != "audit" {
		t.Fatalf("exactly one repair attempt on audit, got %v", log.chmodCalls)
	}
}

// The conforming audit shape (0755) never trips the diagnostic: setup on
// already-correct dirs stays a clean no-op under the EPERM hook.
func TestEnsurePEPStateDirsConformingAuditPasses(t *testing.T) {
	root := t.TempDir()
	for _, want := range []struct {
		name string
		mode os.FileMode
	}{{"ca-priv", 0o700}, {"ca-pub", 0o755}, {"audit", 0o755}} {
		setPEPDirMode(t, filepath.Join(root, want.name), want.mode)
	}

	log := &pepCallLog{}
	swapPEPHooks(t, log, false)

	if err := ensurePEPStateDirs(root); err != nil {
		t.Fatalf("conforming PEP state dirs must be an idempotent no-op: %v", err)
	}
	if len(log.chmodCalls) != 0 {
		t.Fatalf("no chmod may run on conforming dirs, got %v", log.chmodCalls)
	}
}
