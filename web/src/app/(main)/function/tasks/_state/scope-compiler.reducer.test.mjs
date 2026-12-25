import {
  initialScopeCompilerState,
  parsePatternLines,
  scopeCompilerReducer,
  shortSha,
} from "./scope-compiler.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialScopeCompilerState) => actions.reduce(scopeCompilerReducer, state);

test("compiler starts closed in handle mode with no result and no manifests", () => {
  assert.equal(initialScopeCompilerState.open, false);
  assert.equal(initialScopeCompilerState.mode, "handle");
  assert.equal(initialScopeCompilerState.result, null);
  assert.equal(initialScopeCompilerState.manifests.length, 0);
});

test("opening clears the stale result and error but keeps the typed inputs", () => {
  const busy = reduce([
    { type: "openChanged", open: true },
    { type: "fieldChanged", patch: { handle: "acme-org" } },
    { type: "compiled", result: { id: "m1", program_handle: "acme-org", manifest_sha256: "a".repeat(64) } },
    { type: "openChanged", open: false },
    { type: "compileFailed", error: "boom", code: "SCOPE_COMPILER_FAILED" },
    { type: "openChanged", open: true },
  ]);
  assert.equal(busy.open, true);
  assert.equal(busy.result, null, "a fresh view never shows the previous compile");
  assert.equal(busy.errorCode, "");
  assert.equal(busy.handle, "acme-org", "inputs survive reopen for a one-click recompile");
});

test("modeChanged switches modes and drops the other mode's result", () => {
  const s = reduce([
    { type: "openChanged", open: true },
    { type: "compiled", result: { manifest_sha256: "b".repeat(64) } },
    { type: "modeChanged", mode: "patterns" },
  ]);
  assert.equal(s.mode, "patterns");
  assert.equal(s.result, null);
});

test("fieldChanged retracts a previous compile failure", () => {
  const failed = reduce([{ type: "compileFailed", error: "compile failed", code: "SCOPE_COMPILER_FAILED" }]);
  assert.equal(failed.errorCode, "SCOPE_COMPILER_FAILED");
  const edited = reduce([{ type: "fieldChanged", patch: { handle: "acme" } }], failed);
  assert.equal(edited.errorCode, "");
  assert.equal(edited.errorMessage, "");
  assert.equal(edited.handle, "acme");
});

test("compileFailed keeps the previous result visible next to the error", () => {
  const compiled = reduce([{ type: "compiled", result: { manifest_sha256: "c".repeat(64) } }]);
  const failed = reduce([{ type: "compileFailed", error: "502 tampered", code: "SCOPE_COMPILER_TAMPERED" }], compiled);
  assert.equal(failed.errorCode, "SCOPE_COMPILER_TAMPERED");
  assert.ok(failed.result, "the last verified manifest stays usable");
});

test("parsePatternLines trims, drops empties, and dedupes preserving order", () => {
  assert.deepEqual(parsePatternLines("*.example.com\n\n  api.example.com  \n*.example.com"), [
    "*.example.com",
    "api.example.com",
  ]);
  assert.deepEqual(parsePatternLines("a\r\nb\r\nc"), ["a", "b", "c"]);
  assert.deepEqual(parsePatternLines("   \n"), []);
  assert.deepEqual(parsePatternLines(""), []);
});

test("shortSha truncates with an ellipsis and keeps short hashes verbatim", () => {
  assert.equal(shortSha("a".repeat(64)), `${"a".repeat(12)}…`);
  assert.equal(shortSha("abc123"), "abc123");
  assert.equal(shortSha("a".repeat(64), 64).length, 64);
});
