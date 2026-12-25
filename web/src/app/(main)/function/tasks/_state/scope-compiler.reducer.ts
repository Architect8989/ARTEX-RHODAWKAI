import {
  createRequests,
  isRequestAction,
  type RequestAction,
  type Requests,
  requestReducer,
} from "@/lib/reducers/request";
import { setSlice } from "@/lib/reducers/slice";
import type { ScopeCompileResult, ScopeManifest } from "@/lib/types";

// ScopeCompilerSheet state (PR13): the two compile modes mirror the backend's
// scope-compile parity — Program Handle mode (handle + optional platform selector,
// matching scopeCompilePlatformAllowlist minus "manual") and Manual Pattern mode
// (--domain parity: multiline allow/exclude patterns with an optional handle label,
// sent with platform "manual").

export type ScopeCompilerMode = "handle" | "patterns";

export type ScopeCompilerRequest = "compile" | "manifests";

export type ScopeCompilerState = {
  open: boolean;
  mode: ScopeCompilerMode;
  // Program Handle mode.
  handle: string;
  /** Platform selector; "" = omit the field and let the compiler auto-detect. */
  platform: string;
  // Manual Pattern mode (--domain parity).
  /** Allow patterns, one per line (multiline input). */
  patterns: string;
  /** Exclude patterns, one per line (multiline input). */
  excludes: string;
  /** Optional handle label recorded with a pattern-mode manifest. */
  label: string;
  requests: Requests<ScopeCompilerRequest>;
  /** The verified compile summary of the last successful compile; null until then. */
  result: ScopeCompileResult | null;
  /** Machine-readable failure of the last compile (e.g. SCOPE_COMPILER_TAMPERED); "" = none. */
  errorCode: string;
  errorMessage: string;
  /** Compiled manifests (GET /api/scope/manifests), newest first. */
  manifests: ScopeManifest[];
};

// Platforms the backend accepts on the request (server/scope_compile.go
// scopeCompilePlatformAllowlist). "manual" is reserved for pattern mode, so the
// handle-mode selector lists only the real bug-barance platforms.
export const SCOPE_COMPILE_PLATFORMS = ["hackerone", "bugcrowd", "intigriti", "yeswehack"] as const;

export const initialScopeCompilerState: ScopeCompilerState = {
  open: false,
  mode: "handle",
  handle: "",
  platform: "",
  patterns: "",
  excludes: "",
  label: "",
  requests: createRequests(["compile", "manifests"]),
  result: null,
  errorCode: "",
  errorMessage: "",
  manifests: [],
};

export type ScopeCompilerAction =
  | RequestAction<ScopeCompilerRequest>
  | { type: "openChanged"; open: boolean }
  | { type: "modeChanged"; mode: ScopeCompilerMode }
  | {
      type: "fieldChanged";
      patch: Partial<Pick<ScopeCompilerState, "handle" | "platform" | "patterns" | "excludes" | "label">>;
    }
  | { type: "compiled"; result: ScopeCompileResult }
  | { type: "compileFailed"; error: string; code: string }
  | { type: "errorCleared" }
  | { type: "manifestsLoaded"; manifests: ScopeManifest[] };

// parsePatternLines normalizes one multiline textarea into the patterns array the
// compile API expects: trim each line, drop empties, dedupe preserving order.
export function parsePatternLines(text: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const line of text.split(/\r?\n/)) {
    const value = line.trim();
    if (!value || seen.has(value)) continue;
    seen.add(value);
    out.push(value);
  }
  return out;
}

// shortSha truncates a manifest SHA-256 for display (the full hash stays
// copyable via the copy button).
export function shortSha(sha: string, keep = 12): string {
  return sha.length <= keep ? sha : `${sha.slice(0, keep)}…`;
}

export function scopeCompilerReducer(state: ScopeCompilerState, action: ScopeCompilerAction): ScopeCompilerState {
  if (isRequestAction<ScopeCompilerRequest>(action))
    return setSlice(state, "requests", requestReducer(state.requests, action));
  switch (action.type) {
    case "openChanged":
      if (action.open === state.open) return state;
      // Opening gives a fresh compile view (inputs are kept so a repeated compile
      // of the same program is one click away).
      return { ...state, open: action.open, result: null, errorCode: "", errorMessage: "" };
    case "modeChanged":
      // Switching modes discards the stale result of the other mode.
      return { ...state, mode: action.mode, result: null, errorCode: "", errorMessage: "" };
    case "fieldChanged":
      // Typing retracts a previous compile failure, mirroring the create sheet.
      return {
        ...state,
        ...action.patch,
        errorCode: "",
        errorMessage: "",
      };
    case "compiled":
      return { ...state, result: action.result, errorCode: "", errorMessage: "" };
    case "compileFailed":
      return { ...state, errorCode: action.code, errorMessage: action.error };
    case "errorCleared":
      return { ...state, errorCode: "", errorMessage: "" };
    case "manifestsLoaded":
      return { ...state, manifests: action.manifests };
  }
}
