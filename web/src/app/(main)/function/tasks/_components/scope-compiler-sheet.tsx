"use client";

import * as React from "react";

import { CopyIcon, RefreshCwIcon, ShieldCheckIcon } from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import {
  Sheet,
  SheetClose,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { Spinner } from "@/components/ui/spinner";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { ApiError, api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";

import {
  initialScopeCompilerState,
  parsePatternLines,
  SCOPE_COMPILE_PLATFORMS,
  type ScopeCompilerMode,
  scopeCompilerReducer,
  shortSha,
} from "../_state/scope-compiler.reducer";

// ScopeCompilerSheet (PR13): the Scope Compiler drawer on /function/tasks. Two
// modes mirror the backend's scope-compile parity — Program Handle (handle +
// optional platform selector) and Manual Pattern (--domain parity). A successful
// compile shows the sealed manifest summary (SHA-256, allow/exclude counts,
// auth_mode, auth fallback warning) and refreshes the Compiled Scope Manifests
// list, whose rows offer the one-click "Start Task with Manifest" handoff.
export function ScopeCompilerSheet({
  open,
  onOpenChange,
  onStartTaskWithManifest,
  onCompiled,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onStartTaskWithManifest: (manifestId: string) => void;
  /** Fired after a successful compile so parents can refresh their own manifest lists. */
  onCompiled?: () => void;
}) {
  const [state, dispatch] = React.useReducer(scopeCompilerReducer, initialScopeCompilerState);
  const { mode, handle, platform, patterns, excludes, label, manifests, result } = state;
  const { pending: compiling } = state.requests.compile;

  const loadManifests = React.useCallback(
    () => api.scopeManifests().then((r) => dispatch({ type: "manifestsLoaded", manifests: r.manifests })),
    [],
  );

  React.useEffect(() => {
    if (!open) return;
    // Opening gives a fresh compile view (the reducer clears the stale result and
    // error but keeps the typed inputs) and refreshes the manifest list.
    dispatch({ type: "openChanged", open: true });
    loadManifests().catch(() => dispatch({ type: "manifestsLoaded", manifests: [] }));
  }, [open, loadManifests]);

  function copySha() {
    if (!result) return;
    navigator.clipboard?.writeText(result.manifest_sha256).then(
      () => toast.success(t("Manifest SHA-256 copied")),
      () => {
        // Clipboard unavailable or the write was rejected; keep the sheet usable.
      },
    );
  }

  async function compile() {
    // Client-side form checks mirror what the backend would reject with 400, so
    // the operator sees the problem at the field instead of an API round-trip.
    if (mode === "handle" && !handle.trim()) {
      dispatch({ type: "compileFailed", error: t("Enter a program handle first"), code: "" });
      return;
    }
    if (mode === "patterns" && parsePatternLines(patterns).length === 0) {
      dispatch({ type: "compileFailed", error: t("Add at least one allow pattern"), code: "" });
      return;
    }
    dispatch({ type: "request/started", key: "compile" });
    try {
      const input =
        mode === "handle"
          ? { handle: handle.trim(), platform: platform || undefined }
          : {
              handle: label.trim() || undefined,
              patterns: parsePatternLines(patterns),
              excludes: parsePatternLines(excludes),
              platform: "manual",
            };
      const compiled = await api.scopeCompile(input);
      dispatch({ type: "compiled", result: compiled });
      onCompiled?.();
      await loadManifests().catch(() => {
        // The compile succeeded; a transient list refresh failure retries on reopen.
      });
    } catch (e) {
      // Inline, code-aware failure display: a 502 SCOPE_COMPILER_TAMPERED is the
      // fail-closed signal and gets its own explanation instead of a toast.
      dispatch({
        type: "compileFailed",
        error: (e as Error).message,
        code: e instanceof ApiError ? (e.code ?? "") : "",
      });
    } finally {
      dispatch({ type: "request/finished", key: "compile" });
    }
  }

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="w-full! max-w-none! gap-0 p-0 sm:w-[45vw]! sm:max-w-[45vw]!">
        <SheetHeader className="border-b p-6">
          <SheetTitle className="flex items-center gap-2">
            <ShieldCheckIcon className="size-4 text-emerald-500" /> {t("Scope Compiler")}
          </SheetTitle>
          <SheetDescription>{t("Compile a sealed scope manifest, then start a task bound to it.")}</SheetDescription>
        </SheetHeader>

        <div className="flex-1 overflow-y-auto p-6">
          <div className="grid gap-5">
            {state.errorCode !== "" && (
              <Alert variant={state.errorCode === "SCOPE_COMPILER_TAMPERED" ? "destructive" : "default"}>
                <AlertTitle>{t("Compile failed")}</AlertTitle>
                <AlertDescription>
                  {state.errorCode === "SCOPE_COMPILER_TAMPERED"
                    ? t(
                        "The compiler output failed hash verification and was discarded (fail closed). Nothing was recorded; retry, and if it repeats, the scope-compiler deployment may be compromised.",
                      )
                    : state.errorMessage}
                </AlertDescription>
              </Alert>
            )}

            <Tabs value={mode} onValueChange={(v) => dispatch({ type: "modeChanged", mode: v as ScopeCompilerMode })}>
              <TabsList>
                <TabsTrigger value="handle">{t("Program handle")}</TabsTrigger>
                <TabsTrigger value="patterns">{t("Manual patterns")}</TabsTrigger>
              </TabsList>
            </Tabs>

            {mode === "handle" ? (
              <div className="grid gap-2">
                <Label htmlFor="scope-handle">{t("Program handle")}</Label>
                <Input
                  id="scope-handle"
                  className="font-mono"
                  placeholder={t("e.g. acme-org or https://hackerone.com/acme")}
                  value={handle}
                  onChange={(e) => dispatch({ type: "fieldChanged", patch: { handle: e.target.value } })}
                />
                <Label htmlFor="scope-platform">{t("Platform (optional)")}</Label>
                <NativeSelect
                  id="scope-platform"
                  value={platform}
                  onChange={(e) => dispatch({ type: "fieldChanged", patch: { platform: e.target.value } })}
                >
                  <NativeSelectOption value="">{t("Auto-detect from handle")}</NativeSelectOption>
                  {SCOPE_COMPILE_PLATFORMS.map((p) => (
                    <NativeSelectOption key={p} value={p}>
                      {p}
                    </NativeSelectOption>
                  ))}
                </NativeSelect>
                <p className="text-muted-foreground text-xs">
                  {t(
                    "The compiler fetches the program scope from the platform, compiles the allow/exclude patterns, and seals the manifest with a SHA-256 hash.",
                  )}
                </p>
              </div>
            ) : (
              <div className="grid gap-2">
                <Label htmlFor="scope-label">{t("Program handle (label, optional)")}</Label>
                <Input
                  id="scope-label"
                  className="font-mono"
                  placeholder={t("e.g. acme-org (recorded with the manifest)")}
                  value={label}
                  onChange={(e) => dispatch({ type: "fieldChanged", patch: { label: e.target.value } })}
                />
                <Label htmlFor="scope-patterns">{t("Allow patterns (one per line)")}</Label>
                <Textarea
                  id="scope-patterns"
                  className="min-h-28 font-mono"
                  placeholder={"*.example.com\napi.example.com"}
                  value={patterns}
                  onChange={(e) => dispatch({ type: "fieldChanged", patch: { patterns: e.target.value } })}
                />
                <Label htmlFor="scope-excludes">{t("Exclude patterns (one per line)")}</Label>
                <Textarea
                  id="scope-excludes"
                  className="min-h-20 font-mono"
                  placeholder={"out-of-scope.example.com"}
                  value={excludes}
                  onChange={(e) => dispatch({ type: "fieldChanged", patch: { excludes: e.target.value } })}
                />
                <p className="text-muted-foreground text-xs">
                  {t(
                    'Manual --domain parity: wildcards, CIDRs, and host:path prefixes are supported; the platform is recorded as "manual".',
                  )}
                </p>
              </div>
            )}

            {result && (
              <div className="grid gap-2 rounded-lg border p-3">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="min-w-0 flex-1 truncate text-sm font-medium">
                    {result.program_name || result.program_handle}
                  </span>
                  <Badge variant="secondary">{result.platform}</Badge>
                  <Badge variant="outline">{result.auth_mode}</Badge>
                </div>
                <div className="flex items-center gap-1 font-mono text-xs">
                  <span className="text-muted-foreground">{t("SHA-256")}</span>
                  <span title={result.manifest_sha256}>{shortSha(result.manifest_sha256)}</span>
                  <Button
                    size="icon-xs"
                    variant="ghost"
                    onClick={copySha}
                    aria-label={t("Copy full SHA-256")}
                    title={t("Copy full SHA-256")}
                  >
                    <CopyIcon />
                  </Button>
                </div>
                <div className="flex flex-wrap items-center gap-3 text-muted-foreground text-xs">
                  <span>{t("Allow patterns: {count}", { count: result.allow_count })}</span>
                  <span>{t("Exclude patterns: {count}", { count: result.exclude_count })}</span>
                  {result.drift_count > 0 && (
                    <span className="text-amber-600 dark:text-amber-400">
                      {t("Drift warnings: {count}", { count: result.drift_count })}
                    </span>
                  )}
                </div>
                {result.auth_fallback_reason && (
                  <p className="text-xs text-amber-600 dark:text-amber-400">
                    {t("Auth fallback: {reason}", { reason: result.auth_fallback_reason })}
                  </p>
                )}
              </div>
            )}

            <div className="grid gap-2 border-t pt-4">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-medium">{t("Compiled scope manifests")}</h3>
                <Button
                  size="icon-xs"
                  variant="ghost"
                  onClick={() =>
                    void loadManifests().catch(() => {
                      // Keep the currently listed manifests; the next refresh retries.
                    })
                  }
                  aria-label={t("Refresh")}
                >
                  <RefreshCwIcon />
                </Button>
              </div>
              {manifests.length === 0 ? (
                <p className="text-muted-foreground text-xs">{t("No manifests compiled yet.")}</p>
              ) : (
                <div className="grid gap-1.5">
                  {manifests.map((m) => (
                    <div key={m.id} className="flex items-center gap-2 rounded-md border px-2 py-1.5 text-xs">
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-1.5">
                          <span className="truncate font-medium">{m.program_handle}</span>
                          <Badge variant="outline">{m.platform}</Badge>
                        </div>
                        <div className="font-mono text-muted-foreground">
                          {shortSha(m.manifest_sha256)} · {m.allow_count}/{m.exclude_count} ·{" "}
                          {formatShortDateTime(m.compiled_at, { seconds: false })}
                        </div>
                      </div>
                      <Button size="sm" variant="outline" onClick={() => onStartTaskWithManifest(m.id)}>
                        {t("Start Task")}
                      </Button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>

        <SheetFooter className="flex-row justify-end gap-2 border-t p-4">
          <SheetClose asChild>
            <Button variant="outline">{t("Close")}</Button>
          </SheetClose>
          <Button onClick={compile} disabled={compiling}>
            {compiling && <Spinner data-icon="inline-start" />}
            {compiling ? t("Compiling…") : t("Compile scope")}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}
