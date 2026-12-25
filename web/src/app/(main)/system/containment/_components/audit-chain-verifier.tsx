"use client";

import * as React from "react";

import { useQuery } from "@tanstack/react-query";
import { Loader2Icon, ScrollTextIcon } from "lucide-react";

import { CopyButton } from "@/components/copy-button";
import { StatusBadge } from "@/components/status-badge";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { t } from "@/i18n";
import { ApiError, api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";
import { queryKeys } from "@/lib/query/keys";
import type { AuditChainVerify, Task } from "@/lib/types";

// AuditChainVerifier (PR5 UI fragment / PR17 Screen 5): pick a task, run the PEP
// hash-chain verification once, and render the full result — valid/tampered
// status, entry count, per-plane decision counts, tip hash, sealed manifest
// hashes, the first bad line — with a fail-closed "compromised" banner whenever
// tampered is true.
export function AuditChainVerifier() {
  const tasksQuery = useQuery({ queryKey: queryKeys.tasks(), queryFn: () => api.tasks().then((r) => r.tasks) });
  const tasks = tasksQuery.data ?? [];

  const [taskId, setTaskId] = React.useState("");
  const [verifying, setVerifying] = React.useState(false);
  const [result, setResult] = React.useState<AuditChainVerify | null>(null);
  const [notFound, setNotFound] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);

  async function verify() {
    if (!taskId || verifying) return;
    setVerifying(true);
    setError(null);
    setNotFound(false);
    setResult(null);
    try {
      const r = await api.auditVerify(taskId);
      setResult(r);
    } catch (e) {
      if (e instanceof ApiError && e.status === 404) {
        setNotFound(true);
      } else {
        setError((e as Error).message);
      }
    } finally {
      setVerifying(false);
    }
  }

  const planes = Object.entries(result?.counts ?? {});
  const manifests = result?.manifest_sha256s ?? [];

  return (
    <Card className="gap-3">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <ScrollTextIcon className="size-4" />
          {t("Task audit chain verifier")}
        </CardTitle>
        <CardDescription>
          {t(
            "Recompute the task's PEP audit-ledger hash chain (http / dns / l4 decisions) and compare the tip hash. A broken chain means the recorded egress history can no longer be trusted.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="flex flex-wrap items-center gap-2">
          <Select value={taskId} onValueChange={setTaskId}>
            <SelectTrigger className="w-full max-w-md" aria-label={t("Task")}>
              <SelectValue placeholder={t("Select a task")} />
            </SelectTrigger>
            <SelectContent position="popper">
              <SelectGroup>
                {tasks.map((task: Task) => (
                  <SelectItem key={task.id} value={task.id}>
                    #{task.id} {task.name?.trim() || task.description || t("Untitled task")}
                  </SelectItem>
                ))}
              </SelectGroup>
            </SelectContent>
          </Select>
          <Button onClick={() => void verify()} disabled={!taskId || verifying}>
            {verifying ? <Loader2Icon className="animate-spin" /> : <ScrollTextIcon />}
            {verifying ? t("Verifying…") : t("Verify Audit Chain")}
          </Button>
        </div>

        {tasksQuery.isPending && <p className="text-muted-foreground text-sm">{t("Loading tasks…")}</p>}

        {result && (
          <div className="space-y-3">
            {result.tampered && (
              <Alert variant="destructive">
                <AlertDescription className="font-medium">
                  {t("Compromised — treat run as compromised")}
                </AlertDescription>
              </Alert>
            )}
            <div className="flex flex-wrap items-center gap-2">
              <StatusBadge domain="auditChain" value={result.valid ? "valid" : "tampered"} dot />
              <Badge variant="outline">{t("Entries: {count}", { count: result.entries })}</Badge>
              <Badge variant="outline">
                {t("Verified at {time}", { time: formatShortDateTime(result.verified_at) })}
              </Badge>
            </div>
            {planes.length > 0 && (
              <div className="grid gap-2 sm:grid-cols-3">
                {planes.map(([plane, count]) => (
                  <div key={plane} className="rounded-lg border px-3 py-2">
                    <p className="font-mono text-xs uppercase">{plane}</p>
                    <p className="font-semibold text-sm tabular-nums">{count}</p>
                  </div>
                ))}
              </div>
            )}
            {result.tip_hash && (
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="text-muted-foreground">{t("Head hash")}</span>
                <code className="rounded bg-muted px-1.5 py-0.5 font-mono">{result.tip_hash}</code>
                <CopyButton text={result.tip_hash} size="xs" variant="ghost" />
              </div>
            )}
            {manifests.length > 0 && (
              <div className="text-xs">
                <span className="text-muted-foreground">
                  {t("Sealed scope manifests · {count}", { count: manifests.length })}
                </span>
                <ul className="mt-1 space-y-0.5">
                  {manifests.map((sha) => (
                    <li key={sha} className="min-w-0">
                      <code className="break-all rounded bg-muted px-1.5 py-0.5 font-mono">{sha}</code>
                    </li>
                  ))}
                </ul>
              </div>
            )}
            {result.failed_line != null && (
              <p className="text-destructive text-xs">{t("First bad line: {line}", { line: result.failed_line })}</p>
            )}
            {result.error?.trim() && <p className="text-destructive text-xs">{result.error}</p>}
          </div>
        )}

        {notFound && (
          <p className="text-muted-foreground text-sm">
            {t("No audit ledger yet: the PEP writes it once the task's egress proxy records its first decision.")}
          </p>
        )}
        {error && <p className="text-destructive text-sm">{error}</p>}
      </CardContent>
    </Card>
  );
}
