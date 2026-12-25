"use client";

import * as React from "react";

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { RefreshCwIcon } from "lucide-react";

import { StatusBadge } from "@/components/status-badge";
import { Button } from "@/components/ui/button";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { t } from "@/i18n";
import { ApiError, api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";
import { queryKeys } from "@/lib/query/keys";

// AuditChainBadge (PR14): the PEP audit-chain integrity badge in the task header.
// States: "Audit valid" (green, with entry count + short head hash), "Audit
// tampered" (red, high visibility, details in the popover), "No audit ledger"
// (muted, the 404 case) and "Audit unavailable" (any other failure). Refreshes
// on demand and every 5s while the task is running; budget-style SSE handling is
// not needed here because ledger writes lag the activity stream anyway.
export function AuditChainBadge({ taskId, live = false }: { taskId: string; live?: boolean }) {
  const queryClient = useQueryClient();
  const verify = useQuery({
    queryKey: queryKeys.taskAuditVerify(taskId),
    queryFn: () => api.auditVerify(taskId),
    refetchInterval: live ? 5000 : false,
    retry: false,
  });

  const data = verify.data;
  const notFound = verify.error instanceof ApiError && verify.error.status === 404;
  // Before the first answer there is nothing trustworthy to show — a flash of the
  // muted badge on every task switch reads as a false alarm.
  if (verify.isPending) return null;
  const state = data ? (data.valid ? "valid" : "tampered") : notFound ? "none" : "error";
  const counts = data?.counts ?? {};
  const countsLabel = Object.entries(counts)
    .map(([key, value]) => `${key}: ${value}`)
    .join(" · ");

  return (
    <div className="inline-flex items-center gap-1">
      <Popover>
        <PopoverTrigger asChild>
          <button type="button" className="inline-flex items-center gap-1.5" aria-label={t("Audit chain integrity")}>
            <StatusBadge domain="auditChain" value={state} dot />
            {data && (
              <span className="text-muted-foreground text-[11px] tabular-nums">
                {data.entries} · {shortHash(data.tip_hash)}
              </span>
            )}
          </button>
        </PopoverTrigger>
        <PopoverContent align="start" className="w-80 gap-1.5 text-xs">
          <p className="font-medium">{t("PEP audit chain verification")}</p>
          {data ? (
            <>
              <p className="text-muted-foreground">
                {t("Entries: {count}", { count: data.entries })}
                {countsLabel ? ` · ${countsLabel}` : ""}
              </p>
              {data.tip_hash && (
                <p className="text-muted-foreground break-all font-mono">
                  {t("Head hash: {hash}", { hash: data.tip_hash })}
                </p>
              )}
              {data.failed_line != null && (
                <p className="text-destructive">{t("First bad line: {line}", { line: data.failed_line })}</p>
              )}
              {data.error && <p className="text-destructive">{data.error}</p>}
              <p className="text-muted-foreground">
                {t("Verified at {time}", { time: formatShortDateTime(data.verified_at) })}
              </p>
              {state === "tampered" && (
                <p className="text-destructive">
                  {t(
                    "The hash chain is broken: the recorded egress history can no longer be trusted. Investigate before using this task's audit trail as evidence.",
                  )}
                </p>
              )}
            </>
          ) : notFound ? (
            <p className="text-muted-foreground">
              {t("No audit ledger yet: the PEP writes it once the task's egress proxy records its first decision.")}
            </p>
          ) : (
            <p className="text-destructive">{(verify.error as Error | null)?.message ?? t("Audit unavailable")}</p>
          )}
        </PopoverContent>
      </Popover>
      {/* Sibling of the trigger, never nested inside it: <button> inside <button> is invalid HTML. */}
      <Button
        size="icon-xs"
        variant="ghost"
        aria-label={t("Verify audit chain now")}
        onClick={() => {
          void queryClient.invalidateQueries({ queryKey: queryKeys.taskAuditVerify(taskId) });
        }}
      >
        <RefreshCwIcon className={verify.isFetching ? "animate-spin" : undefined} />
      </Button>
    </div>
  );
}

// shortHash renders the chain's head hash as an 8-char prefix; empty stays a dash.
function shortHash(hash: string | undefined): string {
  return hash ? hash.slice(0, 8) : "—";
}
