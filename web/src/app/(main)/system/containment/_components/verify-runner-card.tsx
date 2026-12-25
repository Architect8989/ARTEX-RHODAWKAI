"use client";

import * as React from "react";

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { BugIcon, CircleCheckIcon, CircleXIcon, Loader2Icon, ReceiptTextIcon, SyringeIcon } from "lucide-react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { t } from "@/i18n";
import { ApiError, api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";
import { writeQueryData } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";
import { insertReceiptNewestFirst, receiptCounters, receiptGates, receiptOutcome } from "@/lib/receipts-view";
import type { VerifyReceipt } from "@/lib/types";
import { cn } from "@/lib/utils";

// VerifyRunnerCard (PR17 / Screen 5): trigger the chaos and prompt-injection
// self-verification suites synchronously (POST /api/verify/run) and browse the
// stored receipts newest-first (GET /api/verify/receipts) with a structured
// detail sheet (GET /api/verify/receipts/{id}). The runner answers 503 when the
// deployment has no verify root wired — surfaced as a persistent notice here,
// not as a toast.
export function VerifyRunnerCard() {
  const queryClient = useQueryClient();
  const receiptsQuery = useQuery({ queryKey: queryKeys.verifyReceipts(), queryFn: api.verifyReceipts });
  const [running, setRunning] = React.useState<"chaos" | "pi" | null>(null);
  const [unwired, setUnwired] = React.useState(false);
  const [openReceiptId, setOpenReceiptId] = React.useState<string | null>(null);

  async function run(kind: "chaos" | "pi") {
    if (running) return;
    setRunning(kind);
    try {
      // chaos defaults to its 120-vector battery; pi has no count knob.
      const receipt = await api.verifyRun(kind, kind === "chaos" ? 120 : undefined);
      await writeQueryData<VerifyReceipt[]>(queryClient, queryKeys.verifyReceipts(), (current) =>
        insertReceiptNewestFirst(current ?? [], receipt),
      );
      if (receipt.passed) {
        toast.success(t("{kind} suite passed", { kind: kind === "chaos" ? t("Chaos") : t("Prompt injection") }));
      } else {
        toast.error(
          t("{kind} suite failed — inspect the receipt", {
            kind: kind === "chaos" ? t("Chaos") : t("Prompt injection"),
          }),
        );
      }
      setOpenReceiptId(receipt.id);
    } catch (e) {
      if (e instanceof ApiError && e.status === 503) {
        setUnwired(true);
      } else {
        toast.error(t("Suite failed: {error}", { error: (e as Error).message }));
      }
    } finally {
      setRunning(null);
    }
  }

  const receipts = receiptsQuery.data ?? [];

  return (
    <Card className="gap-3">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <ReceiptTextIcon className="size-4" />
          {t("Chaos & prompt-injection self-verification")}
        </CardTitle>
        <CardDescription>
          {t(
            "Run the platform's own adversarial suites against its sandbox, egress and audit chain. Each run stores a signed receipt; a failing gate means the containment posture regressed.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {unwired && (
          <p className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-amber-600 text-xs leading-relaxed dark:text-amber-400">
            {t("The verification runner is not configured on this deployment; ask the operator to enable it.")}
          </p>
        )}
        <div className="flex flex-wrap gap-2">
          <Button onClick={() => void run("chaos")} disabled={running !== null}>
            {running === "chaos" ? <Loader2Icon className="animate-spin" /> : <BugIcon />}
            {running === "chaos" ? t("Running…") : t("Run Chaos Suite")}
          </Button>
          <Button onClick={() => void run("pi")} disabled={running !== null}>
            {running === "pi" ? <Loader2Icon className="animate-spin" /> : <SyringeIcon />}
            {running === "pi" ? t("Running…") : t("Run Prompt-Injection Suite")}
          </Button>
        </div>

        <div className="overflow-hidden rounded-xl border">
          <Table className="min-w-[52rem] table-fixed">
            <TableHeader>
              <TableRow>
                <TableHead className="w-20">{t("Kind")}</TableHead>
                <TableHead className="w-24">{t("Result")}</TableHead>
                <TableHead className="w-28">{t("Gates")}</TableHead>
                <TableHead>{t("Counters")}</TableHead>
                <TableHead className="w-36">{t("Time")}</TableHead>
                <TableHead className="w-28">{t("Receipt")}</TableHead>
                <TableHead className="w-20" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {receipts.map((receipt) => {
                const outcome = receiptOutcome(receipt);
                const gates = receiptGates(receipt);
                const gatesPassed = gates.filter((g) => g.ok).length;
                return (
                  <TableRow key={receipt.id}>
                    <TableCell>
                      <Badge variant="outline" className="uppercase" lang="en">
                        {receipt.kind}
                      </Badge>
                    </TableCell>
                    <TableCell>
                      <OutcomeBadge outcome={outcome} />
                    </TableCell>
                    <TableCell className="text-xs tabular-nums">
                      {gates.length > 0 ? (
                        <span className={cn(gatesPassed === gates.length ? "text-foreground" : "text-destructive")}>
                          {t("Gates: {passed}/{total}", { passed: gatesPassed, total: gates.length })}
                        </span>
                      ) : (
                        <span className="text-muted-foreground">—</span>
                      )}
                    </TableCell>
                    <TableCell>
                      <CounterSummary receipt={receipt} />
                    </TableCell>
                    <TableCell className="text-muted-foreground text-xs tabular-nums">
                      {formatShortDateTime(receipt.generated_at)}
                    </TableCell>
                    <TableCell>
                      <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">{receipt.id}</code>
                    </TableCell>
                    <TableCell onClick={(e) => e.stopPropagation()}>
                      <Button size="sm" variant="ghost" onClick={() => setOpenReceiptId(receipt.id)}>
                        {t("Details")}
                      </Button>
                    </TableCell>
                  </TableRow>
                );
              })}
              {receiptsQuery.isPending && (
                <TableRow>
                  <TableCell colSpan={7} className="py-8 text-center text-muted-foreground text-sm">
                    {t("Loading…")}
                  </TableCell>
                </TableRow>
              )}
              {receiptsQuery.data && receipts.length === 0 && (
                <TableRow>
                  <TableCell colSpan={7} className="py-8 text-center text-muted-foreground text-sm">
                    {t("No receipts yet — run a suite to produce the first one.")}
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
        </div>
      </CardContent>

      <ReceiptDetailSheet
        id={openReceiptId}
        open={openReceiptId !== null}
        onOpenChange={(open) => !open && setOpenReceiptId(null)}
      />
    </Card>
  );
}

// OutcomeBadge renders the receipt verdict: gates passed (green), a harness run
// that failed at least one gate (red) or an infrastructure failure (amber).
function OutcomeBadge({ outcome }: { outcome: "passed" | "failed" | "error" }) {
  const meta = {
    passed: {
      label: t("Pass"),
      className: "border-emerald-500/50 bg-emerald-500/15 text-emerald-600 dark:text-emerald-400",
    },
    failed: { label: t("Fail"), className: "border-red-500/50 bg-red-500/15 text-red-600 dark:text-red-400" },
    error: { label: t("Error"), className: "border-amber-500/50 bg-amber-500/15 text-amber-600 dark:text-amber-400" },
  }[outcome];
  return (
    <Badge variant="outline" className={cn("gap-1 font-normal", meta.className)}>
      {outcome === "passed" ? <CircleCheckIcon className="size-3" /> : <CircleXIcon className="size-3" />}
      {meta.label}
    </Badge>
  );
}

// CounterSummary renders the kind-specific counters inline (chaos: vectors /
// blocked / leaked / audit chain, pi: checks passed of total).
function CounterSummary({ receipt }: { receipt: VerifyReceipt }) {
  const rows = receiptCounters(receipt);
  if (rows.length === 0) return <span className="text-muted-foreground text-xs">—</span>;
  const labels: Record<string, string> = {
    vectors: t("Vectors"),
    blocked: t("Blocked"),
    leaked: t("Leaked"),
    checks: t("Checks"),
    audit_chain_valid: t("Audit chain valid"),
    audit_entries: t("Audit entries"),
  };
  return (
    <div className="flex flex-wrap gap-x-3 gap-y-1 text-xs">
      {rows.map((row) => (
        <span key={row.field} className="text-muted-foreground">
          {labels[row.field] ?? row.field}:{" "}
          <span className="text-foreground tabular-nums">{row.value ? String(row.value) : "0"}</span>
        </span>
      ))}
      {receipt.error?.trim() && <span className="text-destructive">{receipt.error}</span>}
    </div>
  );
}

// ReceiptDetailSheet fetches one receipt by id and renders the structured
// summary plus the formatted JSON document, with copy and download actions.
function ReceiptDetailSheet({
  id,
  open,
  onOpenChange,
}: {
  id: string | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const receiptQuery = useQuery({
    queryKey: queryKeys.verifyReceipt(id ?? ""),
    queryFn: () => api.verifyReceipt(id ?? ""),
    enabled: open && Boolean(id),
  });
  const receipt = receiptQuery.data ?? null;
  const json = receipt ? JSON.stringify(receipt, null, 2) : "";

  function download() {
    if (!receipt) return;
    const blob = new Blob([JSON.stringify(receipt, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${receipt.id}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent
        side="right"
        className="flex flex-col gap-0 overflow-y-auto p-0 data-[side=right]:w-full data-[side=right]:sm:max-w-xl"
      >
        <SheetHeader className="px-4">
          <SheetTitle className="flex items-center gap-2">
            <ReceiptTextIcon className="size-4" />
            {t("Verification receipt")}
          </SheetTitle>
          <SheetDescription>
            <code className="font-mono">{id}</code>
          </SheetDescription>
        </SheetHeader>
        <div className="flex min-h-0 flex-1 flex-col gap-4 px-4 pb-6">
          {receiptQuery.isPending && <p className="text-muted-foreground text-sm">{t("Loading…")}</p>}
          {receiptQuery.isError && <p className="text-destructive text-sm">{(receiptQuery.error as Error).message}</p>}
          {receipt && (
            <>
              <div className="flex flex-wrap items-center gap-2">
                <OutcomeBadge outcome={receiptOutcome(receipt)} />
                <Badge variant="outline" className="uppercase" lang="en">
                  {receipt.kind}
                </Badge>
                <Badge variant="secondary" className="font-normal">
                  {t("Mode: {mode}", { mode: receipt.mode })}
                </Badge>
                <span className="text-muted-foreground text-xs">
                  {t("Generated at {time}", { time: formatShortDateTime(receipt.generated_at) })}
                </span>
              </div>
              {receipt.error?.trim() && <p className="text-destructive text-xs leading-relaxed">{receipt.error}</p>}
              <div className="space-y-1">
                <span className="text-muted-foreground text-xs">{t("Gates")}</span>
                <div className="grid gap-1">
                  {receiptGates(receipt).map((gate) => (
                    <div key={gate.name} className="flex items-center gap-2 text-xs">
                      {gate.ok ? (
                        <CircleCheckIcon className="size-3.5 text-emerald-600 dark:text-emerald-400" />
                      ) : (
                        <CircleXIcon className="size-3.5 text-destructive" />
                      )}
                      <code className="font-mono">{gate.name}</code>
                    </div>
                  ))}
                  {receiptGates(receipt).length === 0 && <span className="text-muted-foreground text-xs">—</span>}
                </div>
              </div>
              <div className="space-y-1">
                <span className="text-muted-foreground text-xs">{t("Counters")}</span>
                <CounterSummary receipt={receipt} />
              </div>
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="text-muted-foreground">{t("Receipt SHA-256")}</span>
                <code className="min-w-0 break-all rounded bg-muted px-1.5 py-0.5 font-mono">
                  {receipt.receipt_sha256}
                </code>
                <CopyButton text={receipt.receipt_sha256} size="xs" variant="ghost" />
              </div>
              <div className="space-y-2">
                <span className="text-muted-foreground text-xs">{t("Raw receipt JSON")}</span>
                <pre className="max-h-72 overflow-auto rounded-lg border bg-muted/50 p-3 font-mono text-xs leading-5">
                  {json}
                </pre>
              </div>
              <div className="flex gap-2">
                <CopyButton text={json} label={t("Copy JSON")} successMessage={t("Receipt JSON copied")} />
                <Button variant="outline" size="sm" onClick={download}>
                  {t("Download JSON")}
                </Button>
              </div>
            </>
          )}
        </div>
      </SheetContent>
    </Sheet>
  );
}
