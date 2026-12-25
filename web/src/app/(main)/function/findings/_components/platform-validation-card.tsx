"use client";

import * as React from "react";

import {
  ChevronDownIcon,
  CircleCheckIcon,
  CircleXIcon,
  FlaskConicalIcon,
  Loader2Icon,
  ShieldQuestionIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { t } from "@/i18n";
import { ApiError, api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";
import { toneClasses, toneDot } from "@/lib/status";
import type { Finding } from "@/lib/types";
import { cn } from "@/lib/utils";
import { gateRows, type ValidationTone, validationOverallMeta } from "@/lib/validation-view";

// PlatformValidationCard (PR15) renders the 5-gate non-AI validator's verdict
// for one finding: the overall verdict badge, the report-ready pill that mirrors
// the export lock, the explicit gate breakdown with rejection reasons, and the
// raw verifier trace. "Run 5-Gate Validator" triggers POST
// /exploration/findings/{id}/validate — synchronous, so the fresh verdict comes
// straight back (502 VALIDATION_FAILED / 503 VALIDATOR_UNAVAILABLE are surfaced
// inline, not as generic toasts).
export function PlatformValidationCard({
  finding,
  onChanged,
}: {
  finding: Finding;
  onChanged: (updated: Finding) => void;
}) {
  const [running, setRunning] = React.useState(false);
  const [error, setError] = React.useState<{ title: string; message: string; unavailable: boolean } | null>(null);
  const validation = finding.platform_validation ?? null;
  const overall = validationOverallMeta(validation?.status);
  const ready = finding.report_ready === true;
  const rowId = finding.finding_id ?? finding.id;

  async function runValidation() {
    if (running) return;
    setRunning(true);
    setError(null);
    try {
      const result = await api.runFindingValidation(rowId);
      onChanged({ ...finding, platform_validation: result.platform_validation, report_ready: result.report_ready });
      toast.success(
        result.report_ready
          ? t("Validation finished: the finding is report-ready")
          : t("Validation finished: the finding is not report-ready yet"),
      );
    } catch (e) {
      if (e instanceof ApiError && e.code === "VALIDATOR_UNAVAILABLE") {
        setError({
          title: t("Validator not configured"),
          message: t("This deployment has no 5-gate platform validator wired; ask the operator to enable it."),
          unavailable: true,
        });
      } else {
        setError({ title: t("Validation failed"), message: (e as Error).message, unavailable: false });
      }
    } finally {
      setRunning(false);
    }
  }

  return (
    <Card className="gap-3">
      <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <h2 className="flex items-center gap-2 font-semibold">
            <FlaskConicalIcon className="size-4" />
            {t("5-Gate Validation")}
          </h2>
          <OverallVerdictBadge statusKey={overall.key} tone={overall.tone} />
          {ready ? (
            <Badge className="border-emerald-500/50 bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
              {t("Report Ready")}
            </Badge>
          ) : (
            <Badge variant="outline" className="text-muted-foreground">
              {t("Not report ready")}
            </Badge>
          )}
        </div>
        <Button size="sm" variant="outline" onClick={() => void runValidation()} disabled={running}>
          {running ? <Loader2Icon className="animate-spin" /> : <FlaskConicalIcon />}
          {running ? t("Running…") : t("Run 5-Gate Validator")}
        </Button>
      </CardHeader>
      <CardContent className="space-y-3">
        {error && (
          <p
            className={cn(
              "rounded-md border px-3 py-2 text-xs leading-relaxed",
              error.unavailable
                ? "border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-400"
                : "border-destructive/30 bg-destructive/10 text-destructive",
            )}
          >
            <span className="font-medium">{error.title}: </span>
            {error.message}
          </p>
        )}
        {validation ? (
          <>
            <dl className="grid gap-x-4 gap-y-2 sm:grid-cols-2 lg:grid-cols-3">
              {gateRows(validation).map((row) => (
                <div key={row.field} className="flex items-center justify-between gap-2 border-b pb-1.5">
                  <dt className="text-muted-foreground text-xs">{GATE_LABELS[row.field] ?? row.field}</dt>
                  <GateValue ok={row.ok} />
                </div>
              ))}
            </dl>
            {validation.rejection_reasons.length > 0 && (
              <div>
                <h3 className="mb-1 font-medium text-xs">{t("Rejection reasons")}</h3>
                <ul className="space-y-1">
                  {validation.rejection_reasons.map((reason) => (
                    <li key={reason} className="flex items-start gap-1.5 text-xs leading-relaxed">
                      <CircleXIcon className="mt-0.5 size-3 shrink-0 text-destructive" />
                      <span className="min-w-0 break-words">{reason}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
            {validation.verifier_trace.length > 0 && (
              <Collapsible>
                <CollapsibleTrigger className="group flex items-center gap-1 font-medium text-xs hover:text-primary">
                  <ChevronDownIcon className="size-3.5 transition-transform group-data-[state=open]:rotate-180" />
                  {t("Verifier trace ({count} steps)", { count: validation.verifier_trace.length })}
                </CollapsibleTrigger>
                <CollapsibleContent>
                  <pre className="mt-2 max-h-64 overflow-auto rounded-lg border bg-muted/50 p-3 font-mono text-xs leading-5">
                    {JSON.stringify(validation.verifier_trace, null, 2)}
                  </pre>
                </CollapsibleContent>
              </Collapsible>
            )}
            {validation.generated_at && (
              <p className="text-muted-foreground text-xs">
                {t("Validated at {time}", { time: formatShortDateTime(validation.generated_at) })}
              </p>
            )}
          </>
        ) : (
          <p className="text-muted-foreground text-sm">
            {t(
              "This finding has not been platform-validated yet. Running the 5-gate validator produces the verdict that unlocks report export.",
            )}
          </p>
        )}
      </CardContent>
    </Card>
  );
}

// GateValue renders one gate row's value: the vendored validator's verdict
// badge (pass/kill/downgrade) for gate_verdict, or a check/cross with a
// Pass/Fail label for the boolean gates.
function GateValue({ ok }: { ok: boolean | string }) {
  if (typeof ok === "string") {
    return (
      <dd className="flex items-center gap-1.5 text-xs">
        <Badge variant="outline" className="uppercase" lang="en">
          {ok || t("unknown")}
        </Badge>
      </dd>
    );
  }
  const tone = ok ? "text-emerald-600 dark:text-emerald-400" : "text-destructive";
  return (
    <dd className="flex items-center gap-1.5 text-xs">
      {ok ? <CircleCheckIcon className={cn("size-3.5", tone)} /> : <CircleXIcon className={cn("size-3.5", tone)} />}
      <span className={tone}>{ok ? t("Pass") : t("Fail")}</span>
    </dd>
  );
}

// OverallVerdictBadge renders the stored verdict status with the tone the
// validation-view helper picked ("Validated finding" / "Rejected" / …).
function OverallVerdictBadge({ statusKey, tone }: { statusKey: string; tone: ValidationTone }) {
  const labels: Record<string, string> = {
    validated_finding: t("Validated finding"),
    rejected: t("Rejected"),
    needs_evidence: t("Needs evidence"),
    scanner_hit: t("Scanner hit"),
    unvalidated: t("Unvalidated"),
  };
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border px-2 py-0.5 font-medium text-xs",
        toneClasses[tone],
      )}
    >
      <span className={cn("size-1.5 rounded-full", toneDot[tone])} />
      {statusKey === "unvalidated" && <ShieldQuestionIcon className="size-3" />}
      {labels[statusKey] ?? statusKey}
    </span>
  );
}

const GATE_LABELS: Record<string, string> = {
  gate_verdict: t("Gate verdict"),
  technically_confirmed: t("Technically confirmed"),
  scope_enforced: t("Scope enforced"),
  evidence_linked: t("Evidence linked"),
  chain_required_unproven: t("Chain required unproven"),
};
