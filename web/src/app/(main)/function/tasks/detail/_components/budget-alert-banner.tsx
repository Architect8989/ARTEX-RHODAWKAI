"use client";

import { AlertTriangleIcon, XIcon } from "lucide-react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { t } from "@/i18n";
import { formatUsd } from "@/lib/format";
import type { BudgetEventMetadata } from "@/lib/types";

// BudgetAlertBanner (PR14): the immediate warning/breach banner in the task
// detail header. Rendered when the sessions SSE stream delivers a
// budget_warning (80% crossing) or budget_breach (hard breaker tripped) activity;
// the same event invalidates the budget query, so the breaker panel updates
// without waiting for its poll. Dismissible — the breach stays visible in the
// Budget breaker card and the task's terminal state regardless.
export function BudgetAlertBanner({ event, onDismiss }: { event: BudgetEventMetadata; onDismiss: () => void }) {
  const breach = event.event === "budget_breach";
  const percent = typeof event.percent === "number" ? Math.round(event.percent * 100) : undefined;
  return (
    <Alert
      variant={breach ? "destructive" : "default"}
      className={
        breach
          ? ""
          : "border-amber-500/50 bg-amber-500/10 text-amber-700 dark:border-amber-500/40 dark:text-amber-300 [&>svg]:text-amber-500"
      }
      role={breach ? "alert" : "status"}
    >
      <AlertTriangleIcon className="size-4" />
      <AlertTitle>{breach ? t("Budget breaker tripped") : t("Budget warning")}</AlertTitle>
      <AlertDescription className="flex items-start justify-between gap-2">
        <span>
          {breach
            ? t("The task stopped: {spent} spent reached the {limit} cap (end_reason=budget).", {
                spent: formatUsd(event.spent_usd),
                limit: formatUsd(event.limit_usd),
              })
            : t(
                "USD spend crossed the warning line of the {limit} cap{percent}. Turns keep running until the cap, then the breaker stops the task.",
                {
                  limit: formatUsd(event.limit_usd),
                  percent: percent != null ? ` (${percent}%)` : "",
                },
              )}
        </span>
        <button
          type="button"
          onClick={onDismiss}
          aria-label={t("Dismiss")}
          className="mt-0.5 shrink-0 text-muted-foreground hover:text-foreground"
        >
          <XIcon className="size-3.5" />
        </button>
      </AlertDescription>
    </Alert>
  );
}
