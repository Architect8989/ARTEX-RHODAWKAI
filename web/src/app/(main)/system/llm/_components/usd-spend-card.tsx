"use client";

import * as React from "react";

import { type UseQueryResult, useQuery } from "@tanstack/react-query";
import { CircleDollarSignIcon } from "lucide-react";
import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts";

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { type ChartConfig, ChartContainer, ChartTooltip, ChartTooltipContent } from "@/components/ui/chart";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatUsd } from "@/lib/format";
import { queryKeys } from "@/lib/query/keys";
import type { USDSummary } from "@/lib/types";

const USD_WINDOWS = ["7", "30", "90"] as const;

const spendConfig = {
  cost: { label: "USD", color: "hsl(217 91% 60%)" },
} satisfies ChartConfig;

// UsdSpendCard (PR18 / Screen 6): the platform-wide USD spend telemetry from
// GET /api/usd/summary?days={7|30|90} — window selector, spend/call KPIs and a
// daily bar chart. The per-day ledger bucket carries cost_usd / calls while the
// window totals are total_usd / total_calls.
export function UsdSpendCard() {
  const [days, setDays] = React.useState<string>("7");
  const window = Number(days);
  const summaryQuery = useQuery({
    queryKey: queryKeys.usdSummary(window),
    queryFn: () => api.usdSummary(window),
    staleTime: 30_000,
  });

  return (
    <Card className="gap-3">
      <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2">
        <div className="space-y-1.5">
          <CardTitle className="flex items-center gap-2 text-base">
            <CircleDollarSignIcon className="size-4" />
            {t("Platform USD spend")}
          </CardTitle>
          <CardDescription>
            {t(
              "Whole-platform LLM spend booked by the USD ledger — every agent call across all tasks, not the per-task breaker.",
            )}
          </CardDescription>
        </div>
        <ToggleGroup
          type="single"
          variant="outline"
          size="sm"
          value={days}
          onValueChange={(v) => v && setDays(v)}
          aria-label={t("Summary window")}
        >
          {USD_WINDOWS.map((w) => (
            <ToggleGroupItem key={w} value={w}>
              {t("{days}d", { days: w })}
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
      </CardHeader>
      <CardContent className="space-y-4">
        <UsdSpendBody summaryQuery={summaryQuery} />
      </CardContent>
    </Card>
  );
}

// UsdSpendBody renders the query outcome: loading / error text, otherwise the
// KPI row plus the daily chart (or the empty state when the window has no
// spend at all).
function UsdSpendBody({ summaryQuery }: { summaryQuery: UseQueryResult<USDSummary, Error> }) {
  if (summaryQuery.isPending) {
    return <p className="text-muted-foreground text-sm">{t("Loading…")}</p>;
  }
  if (summaryQuery.isError) {
    return <p className="text-destructive text-sm">{summaryQuery.error.message}</p>;
  }
  const summary = summaryQuery.data;
  const daily = summary?.daily ?? [];
  const hasSpend = daily.some((d) => d.cost_usd > 0);
  return (
    <>
      <div className="grid gap-2 sm:grid-cols-3">
        <Kpi label={t("Total spend")} value={formatUsd(summary?.total_usd)} />
        <Kpi label={t("LLM calls")} value={String(summary?.total_calls ?? 0)} />
        <Kpi
          label={t("Errored calls")}
          value={String(summary?.error_calls ?? 0)}
          tone={(summary?.error_calls ?? 0) > 0 ? "destructive" : undefined}
        />
      </div>
      {hasSpend ? (
        <ChartContainer config={spendConfig} className="h-[180px] w-full">
          <BarChart data={daily} margin={{ top: 4, right: 4, bottom: 0, left: 0 }} maxBarSize={40}>
            <CartesianGrid vertical={false} />
            <XAxis
              dataKey="date"
              tickLine={false}
              axisLine={false}
              tick={{ fontSize: 10 }}
              tickMargin={6}
              interval="preserveStartEnd"
            />
            <YAxis
              tickFormatter={(v) => formatUsd(Number(v), { empty: "$0" })}
              tickLine={false}
              axisLine={false}
              tick={{ fontSize: 10 }}
              width={56}
            />
            <ChartTooltip
              cursor={false}
              content={
                <ChartTooltipContent
                  indicator="line"
                  formatter={(value, _name, _item, _index, payload) => {
                    // The wrapper widens the payload type; at runtime it is the bar's own payload (the USDDay row).
                    const day = (payload && !Array.isArray(payload) ? payload : undefined) as unknown as
                      | USDSummary["daily"][number]
                      | undefined;
                    return (
                      <div className="flex w-full flex-col gap-0.5">
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-muted-foreground">{t("Spend")}</span>
                          <span className="font-mono font-semibold tabular-nums">{formatUsd(Number(value))}</span>
                        </div>
                        {day && (
                          <div className="flex items-center justify-between gap-2 text-muted-foreground text-xs">
                            <span>{t("LLM calls")}</span>
                            <span className="font-mono tabular-nums">{day.calls}</span>
                          </div>
                        )}
                      </div>
                    );
                  }}
                />
              }
            />
            <Bar dataKey="cost_usd" fill="var(--color-cost)" radius={[4, 4, 0, 0]} />
          </BarChart>
        </ChartContainer>
      ) : (
        <div className="text-muted-foreground flex h-[120px] items-center justify-center rounded-lg border border-dashed text-sm">
          {t("No USD spend recorded in this window.")}
        </div>
      )}
    </>
  );
}

function Kpi({ label, value, tone }: { label: string; value: string; tone?: "destructive" }) {
  return (
    <div className="rounded-lg border px-3 py-2">
      <p className="text-muted-foreground text-xs">{label}</p>
      <p className={`font-semibold text-sm tabular-nums ${tone === "destructive" ? "text-destructive" : ""}`}>
        {value}
      </p>
    </div>
  );
}
