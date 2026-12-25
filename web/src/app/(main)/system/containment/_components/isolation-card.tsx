"use client";

import { useQuery } from "@tanstack/react-query";
import { HouseIcon, TriangleAlertIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { queryKeys } from "@/lib/query/keys";

// IsolationCard (PR17 / Screen 5) renders the startup containment posture from
// GET /api/health: the agent isolation self-test result (isolated / degraded
// with its self-test failure reason) and the build the panel is talking to.
// Per-task PEP plane counters (http/dns/l4) live on the audit-chain verifier
// below — /api/health carries no plane data by design.
export function IsolationCard() {
  const healthQuery = useQuery({ queryKey: queryKeys.health(), queryFn: api.health, staleTime: 30_000 });
  const health = healthQuery.data;
  const isolation = health?.isolation;

  return (
    <Card className="gap-3">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <HouseIcon className="size-4" />
          {t("Isolation & egress plane status")}
        </CardTitle>
        <CardDescription>
          {t(
            "Agent isolation self-test from the startup health probe. Per-task PEP plane counters (http / dns / l4) surface in the audit-chain verifier below.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <IsolationCardBody
          pending={healthQuery.isPending}
          error={healthQuery.isError}
          health={health}
          isolation={isolation}
        />
      </CardContent>
    </Card>
  );
}

// IsolationCardBody renders the query outcome with plain if/returns: loading /
// error text, otherwise the posture badges, the degraded reason and the build.
type HealthResponse = Awaited<ReturnType<typeof api.health>>;

function IsolationCardBody({
  pending,
  error,
  health,
  isolation,
}: {
  pending: boolean;
  error: boolean;
  health: HealthResponse | undefined;
  isolation: HealthResponse["isolation"] | undefined;
}) {
  if (pending) {
    return <p className="text-muted-foreground text-sm">{t("Loading…")}</p>;
  }
  if (error) {
    return <p className="text-destructive text-sm">{t("Health probe unavailable")}</p>;
  }
  return (
    <>
      <div className="flex flex-wrap items-center gap-2">
        <PostureBadge mode={isolation?.mode} degradedReason={isolation?.reason} />
        <Badge variant="secondary" className="font-normal">
          {t("Service: {service}", { service: health?.service ?? "—" })}
        </Badge>
        <Badge variant="secondary" className="font-normal">
          {t("Version: {version}", { version: health?.version ?? "—" })}
        </Badge>
      </div>
      {isolation?.mode === "degraded" && isolation.reason?.trim() && (
        <p className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-amber-600 text-xs leading-relaxed dark:text-amber-400">
          {isolation.reason}
        </p>
      )}
      {health?.build && (
        <p className="text-muted-foreground text-xs">
          {t("Build commit: {commit}", { commit: health.build.commit ?? "—" })}
          {health.build.build_time ? ` · ${health.build.build_time}` : ""}
        </p>
      )}
      <p className="text-muted-foreground text-xs">
        {t(
          "Agents run inside the enforced sandbox; egress is constrained by the PEP planes and every decision is written to the task's audit ledger.",
        )}
      </p>
    </>
  );
}

// PostureBadge renders the isolation self-test outcome: green "Isolated", amber
// "Degraded isolation", or a muted placeholder when the backend reported no
// isolation block (older builds omit it).
function PostureBadge({ mode, degradedReason }: { mode?: "isolated" | "degraded"; degradedReason?: string }) {
  if (!mode) {
    return (
      <Badge variant="outline" className="text-muted-foreground">
        {t("Isolation status not reported")}
      </Badge>
    );
  }
  if (mode === "degraded" || degradedReason) {
    return (
      <Badge variant="outline" className="border-amber-500/50 bg-amber-500/15 text-amber-600 dark:text-amber-400">
        <TriangleAlertIcon className="size-3" />
        {t("Degraded isolation")}
      </Badge>
    );
  }
  return (
    <Badge variant="outline" className="border-emerald-500/50 bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
      {t("Isolated")}
    </Badge>
  );
}
