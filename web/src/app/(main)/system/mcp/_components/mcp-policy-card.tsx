"use client";

import { useQuery } from "@tanstack/react-query";
import { ShieldCheckIcon, ShieldXIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { t } from "@/i18n";
import { ApiError, api } from "@/lib/api";
import { mcpGateRows } from "@/lib/mcp-policy-view";
import { queryKeys } from "@/lib/query/keys";
import type { McpPolicy } from "@/lib/types";

// McpPolicyCard (PR18 / Screen 6): the active rhodawk-mcp governance contract
// from GET /api/mcp/policy — policy version, the SCOPE_REQUIRED /
// APPROVAL_REQUIRED enforcement badges, the read-only tool allowlist and the
// gated tool table with each tool's gate rules. Deployments without the MCP
// policy backend answer 404; the card degrades to an availability notice.
export function McpPolicyCard() {
  const policyQuery = useQuery({ queryKey: queryKeys.mcpPolicy(), queryFn: api.mcpPolicy });
  const policy = policyQuery.data;
  const unavailable =
    policyQuery.isError &&
    policyQuery.error instanceof ApiError &&
    (policyQuery.error.status === 404 || policyQuery.error.status === 503);

  return (
    <Card className="gap-3">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <ShieldCheckIcon className="size-4" />
          {t("Rhodawk MCP governance policy")}
        </CardTitle>
        <CardDescription>
          {t(
            "The contract every MCP client is served: which tools are read-only, which require a sealed scope manifest, and which require an operator approval before they run.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {policyQuery.isPending && <p className="text-muted-foreground text-sm">{t("Loading…")}</p>}
        {unavailable && (
          <p className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-amber-600 text-xs leading-relaxed dark:text-amber-400">
            {t(
              "The MCP policy endpoint is not available on this deployment yet; the contract ships with the MCP policy backend.",
            )}
          </p>
        )}
        {policyQuery.isError && !unavailable && (
          <p className="text-destructive text-sm">{(policyQuery.error as Error).message}</p>
        )}
        {policy && <PolicyBody policy={policy} />}
      </CardContent>
    </Card>
  );
}

function PolicyBody({ policy }: { policy: McpPolicy }) {
  const gates = mcpGateRows(policy);
  return (
    <>
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant="outline" className="font-mono">
          v{policy.version}
        </Badge>
        <EnforcementBadge name="SCOPE_REQUIRED" enforced={policy.scope_required} />
        <EnforcementBadge name="APPROVAL_REQUIRED" enforced={policy.approval_required} />
        <Badge variant="secondary" className="font-normal">
          {t("{count} read-only tools", { count: policy.read_only_tools.length })}
        </Badge>
        <Badge variant="secondary" className="font-normal">
          {t("{count} gated tools", { count: gates.length })}
        </Badge>
      </div>

      <div className="space-y-2">
        <span className="text-muted-foreground text-xs">{t("Read-only tools (no scope or approval gate)")}</span>
        <div className="flex flex-wrap gap-1.5">
          {policy.read_only_tools.map((tool) => (
            <code key={tool} className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">
              {tool}
            </code>
          ))}
          {policy.read_only_tools.length === 0 && <span className="text-muted-foreground text-xs">—</span>}
        </div>
      </div>

      <div className="overflow-hidden rounded-xl border">
        <Table className="min-w-[46rem] table-fixed">
          <TableHeader>
            <TableRow>
              <TableHead>{t("Gated tool")}</TableHead>
              <TableHead className="w-32">{t("Category")}</TableHead>
              <TableHead className="w-32">{t("Scope required")}</TableHead>
              <TableHead className="w-36">{t("Approval required")}</TableHead>
              <TableHead>{t("Gate rule")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {gates.map((gate) => (
              <TableRow key={gate.tool}>
                <TableCell className="font-mono text-xs">{gate.tool}</TableCell>
                <TableCell>
                  <Badge variant="outline" className="font-normal">
                    {gate.category}
                  </Badge>
                </TableCell>
                <TableCell>
                  <GateCell ok={gate.scope_required} />
                </TableCell>
                <TableCell>
                  <GateCell ok={gate.approval_required} />
                </TableCell>
                <TableCell className="text-muted-foreground text-xs">{gate.notes || "—"}</TableCell>
              </TableRow>
            ))}
            {gates.length === 0 && (
              <TableRow>
                <TableCell colSpan={5} className="py-8 text-center text-muted-foreground text-sm">
                  {t("No gated tools declared.")}
                </TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
      </div>
    </>
  );
}

// EnforcementBadge renders one global enforcement switch: green when the policy
// enforces it, muted "not enforced" when it does not.
function EnforcementBadge({ name, enforced }: { name: string; enforced: boolean }) {
  return enforced ? (
    <Badge
      variant="outline"
      className="gap-1 border-emerald-500/50 bg-emerald-500/15 font-normal text-emerald-600 dark:text-emerald-400"
    >
      <ShieldCheckIcon className="size-3" />
      {name}
    </Badge>
  ) : (
    <Badge variant="outline" className="gap-1 font-normal text-muted-foreground">
      <ShieldXIcon className="size-3" />
      {t("{name} not enforced", { name })}
    </Badge>
  );
}

// GateCell renders one tool-level gate bit: "required" (enforced) vs "not required".
function GateCell({ ok }: { ok: boolean }) {
  return ok ? (
    <span className="font-medium text-emerald-600 text-xs dark:text-emerald-400">{t("Required")}</span>
  ) : (
    <span className="text-muted-foreground text-xs">{t("Not required")}</span>
  );
}
