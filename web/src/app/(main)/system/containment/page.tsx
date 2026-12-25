"use client";

import { t } from "@/i18n";

import { AuditChainVerifier } from "./_components/audit-chain-verifier";
import { IsolationCard } from "./_components/isolation-card";
import { VerifyRunnerCard } from "./_components/verify-runner-card";

// Containment & Receipts (PR17 + PR5 UI fragment, Screen 5): one page for the
// runtime containment posture — the startup isolation self-test, the PEP
// audit-chain verifier per task, and the chaos / prompt-injection
// self-verification runner with its stored receipts.
export default function ContainmentPage() {
  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="font-semibold text-xl tracking-tight">{t("Containment & Receipts")}</h1>
        <p className="text-muted-foreground text-sm">
          {t(
            "Isolation posture, PEP audit-chain verification and the platform's own chaos / prompt-injection self-verification receipts.",
          )}
        </p>
      </div>
      <IsolationCard />
      <AuditChainVerifier />
      <VerifyRunnerCard />
    </div>
  );
}
