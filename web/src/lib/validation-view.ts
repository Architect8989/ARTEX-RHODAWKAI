// Pure view helpers for the 5-gate platform validation card and the report-ready
// export gate (PR15). Extracted without runtime imports so `node --test` can
// exercise them directly; the tone strings match the keys of toneClasses in
// lib/status.ts so components can map them without re-deriving logic here.

export type ValidationTone = "neutral" | "blue" | "green" | "amber" | "red" | "rose" | "violet" | "slate";

// validationOverallMeta maps the stored verdict status (db.PlatformValidation
// status: validated_finding | rejected | needs_evidence | scanner_hit, or null
// = never validated) to the badge tone. Unknown future statuses stay neutral.
export function validationOverallMeta(status: string | null | undefined): { key: string; tone: ValidationTone } {
  if (status == null || status === "") return { key: "unvalidated", tone: "slate" };
  switch (status) {
    case "validated_finding":
      return { key: status, tone: "green" };
    case "rejected":
      return { key: status, tone: "red" };
    case "needs_evidence":
      return { key: status, tone: "amber" };
    case "scanner_hit":
      return { key: status, tone: "slate" };
    default:
      return { key: status, tone: "neutral" };
  }
}

// REPORT_GATE_FIELDS are the three conditions the export lock requires before a
// finding may be exported or turned into a report (db.PlatformValidation
// IsReportReady: status=validated_finding AND scope_enforced AND
// evidence_linked). The order is the display order of the actionable notice.
export const REPORT_GATE_FIELDS = ["validated_finding", "scope_enforced", "evidence_linked"] as const;

// reportGateMissing returns the unmet conditions of the report-ready predicate
// for one finding's verdict; empty = the finding may be exported. A finding
// without any verdict misses all three gates.
export function reportGateMissing(finding: {
  platform_validation?: { status?: string; scope_enforced?: boolean; evidence_linked?: boolean } | null;
  report_ready?: boolean;
}): string[] {
  const v = finding.platform_validation;
  if (!v) return [...REPORT_GATE_FIELDS];
  const missing: string[] = [];
  if (v.status !== "validated_finding") missing.push("validated_finding");
  if (!v.scope_enforced) missing.push("scope_enforced");
  if (!v.evidence_linked) missing.push("evidence_linked");
  // The server computes report_ready with the same predicate; when the verdict
  // object is absent but the bit is set (older payloads), trust the bit.
  if (missing.length === 0 && finding.report_ready === false) missing.push("validated_finding");
  return missing;
}

// gateRows lays out the explicit gate breakdown of the validation card. The
// booleans map 1:1 to the Go verdict fields; chain_required_unproven is
// inverted for display (true = the audit chain was required but could not be
// proven, which fails the chain gate), and gate_verdict is shown as its own
// row because it carries the vendored validator's pass/kill/downgrade verdict.
export function gateRows(validation: {
  gate_verdict?: string;
  technically_confirmed?: boolean;
  scope_enforced?: boolean;
  evidence_linked?: boolean;
  chain_required_unproven?: boolean;
}): { field: string; ok: boolean | string }[] {
  return [
    { field: "gate_verdict", ok: validation.gate_verdict ?? "" },
    { field: "technically_confirmed", ok: validation.technically_confirmed === true },
    { field: "scope_enforced", ok: validation.scope_enforced === true },
    { field: "evidence_linked", ok: validation.evidence_linked === true },
    { field: "chain_required_unproven", ok: validation.chain_required_unproven !== true },
  ];
}
