package server

// redaction.go — PR21 server integration: the governance/redaction Go port
// scrubs model-visible text and export/report responses before they leave
// the server.
//
//	captured data -> redaction.Redact*() -> response / export / report
//
// never "persist first, redact later". Two surfaces are wired:
//
//  1. Finding exports (GET /api/exploration/findings/export) and the task
//     report (GET /api/report): reporter-authored finding text (summary,
//     evidence, report body, triage notes) is scrubbed so a leaked JWT, AWS
//     key or GitHub token in a finding never survives an export. Raw captured
//     traffic artifacts (.http evidence bodies in the md-zip) are DELIBERATELY
//     untouched — they are hash-chained provenance records; redacting them
//     would break the evidence chain (PR5/PR13 discipline).
//  2. Chat turn output (startTaskChat): the rule-mode reply and the LLM
//     final answer are scrubbed, so a secret pasted into a conversation or
//     echoed by the model never reaches the transcript/API response.

import (
	"github.com/Rhodawk-AI/platform/db"
	"github.com/Rhodawk-AI/platform/governance/redaction"
)

// redactFindingCopy returns a shallow copy of f with the reporter-authored
// text fields scrubbed through the redactor. The original finding (possibly
// shared via caches) is never mutated.
func redactFindingCopy(f *db.DBFinding) *db.DBFinding {
	if f == nil {
		return nil
	}
	c := *f
	c.Name = redaction.RedactString(f.Name)
	c.Summary = redaction.RedactString(f.Summary)
	c.Evidence = redaction.RedactString(f.Evidence)
	c.Report = redaction.RedactString(f.Report)
	c.VerificationNote = redaction.RedactString(f.VerificationNote)
	c.Counterevidence = redaction.RedactString(f.Counterevidence)
	c.ConfidenceRationale = redaction.RedactString(f.ConfidenceRationale)
	c.TaskDescription = redaction.RedactString(f.TaskDescription)
	if f.PlatformValidation != nil {
		pv := *f.PlatformValidation
		if len(pv.RejectionReasons) > 0 {
			pv.RejectionReasons = make([]string, len(pv.RejectionReasons))
			for i, r := range f.PlatformValidation.RejectionReasons {
				pv.RejectionReasons[i] = redaction.RedactString(r)
			}
		}
		c.PlatformValidation = &pv
	}
	return &c
}

// redactFindingsForExport scrubs a findings slice for export: every finding
// is replaced by its redacted copy.
func redactFindingsForExport(fs []*db.DBFinding) []*db.DBFinding {
	out := make([]*db.DBFinding, 0, len(fs))
	for _, f := range fs {
		out = append(out, redactFindingCopy(f))
	}
	return out
}
