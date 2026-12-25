// Rhodawk operator slash-command registry (blueprint §4): the commands an operator
// types into the chat composer to drive Rhodawk phases and governance — grouped by
// Reconnaissance, Hunting, Validation and Governance/Control. Picking a command in
// the palette inserts the literal operator prompt ("/recon …") into the composer so
// the agent's chat bridge dispatches it; nothing is sent without the operator's
// explicit send.
//
// This module is intentionally dependency-free (no @/i18n import): the palette
// component supplies translated category labels, and this file stays testable
// under plain `node --test` without the alias loader. Descriptions are English
// source strings used as i18n keys via t(command.description) at the call site.

export type SlashCommandCategory = "recon" | "hunt" | "validation" | "governance";

export interface SlashCommand {
  /** Command word typed after "/" (without the slash). */
  name: string;
  /** Argument hint rendered in the palette; empty = the command takes no arguments. */
  args: string;
  /** One-line description of what dispatching the command does (i18n key). */
  description: string;
  category: SlashCommandCategory;
}

export const SLASH_COMMAND_CATEGORIES: SlashCommandCategory[] = ["recon", "hunt", "validation", "governance"];

// The registry order is the palette order: categories group cleanly and commands
// follow the operator workflow (recon → hunt → validate → report, then control).
export const SLASH_COMMANDS: SlashCommand[] = [
  // Reconnaissance
  {
    name: "recon",
    args: "<targets>",
    description: "Run a reconnaissance pass over the program scope and refresh the attack surface.",
    category: "recon",
  },
  {
    name: "scope",
    args: "[program]",
    description: "Show or recompile the sealed scope manifest for the active program.",
    category: "recon",
  },
  // Hunting
  {
    name: "hunt",
    args: "<vuln-class> [target]",
    description: "Launch a targeted hunt for one vulnerability class across the current surface.",
    category: "hunt",
  },
  {
    name: "autopilot",
    args: "[rounds]",
    description: "Run the recon → hunt → validate loop autonomously for the given number of rounds.",
    category: "hunt",
  },
  {
    name: "triage",
    args: "[finding]",
    description: "Triage and prioritize open findings by exploitability and impact.",
    category: "hunt",
  },
  // Validation
  {
    name: "validate",
    args: "<finding>",
    description: "Reproduce and prove a finding end-to-end before it is reported.",
    category: "validation",
  },
  {
    name: "report",
    args: "[format]",
    description: "Assemble the verified findings into a submission-ready report draft.",
    category: "validation",
  },
  // Governance / Control
  {
    name: "status",
    args: "",
    description: "Report the current task phase, active sessions, and progress counters.",
    category: "governance",
  },
  {
    name: "budget",
    args: "",
    description: "Show the USD spend, the remaining hard-breaker budget, and the burn rate.",
    category: "governance",
  },
  {
    name: "audit",
    args: "",
    description: "Verify the PEP audit chain and summarize the latest egress decisions.",
    category: "governance",
  },
  {
    name: "bump",
    args: "<guidance>",
    description: "Steer the planner mid-run with new guidance without stopping the task.",
    category: "governance",
  },
];

// slashCommandTrigger returns the palette filter query while a slash command is
// being typed: the composer value starts with "/" and the command word is still
// under the caret (no whitespace yet). Everything else — plain prose, argument
// editing, the /btw side question with a space — returns null so the palette
// stays closed and Enter keeps its normal send meaning.
export function slashCommandTrigger(value: string): string | null {
  if (!value.startsWith("/")) return null;
  const query = value.slice(1);
  if (/\s/.test(query)) return null;
  return query;
}

// slashCommandSearch filters the registry for a query typed after "/": the command
// word is matched by prefix, case-insensitively; an empty query lists everything in
// registry order (the palette renders it grouped by category).
export function slashCommandSearch(query: string): SlashCommand[] {
  const token = query.trimStart().toLowerCase();
  if (!token) return SLASH_COMMANDS;
  return SLASH_COMMANDS.filter((command) => command.name.toLowerCase().startsWith(token));
}

// slashCommandArgs extracts the argument payload for an insert from the current
// composer value: after a typed "/command" it is everything past the command word;
// prose typed before opening the palette via the quick-action button is the
// argument itself. Empty when the operator has not written one yet.
export function slashCommandArgs(value: string): string {
  const text = value.trim();
  if (!text.startsWith("/")) return text;
  return text.split(/\s+/).slice(1).join(" ").trim();
}

// buildSlashInsert composes the composer value after picking one command: the
// literal operator prompt with the given arguments. Arguments already being
// written are kept; otherwise a command that takes arguments ends with one
// trailing space so the caret lands on the argument position, and an
// argument-less command stays bare and ready to send.
export function buildSlashInsert(command: SlashCommand, args: string): string {
  const rest = args.trim();
  if (rest) return `/${command.name} ${rest}`;
  return command.args ? `/${command.name} ` : `/${command.name}`;
}
