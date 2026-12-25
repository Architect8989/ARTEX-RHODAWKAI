import {
  buildSlashInsert,
  SLASH_COMMAND_CATEGORIES,
  SLASH_COMMANDS,
  slashCommandArgs,
  slashCommandSearch,
  slashCommandTrigger,
} from "./slash-commands.ts";
import assert from "node:assert/strict";
import test from "node:test";

const byName = (name) => SLASH_COMMANDS.find((command) => command.name === name);

test("registry covers the blueprint operator commands with valid categories", () => {
  const names = SLASH_COMMANDS.map((command) => command.name);
  for (const expected of [
    "recon",
    "hunt",
    "autopilot",
    "triage",
    "validate",
    "report",
    "scope",
    "status",
    "budget",
    "audit",
    "bump",
  ]) {
    assert.ok(names.includes(expected), `missing command /${expected}`);
  }
  assert.equal(new Set(names).size, names.length, "command names must be unique");
  assert.deepEqual([...new Set(SLASH_COMMAND_CATEGORIES)].sort(), ["governance", "hunt", "recon", "validation"]);
  for (const command of SLASH_COMMANDS) {
    assert.ok(SLASH_COMMAND_CATEGORIES.includes(command.category), `${command.name} has an unknown category`);
    assert.ok(command.description.trim().length > 0, `${command.name} needs a description`);
    assert.equal(command.name, command.name.trim(), "names must not carry whitespace");
  }
});

test("every command lands in a clean category group", () => {
  assert.deepEqual(
    SLASH_COMMANDS.filter((c) => c.category === "recon").map((c) => c.name),
    ["recon", "scope"],
  );
  assert.deepEqual(
    SLASH_COMMANDS.filter((c) => c.category === "hunt").map((c) => c.name),
    ["hunt", "autopilot", "triage"],
  );
  assert.deepEqual(
    SLASH_COMMANDS.filter((c) => c.category === "validation").map((c) => c.name),
    ["validate", "report"],
  );
  assert.deepEqual(
    SLASH_COMMANDS.filter((c) => c.category === "governance").map((c) => c.name),
    ["status", "budget", "audit", "bump"],
  );
});

test("slashCommandTrigger opens only while a command word is being typed", () => {
  assert.equal(slashCommandTrigger("/"), "");
  assert.equal(slashCommandTrigger("/re"), "re");
  assert.equal(slashCommandTrigger("/RECON"), "RECON");
  assert.equal(slashCommandTrigger("/recon "), null, "a space means argument editing: palette closes");
  assert.equal(slashCommandTrigger("/recon sub"), null, "arguments keep the palette closed");
  assert.equal(slashCommandTrigger(""), null);
  assert.equal(slashCommandTrigger("hello"), null);
  assert.equal(slashCommandTrigger(" /re"), null, "the slash must be the first character");
  assert.equal(slashCommandTrigger("/btw why"), null, "/btw side questions keep their own flow");
});

test("slashCommandSearch matches the command word by prefix, case-insensitively", () => {
  assert.equal(slashCommandSearch("").length, SLASH_COMMANDS.length);
  assert.deepEqual(
    slashCommandSearch("re").map((c) => c.name),
    ["recon", "report"],
  );
  assert.deepEqual(
    slashCommandSearch("RE").map((c) => c.name),
    ["recon", "report"],
  );
  assert.deepEqual(
    slashCommandSearch("b").map((c) => c.name),
    ["budget", "bump"],
  );
  assert.deepEqual(
    slashCommandSearch("hunt").map((c) => c.name),
    ["hunt"],
  );
  assert.deepEqual(slashCommandSearch("nope"), []);
});

test("buildSlashInsert keeps typed arguments and lands the caret on the argument slot", () => {
  const recon = byName("recon");
  const status = byName("status");
  assert.equal(buildSlashInsert(recon, ""), "/recon ", "no args yet: trailing space invites the argument");
  assert.equal(buildSlashInsert(recon, "sub.example.com"), "/recon sub.example.com");
  assert.equal(buildSlashInsert(status, ""), "/status", "argument-less commands stay bare");
  assert.equal(buildSlashInsert(byName("bump"), "focus on the API"), "/bump focus on the API");
});

test("slashCommandArgs reads the argument payload from the composer value", () => {
  assert.equal(slashCommandArgs("/recon sub.example.com"), "sub.example.com");
  assert.equal(slashCommandArgs("/recon"), "");
  assert.equal(slashCommandArgs("/recon   a   b "), "a b");
  assert.equal(slashCommandArgs("example.com"), "example.com", "prose from the quick-action flow is the argument");
  assert.equal(slashCommandArgs(""), "");
});
