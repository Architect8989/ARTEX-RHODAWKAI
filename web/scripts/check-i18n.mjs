import { duplicateDictionaryKeys, literalTranslationKeys, placeholders, preservesFormatting } from "./i18n-keys.mjs";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

// English source text is the key. Check every shipped dictionary, including
// dynamic entries, while retaining the existing literal-call coverage check.
const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const localeDir = join(root, "src/i18n/locales");
const overlayDir = join(root, "src/i18n/overlays");
const errors = [];

function loadDictionaries(dir) {
  let names = [];
  try {
    names = readdirSync(dir)
      .filter((name) => name.endsWith(".json"))
      .sort();
  } catch {
    return [];
  }
  return names.map((name) => {
    const source = readFileSync(join(dir, name), "utf8");
    const dict = JSON.parse(source);
    for (const key of duplicateDictionaryKeys(name, source)) {
      errors.push(`${name}: duplicate key ${JSON.stringify(key)}`);
    }
    return [name, dict];
  });
}

// Base dictionaries (upstream BaaRai/ARTEX, kept byte-identical upstream) plus
// the fork's per-locale overlays (RhodawkAI governance keys, overlay wins).
// Parity and coverage checks run on the MERGED dictionary a locale actually
// loads, while duplicate-key detection runs on every file independently.
const base = loadDictionaries(localeDir);
const overlays = new Map(loadDictionaries(overlayDir));
const dictionaries = base.map(([name, dict]) => [name, overlays.has(name) ? { ...dict, ...overlays.get(name) } : dict]);

const files = [];
function walk(dir) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    const st = statSync(p);
    if (st.isDirectory()) walk(p);
    else if (/\.(ts|tsx)$/.test(name)) files.push(p);
  }
}
walk(join(root, "src"));

const calls = new Map();
for (const file of files) {
  for (const key of literalTranslationKeys(file, readFileSync(file, "utf8"))) {
    if (!calls.has(key)) calls.set(key, file.slice(root.length + 1));
  }
}

const allKeys = new Set(dictionaries.flatMap(([, dict]) => Object.keys(dict)));
if (!dictionaries.length) errors.push("No locale dictionaries found");
for (const [name, dict] of dictionaries) {
  for (const key of new Set([...allKeys, ...calls.keys()])) {
    if (!Object.hasOwn(dict, key)) {
      errors.push(`${name}: missing ${JSON.stringify(key)} (${calls.get(key) ?? "dictionary parity"})`);
      continue;
    }
    const value = dict[key];
    if (typeof value !== "string" || !value.trim()) {
      errors.push(`${name}: empty or non-string value for ${JSON.stringify(key)}`);
    } else if (placeholders(value) !== placeholders(key)) {
      errors.push(`${name}: placeholder mismatch for ${JSON.stringify(key)}`);
    } else if (!preservesFormatting(key, value)) {
      errors.push(`${name}: formatting tag mismatch for ${JSON.stringify(key)}`);
    }
  }
  console.log(
    `i18n: ${calls.size} literal keys checked against ${Object.keys(dict).length} merged ${name} entries (base + overlay)`,
  );
}
if (errors.length) {
  console.error(errors.join("\n"));
  process.exit(1);
}
