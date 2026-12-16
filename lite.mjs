#!/usr/bin/env node
// Review Lite — 60-second pre-review scan.
// Zero dependencies. Node 22+.
//
// Usage:
//   node scripts/lite.mjs <dir-or-file> [more paths...] [--out <dir>]
//
// Outputs:
//   lite.json  — machine-readable findings (secrets are REDACTED: type + location only)
//   stdout     — traffic-light summary with top findings
//
// Traffic-light rule (documented, deterministic):
//   🔴 RED    — any secret-pattern hit, OR a catch block that swallows the
//               error with no evidence of intent (truly empty body).
//               Fix before merge.
//   🟡 YELLOW — no red triggers, but any of: catch blocks that only log or
//               carry only a comment (documented fallback — error still
//               swallowed, worth a look), debug leftovers > 0,
//               TODO/FIXME > 0, oversized file (>500 lines), long function
//               (>60 lines), missing test siblings, large binary-ish file.
//               Worth a look before review.
//   🟢 GREEN  — none of the above. Clean by this scan's checks.
//
// Honest by design: this is a pattern scan, not a correctness review.
// It cannot tell whether the code is right — only whether obvious
// pre-review problems are present. Deep review + regression tests are
// what Code Review Pro is for.

import { readdir, readFile, writeFile, mkdir, stat } from "node:fs/promises";
import { existsSync, readdirSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { basename, dirname, extname, join, relative, resolve } from "node:path";

// ---------- args ----------
const args = process.argv.slice(2);
const targets = [];
let outDir = "review-lite-out";
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === "--out") outDir = args[++i] || outDir;
  else if (a === "--help" || a === "-h") {
    console.log("Usage: node scripts/lite.mjs <dir-or-file> [more paths...] [--out <dir>]");
    process.exit(0);
  } else targets.push(a);
}
if (!targets.length) {
  console.error("Usage: node scripts/lite.mjs <dir-or-file> [more paths...] [--out <dir>]");
  process.exit(1);
}

// ---------- config ----------
const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "build", "out", "target", ".next", "coverage", "vendor", "__pycache__", ".venv", "forge-std", "openzeppelin-contracts", "third_party", "test-results", "playwright-report"]);
// Generated dependency bootstrap files (Yarn PnP) are infrastructure, not
// project code — scanning them manufactures red findings (Chris Pravetz
// audit, Dec 2026: all 25 empty catches in kodi_native were .pnp files).
const GENERATED_FILES = new Set([".pnp.cjs", ".pnp.loader.mjs", "next-env.d.ts"]);
const BINARY_EXTS = new Set([".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".pdf", ".mp4", ".mov", ".zip", ".gz", ".woff", ".woff2", ".ttf", ".eot"]);
const CODE_EXTS = new Set([".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".py", ".rb", ".go", ".rs", ".java", ".php", ".cs", ".swift", ".kt", ".sh", ".bash", ".sol"]);
const TEXT_EXTS = new Set([...CODE_EXTS, ".json", ".yml", ".yaml", ".toml", ".env", ".ini", ".cfg", ".md", ".txt", ".html", ".css"]);
const OVERSIZED_LINES = 500;
const LONG_FUNCTION_LINES = 60;
const LARGE_FILE_BYTES = 1024 * 1024; // 1 MB
const MAX_READ_BYTES = 5 * 1024 * 1024; // never read more than 5 MB of one file

// Secret patterns. The matched VALUE is never stored or printed —
// only the pattern type and file:line. Placeholder values are filtered out.
const SECRET_PATTERNS = [
  { type: "AWS access key id", re: /\bAKIA[0-9A-Z]{16}\b/ },
  { type: "GitHub token", re: /\bgh[pousr]_[A-Za-z0-9]{30,}\b/ },
  { type: "GitHub fine-grained token", re: /\bgithub_pat_[A-Za-z0-9_]{30,}\b/ },
  { type: "Slack token", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { type: "Stripe live secret key", re: /\bsk_live_[A-Za-z0-9]{16,}\b/ },
  { type: "Stripe test secret key", re: /\bsk_test_[A-Za-z0-9]{16,}\b/ },
  { type: "OpenAI-style API key", re: /\bsk-[A-Za-z0-9_-]{20,}\b/ },
  { type: "Google API key", re: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { type: "JWT", re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
  { type: "private key block", re: /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/ },
  // Connection strings carrying a password in userinfo — the one genuine
  // credential in Chris's `town` audit was a mongodb+srv:// URI this scan
  // missed entirely while flagging mock tokens.
  { type: "MongoDB URI with embedded password", re: /\bmongodb(?:\+srv)?:\/\/[^\s/:@'"]+:[^\s/@'"]+@/ },
  { type: "database URI with embedded password", re: /\b(?:postgres(?:ql)?|mysql|redis|amqp):\/\/[^\s/:@'"]+:[^\s/@'"]+@/ },
  { type: "generic credential assignment", re: /\b(?:api[_-]?key|secret|password|passwd|auth[_-]?token|access[_-]?token|new[_-]?password)\b\s*[:=]\s*["'`]([^"'`\s]{8,})["'`]/i, valueGroup: 1 },
];
const PLACEHOLDER_RE = /^(x+|\*+|your[-_ ]?|example|placeholder|changeme|todo|test|dummy|fake|sample|redacted|<.*>|\$\{|process\.env|os\.environ|env\()/i;
// Obvious fixture values seen in real audits (test dummies, doc examples).
// Deliberately NOT suppressing things like "password1234", which one audit
// found used operationally — weak-but-real stays flagged.
const DUMMY_VALUE_RE = /^(mock[-_].*|password|password123|admin123|secret[-_]?123|token[-_]?\d+|new[-_]token|access[-_]token|refresh[-_]token|access[-_]new|refresh[-_]new|global[-_]key|1234567890|sk[-_]test[-_].*)$/i;

const DEBUG_PATTERNS = [
  { type: "console.log", re: /\bconsole\.(log|debug|trace)\s*\(/ },
  { type: "debugger statement", re: /^\s*debugger\s*;?/ },
  { type: "print debugging", re: /\bprint\s*\(/ }, // python-ish; counted only in .py files below
];
const TODO_RE = /\b(TODO|FIXME|XXX|HACK)\b/;

// ---------- helpers ----------
function isTestFile(name) {
  const base = basename(name);
  const segs = name.split(/[\\/]/);
  return /(^|\.)(test|spec|e2e-spec)\.[^.]+$/.test(base) || /(_test|_spec|-test|-tests)\.[^.]+$/.test(base) || /^test[-_]/.test(base) || segs.some((s) => ["__tests__", "tests", "e2e-tests", "test-results"].includes(s)) || base.endsWith(".t.sol");
}
// CLI/build/test scripts: console output is their user interface and
// swallowing "file does not exist" is idiomatic there, not a leftover.
function isScriptOrConfig(name) {
  const base = basename(name);
  const segs = name.split(/[\\/]/);
  return segs.includes("scripts") || /\.config\.[^.]+$/.test(base) || /(^|\.)setup\.[^.]+$/.test(base) || /^(vitest|webpack|jest|playwright|cypress)\./.test(base);
}
function isDocFile(name) {
  return [".md", ".txt", ".rst"].includes(extname(name)) || name.split(/[\\/]/).some((s) => s === "docs" || s === "documentation");
}
// A secret in a local, untracked .env is correct configuration, not a
// leak; the same file committed to git is a genuine red. Ask git when a
// repo is present; unknown (no repo) stays red.
const gitTrackedCache = new Map();
function isGitTracked(file) {
  const dir = dirname(file);
  if (!gitTrackedCache.has(file)) {
    let tracked = null;
    try {
      execFileSync("git", ["-C", dir, "ls-files", "--error-unmatch", "--", file], { stdio: "ignore" });
      tracked = true;
    } catch (e) {
      // exit 1 inside a repo = untracked; other failures = unknown
      try {
        execFileSync("git", ["-C", dir, "rev-parse", "--is-inside-work-tree"], { stdio: "ignore" });
        tracked = false;
      } catch { tracked = null; }
    }
    gitTrackedCache.set(file, tracked);
  }
  return gitTrackedCache.get(file);
}
function jwtExpired(token) {
  try {
    const payload = JSON.parse(Buffer.from(token.split(".")[1], "base64url").toString("utf8"));
    return typeof payload.exp === "number" && payload.exp * 1000 < Date.now();
  } catch { return false; }
}
function isSourceFile(name) {
  // Foundry deploy scripts (*.s.sol) are entry points, not units needing tests.
  // Config/setup/declaration files and CLI scripts likewise never have
  // sibling unit tests; counting them inflates missingTests into noise.
  return CODE_EXTS.has(extname(name)) && !isTestFile(name) && !name.endsWith(".s.sol") && !name.endsWith(".d.ts") && !isScriptOrConfig(name);
}
function testSiblingCandidates(file) {
  const dir = dirname(file);
  const ext = extname(file);
  const base = basename(file, ext);
  return [
    join(dir, `${base}.test${ext}`),
    join(dir, `${base}.spec${ext}`),
    join(dir, `${base}_test${ext}`),
    join(dir, `test_${base}${ext}`),
    join(dir, `${base}.t${ext}`), // Foundry convention: Foo.t.sol
    join(dir, "__tests__", `${base}.test${ext}`),
    join(dir, "__tests__", `${base}${ext}`),
    join(dir, "..", "tests", `${base}.test${ext}`),
    join(dir, "..", "tests", `test_${base}${ext}`),
    join(dir, "..", "test", `${base}.test${ext}`),
    join(dir, "..", "test", `${base}.t${ext}`), // Foundry: test/Foo.t.sol
  ];
}
// Grouped test files are common (one SetPay.t.sol covering SetPayVault +
// SetPayScheduler). A source file also counts as tested when a test file
// in a conventional test location shares a name prefix with it.
const dirListCache = new Map();
function listDirNames(dir) {
  if (!dirListCache.has(dir)) {
    try { dirListCache.set(dir, readdirSync(dir)); } catch { dirListCache.set(dir, []); }
  }
  return dirListCache.get(dir);
}
function testBaseName(name) {
  return name.replace(/\.(test|spec|t)\.[^.]+$/, "").replace(/(_test|_spec)\.[^.]+$/, "").replace(/^test_/, "").replace(/\.[^.]+$/, "");
}
function hasTestSibling(file) {
  if (testSiblingCandidates(file).some((c) => existsSync(c))) return true;
  const dir = dirname(file);
  const base = basename(file, extname(file));
  const testDirs = [dir, join(dir, "__tests__"), join(dir, "..", "tests"), join(dir, "..", "test")];
  for (const td of testDirs) {
    for (const name of listDirNames(td)) {
      if (!isTestFile(name)) continue;
      const tb = testBaseName(name);
      if (tb.length >= 3 && (base.startsWith(tb) || tb.startsWith(base))) return true;
    }
  }
  return false;
}
function underTestDir(file) {
  return file.split(/[\\/]/).some((seg) => seg === "test" || seg === "tests" || seg === "__tests__");
}

// Brace-tracking heuristic for function length in brace languages.
// Finds function-ish openings and measures lines until braces balance.
// Heuristic only: strings/comments can throw it off; reported as a smell, not a verdict.
function longFunctions(lines, file) {
  const out = [];
  const ext = extname(file);
  if (![".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".go", ".rs", ".java", ".php", ".cs", ".swift", ".kt", ".sol"].includes(ext)) return out;
  const fnRe = /\b(function\s+\w+|=>\s*\{|func\s+\w+|fn\s+\w+|def\s+\w+\s*\(.*\)\s*\{|\w+\s*\([^)]*\)\s*\{)/;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!fnRe.test(line) || !line.includes("{")) continue;
    // skip control-flow lines that merely look function-ish, and class /
    // interface bodies (a 130-line class is not a 130-line function)
    if (/^\s*(if|for|while|switch|catch|else)\b/.test(line)) continue;
    if (/^\s*(export\s+)?(default\s+)?(abstract\s+)?(class|interface|enum|struct|trait|impl)\b/.test(line)) continue;
    let depth = 0, started = false, j = i;
    for (; j < lines.length; j++) {
      for (const ch of lines[j]) {
        if (ch === "{") { depth++; started = true; }
        else if (ch === "}") depth--;
      }
      if (started && depth <= 0) break;
    }
    const len = j - i + 1;
    if (started && len > LONG_FUNCTION_LINES) {
      const nameMatch = line.match(/(?:function|func|fn|def)\s+(\w+)/) || line.match(/(\w+)\s*[:=]\s*(?:async\s*)?\(/) || line.match(/(\w+)\s*\(/);
      out.push({ name: nameMatch ? nameMatch[1] : "(anonymous)", line: i + 1, lines: len });
      i = j; // don't double-count nested starts inside a long function
    }
  }
  return out;
}

// Catch blocks that swallow errors (brace languages + python pass).
// Severity calibration: a TRULY empty body (no comment, no log) is a red
// "fix before merge" — silent swallow with no evidence of intent. A body
// carrying only a comment (documented fallback) or only a log call shows
// intent, so it is yellow "worth a look" — the error is still swallowed.
function emptyCatches(lines) {
  const out = [];
  const text = lines.join("\n");
  const catchRe = /\bcatch\s*(?:\([^)]*\))?\s*\{([\s\S]*?)\}/g;
  let m;
  while ((m = catchRe.exec(text))) {
    const rawBody = m[1];
    const body = rawBody.replace(/\/\/.*$/gm, "").replace(/\/\*[\s\S]*?\*\//g, "").trim();
    const line = text.slice(0, m.index).split("\n").length;
    if (body === "" || body === ";") {
      if (rawBody.trim() === "" || rawBody.trim() === ";") {
        out.push({ line, kind: "empty catch block", severity: "red" });
      } else {
        out.push({ line, kind: "catch block with comment only (documented fallback, error still swallowed)", severity: "yellow" });
      }
    } else if (/^console\.(log|error|warn)\s*\([^)]*\)\s*;?$/.test(body)) {
      out.push({ line, kind: "catch block that only logs and swallows the error", severity: "yellow" });
    }
  }
  const pyRe = /^\s*except[^\n]*:\s*\n(\s+)(pass|continue|\.\.\.)\s*$/gm;
  while ((m = pyRe.exec(text))) {
    const line = text.slice(0, m.index).split("\n").length;
    out.push({ line, kind: "bare except/pass swallowing errors (python)", severity: "red" });
  }
  return out;
}

// ---------- walk ----------
const files = [];
const walkErrors = [];
const skippedVendored = [];
async function walk(p, isRoot = false) {
  let st;
  try { st = await stat(p); } catch (e) { walkErrors.push({ path: p, error: e.message }); return; }
  if (st.isFile()) { files.push(p); return; }
  if (!st.isDirectory()) return;
  // A subdirectory carrying its own .git is a vendored dependency
  // (git submodule / nested checkout) — reviewing it reviews someone
  // else's code, so skip it and record the skip.
  if (!isRoot && existsSync(join(p, ".git"))) { skippedVendored.push(p); return; }
  // Foundry convention: lib/ next to a foundry.toml holds vendored
  // dependencies (forge-std, OpenZeppelin, protocol libs) — skip it.
  if (basename(p) === "lib" && existsSync(join(dirname(p), "foundry.toml"))) { skippedVendored.push(p); return; }
  let entries;
  try { entries = await readdir(p, { withFileTypes: true }); }
  catch (e) { walkErrors.push({ path: p, error: e.message }); return; }
  entries.sort((a, b) => a.name.localeCompare(b.name)); // deterministic order
  for (const e of entries) {
    const full = join(p, e.name);
    if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name)) await walk(full); }
    else if (e.isFile()) files.push(full);
  }
}
for (const t of targets) await walk(resolve(t), true);
files.sort();

const rootForRel = (() => {
  const abs = targets.map((t) => resolve(t));
  return abs.length === 1 ? (existsSync(abs[0]) && abs[0]) : process.cwd();
})();
function rel(p) {
  const r = relative(rootForRel, p);
  return r && !r.startsWith("..") ? r : p;
}

// ---------- scan ----------
const findings = {
  secrets: [],       // {file, line, type} — value never stored
  debugLeftovers: [],// {file, line, type}
  todos: [],         // {file, line, kind}
  oversizedFiles: [],// {file, lines}
  longFunctions: [], // {file, line, name, lines}
  emptyCatches: [],  // {file, line, kind}
  missingTests: [],  // {file}
  largeFiles: [],    // {file, bytes}
  readErrors: [],    // {file, error}
};
let filesScanned = 0;
let totalLines = 0;

for (const file of files) {
  let st;
  try { st = await stat(file); } catch (e) { findings.readErrors.push({ file: rel(file), error: e.message }); continue; }
  const ext = extname(file);
  // Legitimate image/binary assets are expected to exceed 1 MB; the
  // large-file check targets code/repo bloat, not logos.
  if (st.size > LARGE_FILE_BYTES && !BINARY_EXTS.has(ext)) findings.largeFiles.push({ file: rel(file), bytes: st.size });
  if (GENERATED_FILES.has(basename(file))) continue;

  const isText = TEXT_EXTS.has(ext) || basename(file).startsWith(".env");
  if (!isText) continue;
  if (st.size > MAX_READ_BYTES) { findings.readErrors.push({ file: rel(file), error: `skipped: ${st.size} bytes exceeds read cap` }); continue; }

  let content;
  try { content = await readFile(file, "utf8"); }
  catch (e) { findings.readErrors.push({ file: rel(file), error: e.message }); continue; }
  filesScanned++;
  const lines = content.split("\n");
  // A trailing newline does not add a line (audits found counts +1).
  const lineCount = content.endsWith("\n") ? lines.length - 1 : lines.length;
  totalLines += lineCount;
  const rf = rel(file);
  const testFile = isTestFile(file);
  const scriptOrConfig = isScriptOrConfig(file);
  const docFile = isDocFile(file);
  const envFile = basename(file).startsWith(".env");

  lines.forEach((line, idx) => {
    const ln = idx + 1;
    for (const pat of SECRET_PATTERNS) {
      const m = line.match(pat.re);
      if (!m) continue;
      if (pat.valueGroup) {
        const v = m[pat.valueGroup] || "";
        if (PLACEHOLDER_RE.test(v) || DUMMY_VALUE_RE.test(v) || /^\$\{/.test(v)) continue;
        if (/^(.)\1+$/.test(v)) continue; // "aaaaaaaa" style filler
        // Generic assignments in tests/docs are overwhelmingly fixtures
        // and examples (54 of 57 hits in one audit). Strong patterns
        // (live keys, tokens, URIs) still flag everywhere.
        if (testFile || docFile) continue;
      }
      let severity = "red";
      let note = "";
      if (pat.type === "JWT" && jwtExpired(m[0])) {
        severity = "yellow";
        note = "expired JWT (cannot be replayed; remove from history for hygiene)";
      } else if (envFile && isGitTracked(file) === false) {
        severity = "yellow";
        note = "in untracked local .env (expected configuration; verify it was never shared or committed)";
      }
      findings.secrets.push({ file: rf, line: ln, type: pat.type, severity, ...(note ? { note } : {}) });
    }
    for (const pat of DEBUG_PATTERNS) {
      if (!CODE_EXTS.has(ext)) continue; // docs mentioning console.log are not leftovers
      if (pat.type === "print debugging" && ext !== ".py") continue;
      if (isTestFile(file)) continue; // logging in tests is normal, not a leftover
      if (scriptOrConfig) continue; // CLI/build scripts print by design
      if (file.endsWith(".s.sol")) continue; // Foundry deploy scripts print via console by design
      if (pat.re.test(line)) findings.debugLeftovers.push({ file: rf, line: ln, type: pat.type });
    }
    const tm = line.match(TODO_RE);
    if (tm) findings.todos.push({ file: rf, line: ln, kind: tm[1] });
  });

  // Test files and CLI harnesses legitimately accumulate sequential
  // cases; size/function-length smells are judged on production source.
  if (CODE_EXTS.has(ext) && !testFile && !scriptOrConfig) {
    if (lineCount > OVERSIZED_LINES) findings.oversizedFiles.push({ file: rf, lines: lineCount });
    for (const lf of longFunctions(lines, file)) findings.longFunctions.push({ file: rf, ...lf });
  }
  for (const ec of emptyCatches(lines)) {
    // Empty catches in test scaffolding / CLI scripts are idiomatic
    // (teardown, cleanup, "ignore if missing") — yellow, not red.
    const severity = ec.severity === "red" && (testFile || scriptOrConfig) ? "yellow" : ec.severity;
    findings.emptyCatches.push({ file: rf, ...ec, severity });
  }
  if (isSourceFile(file) && !underTestDir(file)) {
    if (!hasTestSibling(file)) findings.missingTests.push({ file: rf });
  }
}

// ---------- traffic light ----------
const counts = {
  secrets: findings.secrets.filter((s) => s.severity !== "yellow").length,
  secretWarnings: findings.secrets.filter((s) => s.severity === "yellow").length,
  emptyCatches: findings.emptyCatches.filter((c) => c.severity === "red").length,
  swallowingCatches: findings.emptyCatches.filter((c) => c.severity === "yellow").length,
  // findings.emptyCatches holds red + yellow together; this total keeps
  // the summary reconcilable with the findings array (audit confusion:
  // counts.emptyCatches 1516 vs findings length 1652).
  catchesTotal: findings.emptyCatches.length,
  debugLeftovers: findings.debugLeftovers.length,
  todos: findings.todos.length,
  oversizedFiles: findings.oversizedFiles.length,
  longFunctions: findings.longFunctions.length,
  missingTests: findings.missingTests.length,
  largeFiles: findings.largeFiles.length,
};
const red = counts.secrets > 0 || counts.emptyCatches > 0;
const nothingScanned = filesScanned === 0;
const yellow = !red && (nothingScanned || counts.secretWarnings > 0 || counts.swallowingCatches > 0 || counts.debugLeftovers > 0 || counts.todos > 0 || counts.oversizedFiles > 0 ||
  counts.longFunctions > 0 || counts.missingTests > 0 || counts.largeFiles > 0);
const light = red ? "red" : yellow ? "yellow" : "green";
const lightEmoji = { red: "🔴", yellow: "🟡", green: "🟢" }[light];
const lightLabel = { red: "RED — fix before merge", yellow: "YELLOW — worth a look before review", green: "GREEN — clean by this scan" }[light];

// Top findings: red triggers first, then the rest, capped for readability.
const topFindings = [];
if (nothingScanned) topFindings.push({ severity: "yellow", text: "No files were scanned — check the path (unscanned code is not clean code)" });
for (const s of findings.secrets.filter((s) => s.severity !== "yellow")) topFindings.push({ severity: "red", text: `Possible ${s.type} at ${s.file}:${s.line} (value redacted — rotate it if real)` });
for (const s of findings.secrets.filter((s) => s.severity === "yellow")) topFindings.push({ severity: "yellow", text: `Possible ${s.type} at ${s.file}:${s.line} — ${s.note || "verify context"} (value redacted)` });
for (const c of findings.emptyCatches.filter((c) => c.severity === "red")) topFindings.push({ severity: "red", text: `${c.kind} at ${c.file}:${c.line} — errors disappear silently` });
for (const c of findings.emptyCatches.filter((c) => c.severity === "yellow")) topFindings.push({ severity: "yellow", text: `${c.kind} at ${c.file}:${c.line} — error still swallowed; surface or rethrow where recovery matters` });
for (const f of findings.oversizedFiles) topFindings.push({ severity: "yellow", text: `Oversized file ${f.file} (${f.lines} lines)` });
for (const f of findings.longFunctions) topFindings.push({ severity: "yellow", text: `Long function ${f.name}() at ${f.file}:${f.line} (${f.lines} lines)` });
for (const f of findings.largeFiles) topFindings.push({ severity: "yellow", text: `Large file ${f.file} (${(f.bytes / 1024 / 1024).toFixed(1)} MB) — check it belongs in the repo` });
const dbgByFile = {};
for (const d of findings.debugLeftovers) dbgByFile[d.file] = (dbgByFile[d.file] || 0) + 1;
for (const [f, n] of Object.entries(dbgByFile).sort((a, b) => b[1] - a[1])) {
  const first = findings.debugLeftovers.find((d) => d.file === f);
  topFindings.push({ severity: "yellow", text: `${n} debug leftover(s) in ${f} (first at line ${first.line})` });
}
const todoByFile = {};
for (const t of findings.todos) todoByFile[t.file] = (todoByFile[t.file] || 0) + 1;
for (const [f, n] of Object.entries(todoByFile).sort((a, b) => b[1] - a[1])) {
  const first = findings.todos.find((t) => t.file === f);
  topFindings.push({ severity: "yellow", text: `${n} TODO/FIXME marker(s) in ${f} (first at line ${first.line})` });
}
if (counts.missingTests) topFindings.push({ severity: "yellow", text: `${counts.missingTests} source file(s) without a test sibling: ${findings.missingTests.slice(0, 5).map((t) => t.file).join(", ")}${counts.missingTests > 5 ? ", …" : ""}` });

// ---------- output ----------
const result = {
  tool: "Review Lite",
  version: "1.2.0",
  targets: targets.map((t) => resolve(t)),
  trafficLight: light,
  rule: "red = secret-pattern hit in production context (generic credential assignments in test files/docs and obvious fixture values are ignored; expired JWTs and secrets in untracked local .env files are yellow warnings, committed .env stays red) or truly empty catch in production code; yellow = secret warning, catch that only logs or carries only a comment (empty catches in tests/scripts grade yellow), debug leftovers in production code (tests/scripts/config excluded), TODO/FIXME, oversized file (>500 lines), long function (>60 lines), missing test sibling, large non-binary file (>1MB), or zero files scanned; green = none of these. Vendored submodules, dependency dirs, generated Yarn PnP files and test-result artifacts are skipped.",
  scanned: { files: filesScanned, totalLines },
  counts,
  topFindings: topFindings.slice(0, 15),
  findings,
  walkErrors,
  skippedVendored: skippedVendored.map((p) => rel(p)),
  honestLimits: [
    "Pattern scan only — it cannot judge correctness, logic bugs, or design.",
    "Secret patterns are heuristics: a hit means 'looks like a credential', not proof; a miss does not prove none exist. Values are never stored or printed.",
    "Function-length and catch checks are heuristics (brace tracking); treat them as smells to inspect, not verdicts.",
    "Missing-test detection looks for conventional sibling test files only.",
    "Deep correctness review, injection-path analysis, and regression tests are what Code Review Pro covers.",
  ],
};
await mkdir(outDir, { recursive: true });
// Output name carries the project folder (requested by a real user scanning
// several repos into one directory); lite.json kept as a stable alias for CI.
const projectName = basename(resolve(targets[0] || ".")).replace(/[^A-Za-z0-9._-]+/g, "-") || "project";
const outName = `${projectName}-lite.json`;
await writeFile(join(outDir, outName), JSON.stringify(result, null, 2) + "\n");
await writeFile(join(outDir, "lite.json"), JSON.stringify(result, null, 2) + "\n");

console.log(`Review Lite — 60-second pre-review scan`);
console.log(`${lightEmoji} ${lightLabel}`);
console.log(`Scanned ${filesScanned} files, ${totalLines} lines.`);
console.log(`Counts: secrets ${counts.secrets} · secret warnings ${counts.secretWarnings} · empty catches ${counts.emptyCatches} · swallowing catches ${counts.swallowingCatches} · debug leftovers ${counts.debugLeftovers} · TODO/FIXME ${counts.todos} · oversized files ${counts.oversizedFiles} · long functions ${counts.longFunctions} · missing test siblings ${counts.missingTests} · large files ${counts.largeFiles}`);
if (topFindings.length) {
  console.log(`\nTop findings:`);
  for (const f of topFindings.slice(0, 15)) console.log(`  ${f.severity === "red" ? "🔴" : "🟡"} ${f.text}`);
} else {
  console.log(`\nNo findings. (This scan checks patterns, not correctness — see lite.json honestLimits.)`);
}
console.log(`\nWrote: ${join(outDir, outName)} (alias: lite.json)`);
console.log(`Not covered by Lite: deep correctness review, injection-path analysis, regression tests → Code Review Pro.`);
