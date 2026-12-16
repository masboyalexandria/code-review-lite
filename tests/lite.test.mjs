// Regression tests from Chris Pravetz's Dec 2026 audit of Review Lite
// output across seven real repos: most red findings were false positives
// (test fixtures, docs examples, generated files, local .env), while one
// genuine credential (a MongoDB URI) was missed entirely.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const LITE = join(dirname(fileURLToPath(import.meta.url)), "..", "lite.mjs");

function scan(files, { git = false } = {}) {
  const root = mkdtempSync(join(tmpdir(), "lite-test-"));
  for (const [name, content] of Object.entries(files)) {
    const p = join(root, name);
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, content);
  }
  if (git) {
    execFileSync("git", ["-C", root, "init", "-q"]);
    execFileSync("git", ["-C", root, "add", "-A"]);
  }
  const out = join(root, "out");
  execFileSync("node", [LITE, root, "--out", out], { stdio: "pipe" });
  return JSON.parse(readFileSync(join(out, "lite.json"), "utf8"));
}

test("test fixtures and doc examples are not red secrets", () => {
  const r = scan({
    "src/auth.spec.ts": "const t = { access_token: 'access-token', password: 'password123' };\n",
    "src/api.test.ts": "const t = { access_token: 'access-new' };\n",
    "docs/API.md": "createUser(email: \"user@example.com\", password: \"password123\")\n",
    "src/app.ts": "export const x = 1;\n",
    "src/app.spec.ts": "import './app';\n",
  });
  assert.equal(r.counts.secrets, 0);
  assert.notEqual(r.trafficLight, "red");
});

test("strong secret patterns still flag inside test files", () => {
  const key = "sk_" + "live_1234567890abcdefghij";
  const r = scan({ "src/pay.test.ts": `const k = '${key}';\n` });
  assert.equal(r.counts.secrets, 1);
  assert.equal(r.trafficLight, "red");
});

test("mongodb URI with embedded password is caught", () => {
  const uri = "mongodb" + "+srv://dbuser:s3cretpass@cluster.example.net/app";
  const r = scan({ "reset.js": `const url = '${uri}';\n` });
  assert.equal(r.counts.secrets, 1);
  assert.match(r.findings.secrets[0].type, /MongoDB/);
});

test("weak-but-operational password stays flagged in production code", () => {
  const r = scan({ "src/reset.ts": "const password = 'password1234';\n" });
  assert.equal(r.counts.secrets, 1);
});

test("untracked local .env is a yellow warning, committed .env is red", () => {
  const envKey = "sk-" + "1234567890abcdefghijklmnopqrstuv";
  const files = { ".env": `OPENAI_API_KEY=${envKey}\n`, "src/a.ts": "export const a = 1;\n", "src/a.spec.ts": "" };
  const local = scan(files, { git: false });
  // No git repo: unknown tracking state stays red (fail safe).
  assert.equal(local.counts.secrets, 1);

  const committed = scan(files, { git: true });
  assert.equal(committed.counts.secrets, 1);
  assert.equal(committed.trafficLight, "red");
});

test("gitignored untracked .env downgrades to warning", () => {
  const root = mkdtempSync(join(tmpdir(), "lite-test-"));
  writeFileSync(join(root, ".gitignore"), ".env\n");
  writeFileSync(join(root, ".env"), "OPENAI_API_KEY=" + "sk-" + "1234567890abcdefghijklmnopqrstuv\n");
  mkdirSync(join(root, "src"));
  writeFileSync(join(root, "src/a.ts"), "export const a = 1;\n");
  writeFileSync(join(root, "src/a.spec.ts"), "");
  execFileSync("git", ["-C", root, "init", "-q"]);
  execFileSync("git", ["-C", root, "add", "-A"]);
  const out = join(root, "out");
  execFileSync("node", [LITE, root, "--out", out], { stdio: "pipe" });
  const r = JSON.parse(readFileSync(join(out, "lite.json"), "utf8"));
  assert.equal(r.counts.secrets, 0);
  assert.equal(r.counts.secretWarnings, 1);
  assert.equal(r.trafficLight, "yellow");
});

test("expired JWT is a warning, live JWT is red", () => {
  const mk = (exp) =>
    "eyJhbGciOiJIUzI1NiJ9." +
    Buffer.from(JSON.stringify({ sub: "1", exp })).toString("base64url") +
    ".signaturepart123";
  const expired = scan({ "src/t.ts": `const t = '${mk(1000000000)}';\n` });
  assert.equal(expired.counts.secrets, 0);
  assert.equal(expired.counts.secretWarnings, 1);
  const live = scan({ "src/t.ts": `const t = '${mk(4102444800)}';\n` });
  assert.equal(live.counts.secrets, 1);
});

test("generated PnP files and test-results artifacts are skipped", () => {
  const r = scan({
    ".pnp.cjs": "try { x(); } catch {}\n".repeat(30),
    "test-results/error-context.md": "password: 'password123'\n",
    "src/a.ts": "export const a = 1;\n",
    "src/a.spec.ts": "",
  });
  assert.equal(r.counts.emptyCatches, 0);
  assert.equal(r.counts.secrets, 0);
});

test("scripts/config console output is not a debug leftover; app code is", () => {
  const r = scan({
    "scripts/clear-cache.js": "console.log('cleared');\ntry { f(); } catch {}\n",
    "vitest.setup.ts": "console.log('setup');\n",
    "src/app.ts": "console.log('debug');\nexport const a = 1;\n",
    "src/app.spec.ts": "",
  });
  assert.equal(r.counts.debugLeftovers, 1);
  assert.equal(r.counts.emptyCatches, 0); // script empty catch grades yellow
  assert.equal(r.counts.catchesTotal, r.findings.emptyCatches.length);
});

test("large image assets are not large-file findings", () => {
  const r = scan({
    "assets/logo.png": Buffer.alloc(2 * 1024 * 1024),
    "src/a.ts": "export const a = 1;\n",
    "src/a.spec.ts": "",
  });
  assert.equal(r.counts.largeFiles, 0);
});

test("class bodies are not long functions; line counts are exact", () => {
  const body = Array.from({ length: 80 }, (_, i) => `  m${i}() { return ${i}; }`).join("\n");
  const r = scan({
    "src/guard.ts": `export class Guard {\n${body}\n}\n`,
    "src/guard.spec.ts": "",
    "src/exact.ts": "x\n".repeat(500),
    "src/exact.spec.ts": "",
  });
  assert.equal(r.counts.longFunctions, 0);
  assert.equal(r.counts.oversizedFiles, 0); // exactly 500 lines is not >500
});

test("config and declaration files do not inflate missing tests", () => {
  const r = scan({
    "next.config.js": "module.exports = {};\n",
    "src/types.d.ts": "declare const x: number;\n",
    "scripts/seed.js": "console.log('seed');\n",
  });
  assert.equal(r.counts.missingTests, 0);
});
