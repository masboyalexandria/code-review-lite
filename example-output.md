# Example output — real runs (2 December 2026, v1.1.0)

All three runs below are verbatim output from `node scripts/lite.mjs`.
The messy-app fixture plants one of each issue class; its fake token value
appears **nowhere** in any output (verified by grep — only the pattern
type and location are reported).

## 1. `examples/messy-app` — 🔴 RED

```text
Review Lite — 60-second pre-review scan
🔴 RED — fix before merge
Scanned 4 files, 665 lines.
Counts: secrets 1 · empty catches 0 · swallowing catches 1 · debug leftovers 4 · TODO/FIXME 2 · oversized files 1 · long functions 1 · missing test siblings 4 · large files 0

Top findings:
  🔴 Possible Stripe live secret key at src/config.js:3 (value redacted — rotate it if real)
  🟡 catch block with comment only (documented fallback, error still swallowed) at src/app.js:20 — consider a log line so failures leave a trace
  🟡 Oversized file src/reports.js (543 lines)
  🟡 Long function handleOrder() at src/handler.js:3 (80 lines)
  🟡 4 debug leftover(s) in src/app.js (first at line 4)
  🟡 2 TODO/FIXME marker(s) in src/app.js (first at line 21)
  🟡 4 source file(s) without a test sibling: src/app.js, src/config.js, src/handler.js, src/reports.js

Not covered by Lite: deep correctness review, injection-path analysis, regression tests → Code Review Pro.
```

Every planted issue was caught: the hardcoded credential (redacted), the
catch that silently returns `[]` behind a TODO comment (yellow — the
comment documents intent, but the error still leaves no trace), 3
`console.log`s + 1 `debugger`, a TODO and a FIXME, the 543-line file, the
80-line function, and zero tests. A catch with a truly empty body — no
comment, no log — is red instead.

## 2. `examples/clean-app` — 🟢 GREEN

```text
Review Lite — 60-second pre-review scan
🟢 GREEN — clean by this scan
Scanned 2 files, 33 lines.
Counts: secrets 0 · empty catches 0 · swallowing catches 0 · debug leftovers 0 · TODO/FIXME 0 · oversized files 0 · long functions 0 · missing test siblings 0 · large files 0

No findings. (This scan checks patterns, not correctness — see lite.json honestLimits.)
```

Short functions, a catch that rethrows with context, and a test sibling —
green. (The test file's own `console.log` is correctly not counted:
logging in tests is normal.)

## 3. A real codebase (Stablecoin Yield Scout skill) — 🟡 YELLOW

```text
Review Lite — 60-second pre-review scan
🟡 YELLOW — worth a look before review
Scanned 7 files, 706 lines.
Counts: secrets 0 · empty catches 0 · swallowing catches 0 · debug leftovers 0 · TODO/FIXME 0 · oversized files 0 · long functions 2 · missing test siblings 2 · large files 0

Top findings:
  🟡 Long function function() at scripts/dashboard/app.js:2 (166 lines)
  🟡 Long function main() at scripts/run.mjs:122 (112 lines)
  🟡 2 source file(s) without a test sibling: scripts/dashboard/app.js, scripts/run.mjs
```

No red triggers in production code, but the scan still earns its keep:
two long functions worth splitting, and no test siblings. Exactly the
kind of note a reviewer would otherwise spend their first minutes on.

## What green does not mean

None of these runs says anything about correctness. The messy app's
*logic* (a JPY rounding bug hiding behind its FIXME, a charge flow with
no idempotency) is invisible to a pattern scan — finding and proving
issues like those, with regression tests, is Code Review Pro's job.
