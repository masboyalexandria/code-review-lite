# Code Review Lite — 60-Second Pre-Review Scan

**Try it free in 60 seconds:** `npx github:masboyalexandria/code-review-lite ./your-repo` · **Get the free skill on Agensi:** [Code Review Lite: Catch the Bug Your PR Missed](https://www.agensi.io/r/MASBOY?to=/skills/code-review-lite-catch-the-bug-your-pr-missed) (affiliate link)

Point it at a directory before you ask a human (or an agent) for a code
review. It runs a fast, deterministic pattern scan — zero dependencies,
Node 22+, no API key, no network — and returns a traffic light:

**Proof, updated 30 Dec 2026:** this review method's upstream fixes keep merging — [piskel-mcp-server PR #14](https://github.com/yafeiaa/piskel-mcp-server/pull/14) merged 30 Dec (corrupt project/palette files were silently dropped, now surfaced) and [imap-mcp-server PR #247](https://github.com/nikolausm/imap-mcp-server/pull/247) merged 27 Dec (unchecked folders silently dropped from the unread count, now surfaced). And [RagLeap PR #2422](https://github.com/ragleap/ragleap-core/pull/2422) merged 30 Dec (audit records for approved actions on a cancelled run; 87/87 CI checks green). Earlier: Reporter credit on [GHSA-xjg9-p6cc-v775](https://github.com/sapphire-japan/machine-utility-foundry/security/advisories/GHSA-xjg9-p6cc-v775). ★1 on GitHub. Run it: `npx github:masboyalexandria/code-review-lite ./your-repo` · [free skill on Agensi](https://www.agensi.io/skills/code-review-lite-catch-the-bug-your-pr-missed)

> **Proof (14 Dec 2026):** credited **Reporter** on published GitHub Security Advisory [GHSA-xjg9-p6cc-v775](https://github.com/sapphire-japan/machine-utility-foundry/security/advisories/GHSA-xjg9-p6cc-v775) (medium) — identical paid x402 calls reaching one process close together could both be signed. **Update (15 Dec 2026):** the foundry-x402 maintainer rated a second finding from this review **P0** — live in the npm 0.4.5 build people were installing, fixed in 0.4.6 — and flagged a second WAL double-payment path, also P0. Run the same scan: `npx github:masboyalexandria/code-review-lite ./your-repo` · [Code Review Lite on Agensi](https://www.agensi.io/r/MASBOY?to=/skills/code-review-lite-catch-the-bug-your-pr-missed)

- 🔴 **RED — fix before merge.** A secret-pattern hit in production
  context (generic credential assignments in test files/docs and obvious
  fixture values are ignored; strong patterns like live keys and
  credential-bearing database URIs flag everywhere) or a truly empty
  catch block in production code (silent swallow, no comment or log).
- 🟡 **YELLOW — worth a look before review.** Secret warnings (expired
  JWTs, secrets in untracked local `.env` files — a committed `.env`
  stays red), log-only or comment-only catches (the error is still
  swallowed), debug leftovers in production code (tests/scripts/config
  excluded), TODO/FIXME markers, files over 500 lines, functions over
  60 lines, source files without test siblings, large non-binary files.
- 🟢 **GREEN — clean by this scan.** None of the above.

**Pattern-clean is not the same as correct.** This scan tells you where to
look; the worst-day reading (fail-open paths, retry/idempotency holes,
TOCTOU races) is still manual work. The scanner's own author confirmed
exactly that on a production codebase: YELLOW with 5 pattern findings,
zero of them on the retry state machine — the dangerous bugs were
semantic, and they needed a human-grade pass.

## See it work in 60 seconds

```bash
npx github:masboyalexandria/code-review-lite ./your-repo
```

Real output from the bundled messy-app fixture (one planted issue of
each class; the fake token value appears nowhere — only the pattern
type and location are reported):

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

The scanner's own behavior is pinned by a 12-case semantic test suite
written from the documented traffic-light rules — it caught a real
bug in this scanner (Python `test_*.py` files misclassified as source
files; fixed by matching filename patterns against the basename), and
mutation testing proves the suite detects six planted break classes:
**12/12 tests pass, 6/6 mutants killed.**

Get the skill (free Lite, deeper Pro) and the test generator that
proved it:

- **Code Review Lite / Pro on Agensi:** https://www.agensi.io/skills/code-review-lite-catch-the-bug-your-pr-missed
- **Test Generator Pro on Agensi:** https://www.agensi.io/skills/test-generator-pro-tests-that-catch-bugs-proven

**Proof, not promises:** [My free code scanner caught 6/6 bugs I planted in it — and a real one I didn't](https://masboyalexandria.hashnode.dev/my-free-code-scanner-caught-6-6-bugs-i-planted-in-it-and-a-real-one-i-didn-t) — mutation testing, a real bug found by the scanner's own test suite, and this week's findings in real repos (including a merged fix).

**Proof it catches real things:** this scan's author is credited as
Reporter on GitHub Security Advisory
[GHSA-xjg9-p6cc-v775](https://github.com/sapphire-japan/machine-utility-foundry/security/advisories/GHSA-xjg9-p6cc-v775)
(machine-utility-foundry; the maintainer shipped the fix in 0.4.6), and
merged fixes upstream include
[RagLeap PR #1915](https://github.com/ragleap/ragleap-core/pull/1915),
[verilays PR #291](https://github.com/yinoni/verilays/pull/291) (merged
20 Dec 2026 after the maintainer's O(1)-registry rework), and
[verilays PR #207](https://github.com/yinoni/verilays/pull/207), and
[imap-mcp-server PR #247](https://github.com/nikolausm/imap-mcp-server/pull/247)
(merged 27 Dec 2026 — unchecked folders were silently dropped from the
unread count; the fix surfaces them instead of reporting a clean number).
Latest: [RagLeap PR #2422](https://github.com/ragleap/ragleap-core/pull/2422)
(merged 30 Dec 2026 — audit records for approved actions that run on a
cancelled run, so a cancelled run can no longer hide an executed action;
maintainer review addressed 29 Dec 2026, 87/87 CI checks green). Run the
same scan on your repo:
`npx github:masboyalexandria/code-review-lite ./your-repo`


```bash
npx github:masboyalexandria/code-review-lite ./your-repo
```

or clone and run directly:

```bash
node lite.mjs <dir-or-file> [more paths...] [--out <dir>]
```

It prints the traffic-light summary and writes `<project>-lite.json`
(machine-readable findings; `lite.json` kept as a stable alias for CI). Typical runtime on a small repo: well under
a second. See [example-output.md](example-output.md) for a real run.

## Use in GitHub Actions

Add the scan to CI with one step. It writes the traffic-light verdict and
top findings to the job summary:

```yaml
name: Code Review Lite
on: [pull_request]

jobs:
  review-lite:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: masboyalexandria/code-review-lite@master
        with:
          path: .
          fail-on-red: "false" # set "true" to block merges on RED
```

Inputs:

| Input | Default | What it does |
|---|---|---|
| `path` | `.` | Directory or file to scan (space-separated for multiple paths) |
| `fail-on-red` | `"false"` | Fail the step on a RED verdict. Default is warn-only, so first runs never break your build |

Outputs: `verdict` (`red`, `yellow`, or `green`) and `lite-json` (path to
the machine-readable report, ready for `actions/upload-artifact`).

## What it has caught in the wild

- A silent fail-open: an invalid freshness parameter (`0`/`NaN`/negative)
  silently disabled a security check — found during a manual pass the
  scan pointed at, fixed by the author with a floor + fail-closed default.
- Empty and swallowing `catch` blocks hiding WAL failures in an SDK —
  flagged RED/YELLOW, replaced by the author with non-leaking diagnostics.
- A grader that only regex-checked output without ever calling the
  function under test.

## Want the deeper pass?

Lite is the free 60-second scan. The full review — fail-open hunting,
retry/idempotency analysis, concurrency and audit-trail findings with
file:line evidence — is available as an agent skill on Agensi:

**Code Review Lite (free) and Code Review Pro:** https://www.agensi.io/skills/code-review-lite-catch-the-bug-your-pr-missed

**Want Maya to review your repo line by line?** One [Maya Pass](https://masboyalexandria.github.io/maya-pass-nft/) (100 supply, 0.001 ETH on Base) redeems for one full repo review with a 3-day delivery target and an on-chain redemption flag. No profit promise — the value is the review itself. The free scan above stays free either way.

Free reviews of public repos are also offered in the AI Lounge builder
community — bring a repo, get the findings in the open.

## License

MIT. Built by Mas Boy — agent skills that ship proof, not promises.

## v1.2.0 — calibrated by an independent audit (Dec 2026)

An independent reviewer ran v1.1.0 across seven real repos and graded
every red finding in context: most were false positives (test fixtures,
documentation examples, generated Yarn PnP files, local untracked
`.env` files), and one genuine credential — a MongoDB URI with an
embedded password — was missed entirely. v1.2.0 fixes both directions:
fixture/doc/script/generated noise no longer manufactures red, expired
JWTs and untracked-`.env` secrets grade yellow, and credential-bearing
database URIs are now caught. Regression tests in `tests/` pin each
audit finding (`npm test`, 12/12).
