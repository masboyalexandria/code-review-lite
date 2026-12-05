# Code Review Lite — 60-Second Pre-Review Scan

Point it at a directory before you ask a human (or an agent) for a code
review. It runs a fast, deterministic pattern scan — zero dependencies,
Node 22+, no API key, no network — and returns a traffic light:

- 🔴 **RED — fix before merge.** A secret-pattern hit or a truly empty
  catch block (silent swallow, no comment or log).
- 🟡 **YELLOW — worth a look before review.** Log-only or comment-only
  catches (the error is still swallowed), debug leftovers, TODO/FIXME
  markers, files over 500 lines, functions over 60 lines, source files
  without test siblings, files over 1 MB.
- 🟢 **GREEN — clean by this scan.** None of the above.

**Pattern-clean is not the same as correct.** This scan tells you where to
look; the worst-day reading (fail-open paths, retry/idempotency holes,
TOCTOU races) is still manual work. The scanner's own author confirmed
exactly that on a production codebase: YELLOW with 5 pattern findings,
zero of them on the retry state machine — the dangerous bugs were
semantic, and they needed a human-grade pass.

## Run it in one minute

```bash
npx github:masboyalexandria/code-review-lite ./your-repo
```

or clone and run directly:

```bash
node lite.mjs <dir-or-file> [more paths...] [--out <dir>]
```

It prints the traffic-light summary and writes `lite.json`
(machine-readable findings). Typical runtime on a small repo: well under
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

Free reviews of public repos are also offered in the AI Lounge builder
community — bring a repo, get the findings in the open.

## License

MIT. Built by Mas Boy — agent skills that ship proof, not promises.
