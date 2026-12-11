---
name: solo-qa-gate
description: Pre-ship QA gate for solo developers and AI-assisted builders. Use before deploying any website, tool, or data pipeline change; when verifying a fix actually reached production; when defaults, prices, rates, or calculated values must match a source; or when a change "looks done" but was never checked on a real phone screen (390px). Covers default-value audits, full-set comparison instead of spot checks, deploy verification beyond HTTP 200, and rebuild discipline.
license: MIT
compatibility: Works with Claude Code, Cursor (2.4+), Muse, Codex, and Gemini CLI. Pure Markdown checklist, zero dependencies.
---

# Solo QA Gate — Ship It Only After It Survives This

When you build alone with an AI, nobody else catches your bugs — your users
do, in public. Every rule below exists because skipping it once shipped a
real defect: wrong default values nobody checked, a fix that never reached
production because the build was stale, a deploy "verified" by a 200 status
that was serving the old version.

Run this gate before every deploy. A change is not done when the code is
written; it is done when the production site provably serves the new behavior.

## 1. Defaults Are Data — Audit Them Like Data

- Every default value (preset amount, rate, wattage, percentage, sample
  input) must cite a source: official document, measured value, or stated
  assumption. A default with no source is a bug waiting for a user.
- Defaults silently teach users what "normal" looks like. A preset that is
  3× too high does more damage than a crash — nobody reports it.
- When you change a data pipeline, re-audit every default it feeds, and
  periodically audit all defaults across the whole product, not just the
  page you touched.

## 2. Compare the Full Set, Never Spot-Check

- After any parser, scraper, migration, or calculation change, compare
  **every** record against the source — row by row, programmatically.
  Checking three rows and declaring consistency is how 14 missing records
  ship.
- Test the edges the parser assumes away: lowercase model numbers, empty
  fields, boundary dates, rounding direction. For money, rounding rules
  come from the governing document's fine print — never assume round-half-up.
- If your audit conclusion contradicts a passing test suite, suspect the
  audit first. Reconcile before you "fix" working code.

## 3. A Fix That Isn't Built Isn't a Fix

- Edit source → build immediately → confirm the new hashed asset contains
  the fix keyword → deploy → fetch production and confirm the hash changed.
  Skipping the build step ships the old bundle with new confidence.
- Add a stale-build guard to any sweep/audit script: production asset hash
  must equal the latest local build hash, or the check fails loudly.

## 4. Deploy Verification: 200 Proves Nothing

- `curl` returning 200 only proves *a* version is up — the old one also
  returns 200. Verify content that exists only in the new version (a new
  string, a changed number), or check the platform's deployment status.
- When a framework upgrade fails to build on the host (engine version
  mismatch is the classic), the old site keeps serving 200s while you
  "verify" the wrong version. Check the deployment log, pin the runtime
  version the framework requires, and re-verify.
- Do not sleep-wait for deploys. Fetch, compare, fetch again if needed.

## 5. Silent No-Ops Are the Default Failure Mode

- String replacement that matches nothing does not error. Every
  search-and-replace edit gets an assertion (`assert old in text`) or a
  grep afterwards proving the change landed.
- Relative import paths pass syntax checks and unit tests, then explode at
  build time. Add an import-resolution check to your test suite.
- Template conditionals: insert inline without adding stray newlines, or
  every page's bytes change and your diff/deploy tooling chokes on
  thousands of phantom changes.

## 6. Verify Where Users Actually Are

- Screenshot at 390px and tap every button yourself, as a first-time phone
  user. Desktop verification is half a verification.
- Platform quirks are real: iOS Safari ignores `<a download>` (open a new
  tab for long-press save), clipboard APIs fail without fallback, popups
  get blocked silently. Each needs a fallback path, tested.
- Sound, vibration, and animation features are only "done" when they run on
  a real device. A user's device report overrides your desktop conclusion —
  change approach, do not re-tune the same one.

## 7. Copy Is Part of QA

- First sentence of every tool page: what you enter, what you get. Delete
  filler; users do not read fog.
- Full-text sweep before shipping: duplicated characters, typos, stale
  numbers, leftover placeholder text. One typo on a money page costs more
  trust than a missing feature.

## 8. Secrets and Platform Traps

- Never round-trip a config object through an API that redacts secret
  values on read — writing it back wipes the secrets. Change secrets in
  the dashboard, or patch only the fields you mean to change.
- Know your platform's silent drops: unrendered template slots discard
  scripts, scoped styles miss dynamically injected elements, a hardcoded
  meta tag can override your robots directive. When something "should work"
  and does nothing, suspect the platform eating it.

## The Gate (All Must Pass Before You Say "Shipped")

1. Defaults changed or touched: each one sourced and re-verified.
2. Data pipeline changed: full-set comparison run, zero unexplained diffs.
3. Build run after the last source edit; production hash matches.
4. Production content check: new-version-only string/number present.
5. 390px screenshot taken; every button tapped; no overflow, no clipping.
6. Copy swept: no typos, no duplicated characters, no stale values.
7. Anything you could not verify: stated plainly, with what remains.
   "Probably fine" is not a verification result.
