---
name: solo-qa-gate
description: Pre-ship QA gate for solo developers and AI-assisted builders. Use before deploying any website, tool, or data pipeline change, and when verifying a fix actually reached production. Covers build-hash verification, deploy checks beyond HTTP 200, silent no-op edits, full-set comparison instead of spot checks, 390px + iOS Safari checks, and never writing back redacted config.
license: MIT
compatibility: Works with Claude Code, Cursor (2.4+), Muse, Codex, and Gemini CLI. Pure Markdown checklist, zero dependencies.
---

# Solo QA Gate — Ship It Only After It Survives This

Requires: nothing. A browser, `curl`, and the discipline to run the gate.

## When to Use

- Before every deploy of a website, tool, or data pipeline.
- When a fix "looks done" but nobody proved production serves it.
- After parser/scraper/migration changes, and before saying "shipped".

## Procedure

1. **Build, then prove the build.** Edit source → build immediately → confirm the new hashed asset contains the fix keyword → deploy → fetch production and confirm the asset hash changed. A fix that isn't built isn't a fix; add a stale-build guard (production hash must equal latest local build hash) to any sweep script.
2. **200 proves nothing.** `curl` 200 only proves *a* version is up — the old one also returns 200. Verify content that exists only in the new version (new string, changed number), or read the platform's deployment status. Framework upgrades that fail to build on the host (engine-version mismatch is the classic) leave the old site serving 200s while you "verify" the wrong version. Don't sleep-wait: fetch, compare, fetch again.
3. **Compare the full set, never spot-check.** After any parser, scraper, migration, or calculation change, compare every record against the source programmatically. Three good rows is how 14 missing records ship. Test what the parser assumes away: lowercase model numbers, empty fields, boundary dates, rounding direction (money rounding comes from the governing document's fine print — never assume round-half-up). If your audit contradicts a passing test suite, suspect the audit first.
4. **Hunt silent no-ops.** A string replacement that matches nothing does not error: assert `old in text` or grep afterwards. Relative import paths pass syntax checks and unit tests, then explode at build time — add an import-resolution check. Template conditionals go in inline; stray newlines change every page's bytes and choke diff/deploy tooling with phantom changes.
5. **Verify at 390px, on the real platform.** Screenshot at 390px, tap every button as a first-time phone user; desktop is half a verification. iOS Safari ignores `<a download>` (open a new tab for long-press save), clipboard APIs fail without fallback, popups get blocked silently — each needs a tested fallback. Sound, vibration, and animation are "done" only when they run on a real device; a user's device report overrides your desktop conclusion.

## Pitfalls

- **Never write back a redacted config.** APIs that redact secret
  values on read will wipe those secrets if you PATCH the whole object
  back. Change secrets in the dashboard, or patch only named fields.
- **Platforms silently drop things.** Unrendered template slots discard
  scripts, scoped styles miss dynamically injected elements, a
  hardcoded meta tag overrides your robots directive. When something
  "should work" and does nothing, suspect the platform eating it.

## Verification

All must pass before you say "shipped": build run after the last edit
and production hash matches; new-version-only content present in
production; full-set comparison zero unexplained diffs; 390px
screenshot taken, every button tapped, no overflow or clipping;
anything unverified stated plainly with what remains. "Probably fine"
is not a verification result.
