---
name: affiliate-link-verification
description: Verify affiliate partners and every generated link before publishing. Use when adding affiliate, referral, or commission links to a site, choosing between a merchant-direct program and an intermediary network, or debugging links that land on homepages or lose tracking parameters. Covers partner payout due diligence, landing-page verification with attribution intact, honest handling of bot-walled checks, and keeping identity/bank/tax registration steps with the account owner.
license: MIT
compatibility: Works with Claude Code, Cursor (2.4+), Muse, Codex, and Gemini CLI. Pure Markdown rules, zero dependencies.
---

# Affiliate Link Verification — Earn Only From Links You Checked

Affiliate income fails silently: the partner that never pays, the link that
lands on a homepage, the tracking parameter stripped by a redirect, the
channel verification that was never actually settled. None of these throw
errors; they just pay zero while looking finished. This skill is the
checklist run before any commission link goes live on production sites,
where every rule below corresponds to a real zero.

## Check the Partner Before Recommending It

- Search for payout complaints, arrears reports, and court or enforcement
  records against the partner before generating its links. A partner that
  does not pay is worse than no partner, however good the rate looks. (One
  intermediary we evaluated was under court enforcement for unpaid
  commissions; the check caught it before a single link shipped.)
- Read the partner's own terms and record: commission basis, cookie
  window, payout threshold, payment method. Marketing claims about rates
  are unverified until the terms page confirms them.
- Prefer a merchant-direct program over an intermediary covering the same
  merchant when the intermediary carries any payout doubt. If you choose
  the intermediary anyway, name the reason.
- Retract openly the same day adverse evidence surfaces: name what the
  check found, remove or replace the links, state what replaces them. No
  page keeps earning for a partner you no longer trust.

## Settle Verification Before Generating at Scale

- Partner approval and channel/site verification settle first. Links
  generated against an unsettled verification state get redone when the
  outcome changes.
- When channel verification fails, test a clean URL with no parameters and
  an inner-page URL before concluding the domain is ineligible. A
  verification fetch that cannot match a parameterised homepage proves
  nothing about the domain.
- Ask the account owner to approve an API or platform test against their
  account before running one, and report what the test proved separately
  from what it assumed.
- Keep a working route live while verification is pending (e.g. direct
  merchant links) so revenue work does not wait on a platform review.
  Label the pending route plainly.

## Verify Every Link Lands Where It Should

- Open every generated link and record where it lands: intended product or
  page shown, tracking/marker parameters surviving the redirect chain,
  product and price matching the page that carries the link.
- A homepage landing is a finding to disclose, not a pass. Some platforms
  land deep links on their homepage by design; keep such a link only with
  that limit stated in the delivery report.
- Log per link: verification date, landing URL, tracking result. A link
  with no log entry is unverified, however recently it was generated.
- Recheck after any partner, platform, or domain change, and after any
  dead-link report. Verification under an old domain proves nothing under
  the new one.
- Verify a small first batch end to end before generating the full set, so
  a landing or tracking defect costs one batch, not the whole site.

## Handle Blocked Verification Honestly

- Bot wall, captcha, or login barrier: mark the link **unverified**. Never
  report a blocked check as a passed check.
- Retry through a different route (live browser, merchant search path)
  before publishing as verified; log the retry result either way.
- Publish an unverified link only when the owner accepts it with the
  unverified state named, and schedule its recheck. Silence about the
  state reads as verification.

## Keep Registration With the Owner

- Affiliate accounts bind to identity, bank, and tax records. Fill only
  public profile fields when helping register; identity numbers, bank
  details, tax data, and passwords stay with the owner through their own
  secure entry.
- Summarise every field filled and every field left for the owner before
  any final submit; the owner makes the final submission.
- Report payout readiness separately from link readiness. Links can earn
  while payout details still wait on the owner; the report names which
  side is waiting on whom.
