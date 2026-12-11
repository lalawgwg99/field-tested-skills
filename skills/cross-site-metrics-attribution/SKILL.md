---
name: cross-site-metrics-attribution
description: Attribute analytics numbers to the right site, source, and period before drawing conclusions. Use when comparing traffic across multiple sites or properties, deciding whether to keep, grow, or shut down a site, or reporting Search Console and Analytics figures. Prevents the classic failure of judging one site with another site's numbers because two properties had similar names or a bare number lost its label in transit.
license: MIT
compatibility: Works with Claude Code, Cursor (2.4+), Muse, Codex, and Gemini CLI. Pure Markdown rules, zero dependencies; applies to Google Search Console, Google Analytics, and any per-property analytics.
---

# Cross-Site Metrics Attribution — Bind Every Number Before Judging

The most expensive analytics error is not a wrong formula; it is a correct
number attached to the wrong site. Two properties with similar names, a
figure copied into a note without its label, a comparison across mismatched
periods — and a healthy site gets judged as dying, or a dead one as
growing. This skill exists because that exact mistake produced a confident
keep-or-close verdict on the wrong site's data. The fix is boring and
absolute: no number travels without its binding.

## The Binding Rule

Every number you capture carries four labels, written down at capture time,
not reconstructed later:

1. **Site** — name and domain.
2. **Source** — Search Console, Analytics, server logs, etc.
3. **Period** — exact date range.
4. **Metric definition** — clicks, impressions, sessions, engaged sessions;
   these are not interchangeable.

- Before reading values, verify the property identity against the domain
  in the property header. Similar property names are the trap; confirm the
  domain or property ID matches the site you mean.
- Carry the binding into every note, table, and draft. Never move a bare
  number between sites, sessions, or reports.
- A number whose binding you cannot reverify gets dropped, and you say it
  was dropped. A missing number beats a confident verdict built on the
  wrong site.

## Compare Only Like With Like

- Align period and metric definition across sites before comparing. When
  periods differ, print the period beside each site.
- Keep search data and session data apart. Clicks, impressions, and
  average position come from the search property; sessions and engagement
  come from the analytics property. One comparison line never mixes the
  two sources.
- Check channel mix before treating analytics volume as real audience. A
  direct-heavy mix with almost no search traffic reads as bot-inflated
  until the search property confirms real demand. (In the incident behind
  this skill, most "users" on one property were bots; the search property
  told the true, much smaller story.)

## Show the Derivation Before the Verdict

- Present every figure with site, source, and period attached, so the
  reader can trace it back to its property without asking.
- Separate measured fact from estimate in the same sentence where the
  number appears. For any derived number, show the formula instead of
  presenting it as read.
- Cross-check one metric against another from the same property before
  concluding. Indexed pages, impressions, and clicks that disagree in
  scale stop the verdict until you recheck which property you are in.
- Judge a site on its own trend over several periods before ranking it
  against another site; a single-period comparison hides growth direction.

## When Attribution Fails, Correct Openly

- A user asking "which site is that number from?" is a full recheck order,
  not a clarification. Pull each property again, name the site each figure
  actually belongs to, and retract every conclusion built on the wrong set
  before offering a new one.
- Republish corrected figures with their bindings, and restate the verdict
  only from the corrected set. Do not quietly patch the number and keep
  the old conclusion.

## Working Habits That Prevent It

- Pull every property in one session, side by side, and label each capture
  before moving on. This removes the copy step where bindings break.
- Keep a per-site metrics log with the binding beside each entry; read
  trends from the log instead of re-pulling single periods for
  keep-or-close decisions.
- When a login expires and you must reuse yesterday's snapshot, say so in
  the report with the snapshot date. Stale numbers labeled as stale are
  usable; stale numbers presented as fresh are not.
