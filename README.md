# field-tested-skills

**Five battle-tested guardrail skills for solo builders shipping with AI — Push / QA / UI / Visual / Safety.**

English | [繁體中文](README.zh-TW.md)

![Paper UI before/after: AI-default card page vs. paper-ui-minimal](assets/paper-ui-before-after.png)

*Same calculator page at 390px. Left: what AI generates by default — purple gradient, card grid, invented trust badges. Right: after [`paper-ui-minimal`](skills/paper-ui-minimal/SKILL.md) — one focal number, rows instead of cards, borders only where you type.*

Every skill here passes one bar: **we use it ourselves, constantly, and it has solved real problems in production.** No theory compilations, no "best practices" rewrites. If a rule is here, breaking it cost us a lost commit, a fix that never reached production, or a poster with a wrong price. Skills that stop earning their keep get removed — this repo was trimmed from eight skills to four for exactly that reason — and a fifth was added only after it caught real findings scanning our own installed set.

## Install in 10 seconds

```bash
npx skills add lalawgwg99/field-tested-skills
```

Works with Claude Code, Cursor (2.4+), Muse, Codex, and Gemini CLI.

No Node, or using a chat-based agent? Paste a skill link into the conversation instead, e.g.:

```
https://raw.githubusercontent.com/lalawgwg99/field-tested-skills/main/skills/github-api-push/SKILL.md
```

## The five skills

| Skill | What it does |
|---|---|
| [`github-api-push`](skills/github-api-push/SKILL.md) | **Push.** Ship commits via the GitHub API when `git push` has no credential — base-SHA discipline, fetch/rebase order, the `\| tail` trap, bundled stdlib script |
| [`solo-qa-gate`](skills/solo-qa-gate/SKILL.md) | **QA.** Pre-ship gate: build-hash verification, HTTP 200 ≠ deployed, silent no-op edits, full-set comparison, 390px + iOS Safari checks |
| [`paper-ui-minimal`](skills/paper-ui-minimal/SKILL.md) | **UI.** Remove the AI-template look: max 3 colors, borders only on inputs/modals/tables, one 16px margin at 390px, ≥44px touch targets, one focal number ≥40px |
| [`visual-pipeline`](skills/visual-pipeline/SKILL.md) | **Visual.** Image/video pipeline: models never draw text, prices, or SKUs — two-stage posters with real typesetting, 3-retry self-check gate, FFmpeg assembly with measured QA |
| [`skill-safety-audit`](skills/skill-safety-audit/SKILL.md) | **Safety.** Audit a skill before installing it: source tiers, dead-link stop, no silent substitution, version+hash pinning, pre-install diff, automatic traffic-light gate v3 (`skill_check.py`: paste a link; green = no known pattern + complete audit, install the audited commit-pinned copy; yellow states risks; red stops; fail-closed, seen≠approved registry, bubblewrap-only sandbox trial with random bait keys, capability gains on update upgrade the light) plus read-only scanner (stdlib only) |

Trigger examples — just say things like:

- "git push has no credential here. Use github-api-push to land this commit."
- "Before you deploy, run the solo QA gate. Prove production serves the new build."
- "This dashboard looks like every AI template. Remove the card grid and gradient."
- "Make a poster for this product. Follow visual-pipeline — the model must not draw the price."
- "Audit this skill before installing it. Pin the version and hash, and stop if the link is dead — no substitutes."

## Companion

[**seo-audit-skill**](https://github.com/lalawgwg99/seo-audit-skill) — same author's SEO audit skill: deterministic five-dimension scoring engine with evidence-graded checks, a free web checker, and a fix plan your coding agent can execute. Kept in its own repo because it ships an engine, not just rules.

## Non-goals

- Not a framework, component library, or prompt collection — operating rules your agent applies to your own stack.
- No skills we don't use ourselves. Popular topics we have no production scars from don't get in.
- No free customization or installation tutoring. Bug reports need reproduction steps (see issue template).

## Where this comes from

These rules run daily across a portfolio of production sites. The design rules were paid for by real user complaints about boxed-in pages; the push skill by commits eaten by a `| tail` pipeline; the QA gate by a "verified" deploy that served the old version for a day. We keep using all five, and update them when production teaches us something new. The safety audit earned its place by scanning our own 50 installed skills: 1 high, 40 medium, 8 low, 1 clean — mostly missing version pins, plus real `npx …@latest` auto-exec instructions hiding in otherwise trusted skills.

MIT licensed. Issues and PRs with reproduction steps welcome.
