# field-tested-skills

**Agent skills we actually use every day — rules learned from real production failures, not compiled from docs.**

English | [繁體中文](README.zh-TW.md)

Every skill in this repo passes one bar before it gets in: **we use it ourselves, constantly, and it has solved real problems in production.** No theory compilations, no "best practices" rewrites. If a rule is here, breaking it cost us a lost commit, a wrong verdict, a zero-commission month, or a poster with a wrong price. Skills that stop earning their keep get removed.

## Install in 10 seconds

```bash
npx skills add lalawgwg99/field-tested-skills
```

Works with Claude Code, Cursor (2.4+), Muse, Codex, and Gemini CLI.

No Node, or using a chat-based agent? Paste a skill link into the conversation instead, e.g.:

```
https://raw.githubusercontent.com/lalawgwg99/field-tested-skills/main/skills/github-api-push/SKILL.md
```

## What's inside

| Skill | What it does |
|---|---|
| [`paper-ui-minimal`](skills/paper-ui-minimal/SKILL.md) | Remove the AI-template look: max 3 colors, borders only on inputs/modals/tables, one 16px margin at 390px, ≥44px touch targets, one focal number ≥40px |
| [`solo-qa-gate`](skills/solo-qa-gate/SKILL.md) | Pre-ship QA for solo/AI-assisted builders: defaults audited like data, full-set comparison instead of spot checks, deploy verification beyond HTTP 200 |
| [`github-api-push`](skills/github-api-push/SKILL.md) | Push commits via the GitHub API when `git push` has no credential — base-SHA discipline, fetch/rebase order, bundled stdlib script |
| [`visual-pipeline`](skills/visual-pipeline/SKILL.md) | Image/video production pipeline: models never draw text, two-stage posters, 3-retry self-check gate, FFmpeg assembly with measured QA |
| [`cross-site-metrics-attribution`](skills/cross-site-metrics-attribution/SKILL.md) | Bind every analytics number to site/source/period before judging — never grade one site with another site's data |
| [`affiliate-link-verification`](skills/affiliate-link-verification/SKILL.md) | Partner payout due diligence and per-link landing verification before any commission link goes live |
| [`pasteable-delivery`](skills/pasteable-delivery/SKILL.md) | Hand over text/code the user pastes and runs themselves: verify in their runtime, paste only what changed, stop |
| [`drive-time-verification`](skills/drive-time-verification/SKILL.md) | Route to the town office, not the boundary centroid — verified drive times before pricing delivery |
| [`video-character-lock`](skills/video-character-lock/SKILL.md) | **Draft — in self-use validation, not yet published.** Same recurring character across AI video segments without built-in video generation: character sheet, verbatim description reuse, frame-extraction audit |

Trigger examples — just say things like:

- "git push has no credential here. Use github-api-push to land this commit."
- "Make a poster for this product. Follow visual-pipeline — the model must not draw the price."
- "Compare traffic across my three sites and tell me which to shut down. Bind every number first."
- "This dashboard looks like every AI template. 去 AI 味 — remove the card grid and gradient."

## Non-goals

- Not a framework, component library, or prompt collection — these are operating rules your agent applies to your own stack.
- No skills we don't use ourselves. Popular topics we have no production scars from don't get in.
- No free customization or installation tutoring. Bug reports need reproduction steps (see issue template).

## Where this comes from

These rules run daily across a portfolio of production sites. The design rules were paid for by real user complaints about boxed-in pages; the metrics rule by a keep-or-close verdict built on the wrong site's numbers; the push skill by commits eaten by a `| tail` pipeline. We keep using all of them, and we update them when production teaches us something new.

MIT licensed. Issues and PRs with reproduction steps welcome.
