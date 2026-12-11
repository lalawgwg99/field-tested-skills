---
name: pasteable-delivery
description: Deliver text, code fixes, and messages the user will copy, paste, and run themselves. Use when handing over a macro fix, a script snippet, a message draft, or any artifact the user pastes into their own application. Core rules - verify in the exact runtime the user runs, paste only what changed, hand over clean text with no process notes mixed in, and stop instead of offering to do the next step for them.
license: MIT
compatibility: Works with Claude Code, Cursor (2.4+), Muse, Codex, and Gemini CLI. Pure Markdown rules, zero dependencies.
---

# Pasteable Delivery — Hand Over Text That Just Works When Pasted

A large share of agent output is not executed by the agent; it is copied by
a human into Excel, a chat app, a settings field, or someone else's code.
That delivery has its own failure modes: tested in the wrong application,
buried in explanation so the copy grabs the wrong lines, a full file
re-pasted for a two-line fix so the change is invisible. This skill is the
discipline for handoffs that survive contact with the user's clipboard. It
comes from repeated real corrections: "I can't copy this," "nothing
changed," "just give me the text."

## Verify in the Runtime the User Actually Runs

- Test a fix in the same application the user will run it in before
  claiming it works. A macro tested in a substitute spreadsheet app is
  untested in the user's app, and you say so plainly.
- Name both applications when they differ: the one you tested in, the one
  the user runs. Never report a measurement from the substitute as a
  result in the user's application.
- Know the target app's text-eating habits. Example: Excel strips
  trailing spaces in printed headers, so "pad the header with spaces"
  silently does nothing — change the margin property instead. Every
  paste target has an equivalent trap; find it before delivery, not after
  the user reports no change.
- When you cannot run it in their application, ask the user to confirm the
  result there, and correct openly when they say nothing changed. Their
  runtime is the ground truth; your test was a proxy.

## Paste Only What Changed

- For a small fix to code the user already has, paste only the changed
  lines, each with its location so they can find the spot without hunting
  through a full file.
- Never re-paste a whole macro or file for a small fix. A full re-paste
  hides the change, invites a fresh mistake, and overwrites any local
  edits the user made since.
- Keep changed lines in the order and exact wording the user can paste
  directly — no re-indentation surprises, no smart quotes, no placeholder
  brackets left for them to guess.
- Split a large change into one small pasteable fix at a time; confirm
  each in the user's runtime before sending the next.

## Hand Over the Text and Stop

- Give the exact text asked for, in a clean copyable block, and stop.
  Process notes, explanations, and caveats go outside the block, never
  inside it — the block must be copyable as it stands.
- Do not append offers to send the message, file the text, or edit their
  file after handing it over. When the user said they will paste it
  themselves, the delivery is the finished work.
- Do not end a pasteable delivery with a follow-on question. If a decision
  is genuinely needed, ask it before the block, not after.
- If the user says they cannot copy from your output format, change format
  immediately (plain code block, separate lines, file attachment) instead
  of repeating the same format louder.

## When It Doesn't Work

- Ask for a screenshot or the exact error/reply from their application
  when your test and their result disagree. Debug from their evidence,
  not from your assumption that the paste went fine.
- Own the miss plainly, state the real cause once known, and send only
  the corrected lines — not a fresh full file.
