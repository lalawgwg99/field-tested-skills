---
name: paper-ui-minimal
description: Enforce a minimalist paper-toned, borderless ("less-box"), mobile-first (390px) UI design system with high-legibility typography. Use when building or restyling web apps, landing pages, calculators, dashboards, or tools; when the user asks to remove "AI slop" styling （去 AI 味）, fix cluttered card grids, purple/blue gradients, or boxed-in mobile layouts; or when a page must read well on a 390px phone screen.
license: MIT
compatibility: Works with Claude Code, Cursor (2.4+), Muse, Codex, and Gemini CLI. Pure Markdown rules, zero dependencies.
---

# Paper UI Minimal — Less-Box Design System

AI-generated pages all look the same: purple gradient hero, centered headline,
a grid of identical rounded cards with soft shadows, and text squeezed into
boxes until a phone screen has no room left to breathe. This skill is a set of
hard rules that break that template. It comes from a production tools site
where every rule below was paid for by a real user complaint.

The core idea: **boxes are the laziest way to separate sections.** Every layer
of border + padding + margin eats width. On a 390px phone, three nested layers
leave barely 300px for actual content. Separate sections with whitespace,
type size, font weight, and flat color blocks instead.

## Before You Write Any UI Code

1. Write one sentence: what does this page let the user do, and what is the
   single focal point of the first screen? If you cannot answer, do not start.
2. Pick one explicit style direction (editorial minimal, brutalist, retro…)
   and stay consistent. Do not blend a little of everything.
3. Define design tokens up front as CSS variables and do not improvise later:
   - Type: one display font, one body font.
   - Color: a small set of main colors plus exactly one accent, with dark-mode
     counterparts.
   - Spacing scale: deliberately uneven (see Rhythm below).
4. Refuse the defaults: no purple/blue gradients, no Inter-by-default, no
   identical rounded light-gray cards everywhere.

## Hard Rules

### 1. Less-box layout

- Separate sections with whitespace, type-size contrast, font weight, and
  flat color blocks. At most one 1px hairline divider between sections.
- Never use card borders, outlines, shadows, or rounded containers to lay out
  a page.
- Borders are allowed only on: form inputs, modals/dialogs, tables, and
  selectable interactive regions. Everything else: remove the box.
- Lists, stats, and feature rows are **rows** (title + description + value on
  the right), not card matrices.
- Left-align by default. Section spacing has rhythm — deliberately varied,
  never mechanically equal.

### 2. Color discipline

- Max 3 colors: a warm paper background (e.g. `#FAF9F6`), deep ink text
  (e.g. `#1C1C1C`), and one functional accent. Neutrals derived from the ink
  color at low opacity do not count as extra colors.
- Never use default SaaS purple/blue gradients. No gradient hero, no glowing
  icon chips.
- The accent color is for actions and the one focal number — not decoration
  sprinkled everywhere.

### 3. Mobile-first at 390px

Design and verify at 390px width first; desktop is the adaptation, not the
other way around.

- Exactly **one** layer of 16px side margin for the whole page. Never stack
  page margin + card padding + input padding (three layers).
- Real content width ≥ 84% of the screen (≥ 328px at 390px).
- Touch targets ≥ 44px tall, ≥ 8px apart. No hover-only affordances — phones
  have no hover; anything that only appears on hover is broken.
- Zero horizontal overflow. Text must not be clipped or wrap into a dangling
  orphan character.

### 4. Type hierarchy

- Headings ≥ 26px, body ≥ 14px, supporting text ≥ 12px.
- The key number on the page is the largest thing on it (≥ 40px), and there
  is exactly **one** visual focal point per page.
- Hierarchy comes from size and weight only — not from boxes or color stacks.
- All currency, percentages, timers, and tabular data use
  `font-variant-numeric: tabular-nums` so digits do not jitter.

### 5. One page, one job

- The most-used action (enter amount, pick date, see result) lives on the
  first screen. Secondary content goes below or behind a disclosure. Never
  make the user scroll past decoration to reach the tool.
- Pages longer than ~3 screens get a sticky category nav (horizontal chips)
  that jumps to sections, with `scroll-margin-top` so headings are not
  covered, and the active chip highlighted as the user scrolls.
- Copy says what it does in the first sentence: "Enter X, get Y." Delete
  filler. No marketing fog.

### 6. States and themes

- Empty, loading, and error states follow the same less-box rules: text and
  whitespace, not alert boxes.
- Light and dark mode must both work; color-block sectioning must remain
  legible in both.

## Anti-Patterns (Never Ship These)

- Centered hero: big headline + subtitle + button, followed by a card matrix.
- Identical cards repeated with the same spacing, width, and height.
- Every KPI wrapped in its own bordered card with a glowing icon.
- Purple/blue gradients, glassmorphism panels, drop shadows as decoration.
- Dark mode by default when nobody asked for it.
- Equal spacing everywhere — the metronome layout is an AI tell.
- Inline-style containers (`style="background:…;border:…;padding:…"`) that
  escape your stylesheet audit. If you audit boxes, scan inline styles too,
  and re-check every page type and interaction state (expanded panels,
  result states), not just the homepage.

Full list with before/after reasoning: `references/anti-patterns.md`.
CJK typography specifics: `references/zh-tw-type.md`.

## Verification Checklist (Run Before Calling It Done)

1. Count the boxes on the first screen: container boxes ≤ 1.
2. For every remaining border, ask: "If I remove this box, does it get harder
   to understand?" No clear answer → remove it. List each kept box with its
   reason when you deliver.
3. Screenshot at 390px: content width ≥ 328px, no horizontal overflow, no
   clipped text, touch targets ≥ 44px.
4. Colors used ≤ 3 plus ink-derived neutrals. No purple/blue gradient.
5. One focal point; key number ≥ 40px; headings ≥ 26px; body ≥ 14px.
6. Tabular numbers everywhere digits align in columns.
7. Light and dark mode both legible.
8. Any rule you could not follow: state which one and why. Never silently
   skip a rule.

Deliver with the 390px screenshot and the kept-box list. A design that cannot
show its mobile screenshot is not finished.
