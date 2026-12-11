---
name: visual-pipeline
description: Produce images and short videos through a repeatable, verifiable pipeline instead of one-shot generation. Use for illustrations, posters, social cards, product ads, covers, and short videos. Core rule - never let an image model render text, prices, or model numbers; generate a clean text-free base, then overlay real text and product photos with HTML/CSS or Pillow. Includes structured prompt expansion, a 3-retry self-check gate, and FFmpeg assembly with measured QA.
license: MIT
compatibility: Works with Claude Code, Cursor (2.4+), Muse, Codex, and Gemini CLI. Method only, zero dependencies; rendering uses whatever image model, browser, Pillow, and FFmpeg you already have.
---

# Visual Pipeline — Generate, Verify, Then Deliver

"Generate an image" as a single step produces garbled text, drifting product
shapes, deformed hands, and a plastic AI look — and the generation report
says "success" anyway. This skill turns image and video production into a
pipeline with a routing decision up front and a self-check gate before
delivery. It runs a production content operation where posters carry real
prices and model numbers that must be exactly right.

## Route First: Pure Visual vs. Text-Bearing

- **Pure visual** (illustration, scene, mood image): expand the prompt
  (below) and generate directly.
- **Text-bearing** (poster, flyer, social card, anything with headlines,
  prices, SKUs, model numbers): two-stage pipeline, no exceptions.
  **Never let the image model draw text or product numbers.** Latin text
  sometimes survives; CJK text and model numbers reliably break, and a
  wrong price on a poster is a business error, not a typo.

## Structured Prompt Expansion (Pure Visual)

Before generating, expand the user's one-liner into a structured English
prompt with every field filled:

- Subject with material and texture detail
- Light direction, time of day, mood
- Camera and focal length (e.g. 35mm / 85mm)
- Depth of field and bokeh
- Composition and negative space (rule of thirds, where text could go later)
- Negative constraints: `no text, no watermark, no plastic AI look, no
  extra clutter, no deformed hands`

## Two-Stage Pipeline (Text-Bearing)

1. **Stage 1 — model makes only the clean base.** Text-free scene or
   cutout material. Prompt explicitly: `no text, no letters, no numbers,
   no logos`. Product shots never come from the model — use the official
   product photo; a generated product always drifts from the real one.
2. **Stage 2 — typeset for real.** Overlay the actual product photo and
   render headlines, prices, and specs with HTML/CSS (screenshot export)
   or Pillow. Use a font that covers your script (for CJK, point Pillow at
   a Noto Sans/Serif CJK file — the default font renders tofu). Export at
   print resolution so scaling stays sharp.
3. Every number on the poster comes from the user or an official source.
   Never fill in a price or model number from memory.

## Self-Check Gate (Before Delivery)

- **Open the output and look at it.** A "generation succeeded" report is
  not verification.
- Any of these blocks delivery: garbled text, deformed hands or objects,
  product appearance that doesn't match the official photo, heavy AI look
  (plastic skin, over-smoothing, fake lighting).
- Fix order: adjust prompt and regenerate → fix layout or swap material.
  **Retry cap: 3.** After 3 failures, change approach (different model,
  switch to two-stage, use a real photo) or report back. Never ship the
  least-bad failure silently.

## Video Assembly

- Prefer high-quality static keyframes (from the routes above) plus
  programmatic FFmpeg editing: `xfade` transitions, `zoompan` camera
  moves, music mixing, burned subtitles via the `subtitles` filter (point
  it at a font directory or subtitles drop glyphs).
- Ads: no generated text inside the frame; subtitles are burned in post.
  Product appearance follows the official photo exactly.
- **Measured QA before delivery:** check specs, black first frame, frozen
  or black segments, single-frame flicker, loudness (LUFS) and true peak,
  mid-video silence, and subtitle safe areas against platform UI. Any
  hard failure blocks delivery; fix and re-measure. Measurement catches
  "broken" (black frames, loudness, subtitles under platform buttons);
  your eyes catch what measurement can't (garbled text, deformation,
  pacing, AI look). Run both.
- Watch the whole final cut once before delivering. Check subtitle text
  against the script word by word.

## Pitfalls

- Model-drawn CJK text always breaks. Don't gamble on "maybe this time" —
  text goes through stage 2, period.
- Pillow needs an explicit CJK font path; FFmpeg subtitles need `fontsdir`
  or `force_style`, or glyphs vanish.
- Per-megapixel image pricing: validate composition small, render final
  resolution only after the layout is approved.
- Model names retire fast. A script hardcoding last year's image model
  breaks on its deprecation date; check the provider's deprecation page
  before wiring a model in.
- External model keys go through a secret store or environment variable —
  never pasted into chat, never committed, never written to notes. A key
  that appeared in chat is leaked; rotate it.

## Verification

- Pure visual: opened and checked — subject, light, hands/objects, overall
  texture, no gate failures.
- Poster: every character, price, and model number compared against the
  source; edges and resolution checked zoomed in.
- Video: measured QA passed, contact sheet and hook frames eyeballed, full
  cut watched, subtitles proofed against script.
- New external model: one test image or 5-second clip first; confirm unit
  price and output quality before it enters the pipeline.
