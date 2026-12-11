# CJK Typography Notes （繁體中文排版）

Rules for Traditional Chinese (and CJK generally) interfaces under the
paper-ui system. Most "AI template" pages fail CJK text in predictable ways;
these are the fixes.

## Font stack

- Body: `"Noto Sans TC", "PingFang TC", "Microsoft JhengHei", sans-serif`.
- Editorial/display headings may use a serif (`"Noto Serif TC", serif`) for
  the paper feel — one display font, one body font, never three.
- Never let the browser fall back to a Simplified-Chinese font for
  Traditional text; glyphs differ and native readers notice instantly.
  Set `lang="zh-Hant"` (or `zh-TW`) on the document.

## Line height and spacing

- CJK glyphs are full-width squares; body line-height needs more air than
  Latin text: 1.7–1.8 for paragraphs, 1.3–1.4 for headings.
- Do not add letter-spacing to body text. A touch (0.02–0.05em) is fine for
  large headings only.
- Mixed CJK + Latin/digits: keep the same font-size; do not shrink the Latin
  runs. Add no manual spaces around numbers — use `text-autospace` where
  supported and let it degrade gracefully.

## Numbers

- `font-variant-numeric: tabular-nums` on every amount, percentage, date,
  and timer so columns align and values do not jitter when they update.
- Currency: `NT$1,234` or `1,234 元` — pick one per product and stay with it.
  Thousands separators always on for amounts ≥ 10,000.
- The focal number (≥40px) may use a lighter weight at large size; CJK
  strokes get heavy fast, so 500–600 weight reads better than 800 at 48px+.

## Wrapping discipline at 390px

- Headings must not strand a single character on the last line （掛尾）.
  Shorten the heading or allow a deliberate break before it happens by
  accident.
- `word-break: break-all` is forbidden for prose; it shreds Latin words and
  numbers. Default CJK breaking is correct — fix the copy length instead.
- Buttons and chips: single line, no wrap. If the label wraps at 390px, the
  label is too long — shorten it, do not shrink the font below 14px.

## Punctuation

- Use full-width punctuation in Chinese sentences （，。、：；「」), half-width
  inside code, URLs, and pure-English fragments.
- No space before full-width punctuation; no double punctuation （！！, ？？)
  in UI copy.
- Ellipsis is `……` (two full-width) in prose; loading states just say
  「計算中」 without dots.

## Copy voice

- First sentence says what the tool does: 「輸入月薪，算出實拿多少。」
  (Enter your salary, see your take-home pay.) Delete everything that does
  not help the user act.
- Plain words over jargon. If a term needs explaining, the explanation is
  one short line next to it, not a tooltip nobody taps.
- Proofread for duplicated characters and stale copy before shipping —
  generated text repeats itself, and one typo on a money page costs trust.
