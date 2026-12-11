# Anti-Patterns: The AI Template Look, and What to Do Instead

Each entry: the tell, why it reads as machine-generated, and the paper-ui
replacement. Use this file when a page "looks fine" but feels generic — the
cause is almost always one of these.

## 1. Centered hero + card matrix

**Tell:** Centered giant headline, gray subtitle, one pill button, then a
3×2 grid of identical rounded cards with icon, title, two lines of text.
**Why it fails:** It is the statistical average of every landing page the
model has seen. Nothing on the page is specific to this product.
**Instead:** Left-aligned editorial opening. The tool or the key number is
the first screen. Features become rows with hairline dividers, sized by
importance — the most important one gets more space, not the same box.

## 2. Purple/blue gradient everything

**Tell:** Violet-to-blue gradient hero, gradient buttons, gradient icon chips,
gradient text on the headline.
**Why it fails:** It is the default palette of AI-generated SaaS pages; users
now read it as "nobody designed this."
**Instead:** Warm paper background, ink text, one functional accent used only
for actions and the focal number. Flat color blocks for sectioning.

## 3. Boxes inside boxes inside boxes

**Tell:** Page margin, then a card with border + radius + shadow, then inside
it another panel, then the input. On a 390px phone the text column shrinks
below 300px and every line wraps early.
**Why it fails:** Borders are the laziest sectioning tool. Each layer taxes
width and adds visual noise without adding meaning.
**Instead:** One 16px page margin. Sections separated by whitespace and type
scale. Borders only on inputs, modals, tables, selectable regions.

## 4. Metronome spacing

**Tell:** Every section has identical padding, every card identical height,
every gap the same 24px. The page feels like a spreadsheet wearing a costume.
**Why it fails:** Real editorial design breathes unevenly — big gaps before
major turns, tight gaps inside a group. Uniform spacing signals "generated."
**Instead:** A spacing scale used with intent: tight within groups, generous
between movements. Let one section be visibly larger than the others.

## 5. KPI card farm

**Tell:** Four stat cards in a row, each with a glowing icon, a label, and a
number, all the same size — even though only one number matters.
**Why it fails:** Equal boxes claim equal importance. The user has to read all
four to find the one they came for.
**Instead:** The key number at ≥40px as the page's single focal point. The
rest become quiet rows: label left, tabular value right.

## 6. Shadow as structure

**Tell:** Soft drop shadows on every container to fake depth on a flat page.
**Why it fails:** Shadows without a light logic look like stickers. They also
blur the hierarchy — everything floats, nothing leads.
**Instead:** Flat paper. Depth, when needed, comes from a slightly darker
paper tone block, not from shadow.

## 7. Hover-only affordances

**Tell:** Actions, tooltips, or navigation that appear only on hover.
**Why it fails:** Most traffic is phones. Hover does not exist there; the
feature simply does not exist for most users.
**Instead:** Everything tappable is visible, ≥44px, with a pressed state.

## 8. Alert-box states

**Tell:** Empty state = dashed-border box with an icon. Error = red rounded
rectangle. Loading = card skeleton grid.
**Why it fails:** States inherit the template look and break the page's voice.
**Instead:** States in the same typographic language as the page: a sentence,
whitespace, one clear next action.

## 9. The audit blind spot: inline styles

**Tell:** The stylesheet is clean, but components carry
`style="background:#fff;border:1px solid …;padding:16px"` inline.
**Why it fails:** A CSS-only audit misses them; the boxes survive the cleanup
and show up in expanded panels and result states nobody re-checked.
**Instead:** When removing boxes, grep for inline `background`/`border`/
`padding` containers too, and re-verify every page type and interaction
state — expanded, submitted, error — not just the homepage.
