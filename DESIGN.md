---
name: SentinelNet
description: Precision Telemetry — Slate Navy and Indigo modern enterprise network intelligence dashboard with fluid responsive adaptability.
colors:
  light-base: "#f4f6f9"
  light-surface: "#ffffff"
  light-recess: "#f8fafc"
  light-relief: "#e2e8f0"
  light-border: "#cbd5e1"
  light-border-strong: "#94a3b8"
  light-text: "#0f172a"
  light-text-muted: "#475569"
  light-text-soft: "#566579"
  light-cta: "#2563eb"
  slate-base: "#0b0f17"
  slate-surface: "#121a24"
  slate-recess: "#16202d"
  slate-relief: "#1d2a3b"
  slate-border: "#233245"
  slate-border-strong: "#324760"
  cta: "#3b82f6"
  cta-fill: "#2563eb"
  text: "#f1f5f9"
  text-muted: "#94a3b8"
  text-soft: "#8796ab"
  lamp-energised: "#10b981"
  lamp-caution: "#f59e0b"
  lamp-fault: "#ef4444"
  lamp-idle: "#64748b"
  on-lamp: "#ffffff"
  conductor-a: "#3b82f6"
  conductor-b: "#f59e0b"
  conductor-c: "#10b981"
  conductor-d: "#a855f7"
  conductor-trace: "#f43f5e"
  severity-critical: "#fb8a8a"
  severity-high: "#fb923c"
  severity-medium: "#facc15"
  severity-low: "#34d399"
typography:
  legend-hero:
    fontFamily: "Saira Condensed, Arial Narrow, Helvetica Neue, sans-serif"
    fontSize: "25px"
    fontWeight: 600
    lineHeight: 1.15
    letterSpacing: "0.02em"
  legend-title:
    fontFamily: "Saira Condensed, Arial Narrow, sans-serif"
    fontSize: "17px"
    fontWeight: 600
    lineHeight: 1.2
    letterSpacing: "0.02em"
  plate-header:
    fontFamily: "Saira Condensed, Arial Narrow, sans-serif"
    fontSize: "12px"
    fontWeight: 600
    lineHeight: 1.2
    letterSpacing: "0.14em"
  micro-tag:
    fontFamily: "Saira Condensed, Arial Narrow, sans-serif"
    fontSize: "9px"
    fontWeight: 600
    lineHeight: 1.4
    letterSpacing: "0.1em"
  pill-label:
    fontFamily: "Saira Condensed, Arial Narrow, sans-serif"
    fontSize: "11px"
    fontWeight: 600
    lineHeight: 1.4
    letterSpacing: "0.1em"
  legend-sub:
    fontFamily: "Saira Condensed, Arial Narrow, sans-serif"
    fontSize: "15px"
    fontWeight: 600
    lineHeight: 1.2
    letterSpacing: "0.02em"
  plate-title:
    fontFamily: "Saira Condensed, Arial Narrow, sans-serif"
    fontSize: "21px"
    fontWeight: 600
    lineHeight: 1.2
    letterSpacing: "0.06em"
  plate-label:
    fontFamily: "Saira Condensed, Arial Narrow, sans-serif"
    fontSize: "10px"
    fontWeight: 600
    lineHeight: 1.4
    letterSpacing: "0.16em"
  control-cap:
    fontFamily: "Saira Condensed, Arial Narrow, sans-serif"
    fontSize: "12.5px"
    fontWeight: 600
    lineHeight: 1.25
    letterSpacing: "0.08em"
  control-cap-small:
    fontFamily: "Saira Condensed, Arial Narrow, sans-serif"
    fontSize: "11px"
    fontWeight: 600
    lineHeight: 1.25
    letterSpacing: "0.08em"
  field-label:
    fontFamily: "Saira Condensed, Arial Narrow, sans-serif"
    fontSize: "11px"
    fontWeight: 600
    lineHeight: 1.4
    letterSpacing: "0.12em"
  field-value:
    fontFamily: "Azeret Mono, ui-monospace, Cascadia Mono, Consolas, monospace"
    fontSize: "13px"
    fontWeight: 400
    lineHeight: 1.25
    letterSpacing: "0"
  prose:
    fontFamily: "-apple-system, BlinkMacSystemFont, Segoe UI, Roboto, Helvetica, Arial, sans-serif"
    fontSize: "14px"
    fontWeight: 400
    lineHeight: 1.55
    letterSpacing: "0"
  reading:
    fontFamily: "Azeret Mono, ui-monospace, Cascadia Mono, Consolas, monospace"
    fontSize: "30px"
    fontWeight: 500
    lineHeight: 1.05
    letterSpacing: "-0.02em"
  data:
    fontFamily: "Azeret Mono, ui-monospace, Cascadia Mono, Consolas, monospace"
    fontSize: "12.5px"
    fontWeight: 400
    lineHeight: 1.5
    letterSpacing: "0"
rounded:
  square: "0"
  edge: "6px"
  plate: "8px"
  lens: "50%"
  pill: "999px"
spacing:
  xs: "4px"
  sm: "8px"
  md: "12px"
  lg: "14px"
  xl: "18px"
  xxl: "24px"
  isolation: "18px"
components:
  control:
    backgroundColor: "{colors.slate-relief}"
    textColor: "{colors.text}"
    typography: "{typography.control-cap}"
    rounded: "{rounded.edge}"
    padding: "8px 14px"
    height: "36px"
    width: "100%"
  control-primary:
    backgroundColor: "{colors.cta-fill}"
    textColor: "{colors.on-lamp}"
    typography: "{typography.control-cap}"
    rounded: "{rounded.edge}"
    padding: "9px 14px"
  control-secondary:
    textColor: "{colors.text}"
    typography: "{typography.control-cap}"
    rounded: "{rounded.edge}"
    padding: "9px 14px"
  control-destructive:
    textColor: "{colors.lamp-fault}"
    typography: "{typography.control-cap}"
    rounded: "{rounded.edge}"
    padding: "9px 14px"
  control-small:
    backgroundColor: "{colors.slate-recess}"
    textColor: "{colors.text}"
    typography: "{typography.control-cap-small}"
    rounded: "{rounded.edge}"
    padding: "4px 10px"
    height: "26px"
  field:
    backgroundColor: "{colors.slate-recess}"
    textColor: "{colors.text}"
    typography: "{typography.field-value}"
    rounded: "{rounded.edge}"
    padding: "0 10px"
    height: "36px"
  filter:
    backgroundColor: "{colors.slate-recess}"
    textColor: "{colors.text-muted}"
    typography: "{typography.control-cap}"
    rounded: "{rounded.edge}"
    padding: "6px 12px"
    height: "36px"
  bay-panel:
    backgroundColor: "{colors.slate-surface}"
    textColor: "{colors.text}"
    rounded: "{rounded.plate}"
    padding: "16px 18px 18px"
  plate-header-strip:
    backgroundColor: "{colors.slate-relief}"
    textColor: "{colors.text-muted}"
    typography: "{typography.plate-header}"
    padding: "8px 18px"
  instrument:
    backgroundColor: "{colors.slate-surface}"
    textColor: "{colors.text}"
    typography: "{typography.reading}"
    rounded: "{rounded.square}"
    padding: "12px 14px"
  schedule-header:
    backgroundColor: "{colors.slate-relief}"
    textColor: "{colors.text-muted}"
    typography: "{typography.plate-label}"
    padding: "9px 14px"
  schedule-cell:
    backgroundColor: "{colors.slate-recess}"
    textColor: "{colors.text}"
    typography: "{typography.data}"
    padding: "9px 14px"
  bay-index-item:
    textColor: "{colors.text-muted}"
    typography: "{typography.control-cap}"
    rounded: "{rounded.square}"
    padding: "9px 16px 9px 15px"
    width: "100%"
  bay-index-item-active:
    backgroundColor: "{colors.slate-relief}"
    textColor: "{colors.text}"
  lamp:
    rounded: "{rounded.lens}"
    size: "11px"
  status-energised:
    backgroundColor: "rgba(16, 185, 129, 0.12)"
    textColor: "#046349"
    typography: "{typography.plate-label}"
    rounded: "{rounded.square}"
    padding: "4px 8px"
  status-caution:
    backgroundColor: "rgba(245, 158, 11, 0.12)"
    textColor: "#9a4a07"
    typography: "{typography.plate-label}"
    rounded: "{rounded.square}"
    padding: "4px 8px"
  status-fault:
    backgroundColor: "rgba(239, 68, 68, 0.12)"
    textColor: "#b91c1c"
    typography: "{typography.plate-label}"
    rounded: "{rounded.square}"
    padding: "4px 8px"
  engraved-tag:
    backgroundColor: "{colors.slate-relief}"
    textColor: "{colors.text-muted}"
    typography: "{typography.plate-label}"
    rounded: "{rounded.square}"
    padding: "2px 7px"
  title-block:
    backgroundColor: "{colors.slate-relief}"
    textColor: "{colors.text-muted}"
    typography: "{typography.plate-label}"
    padding: "8px 16px"
---

# Design System: SentinelNet

## Overview

**Creative North Star: "The Mimic Panel"**

Every substation has a wall that *is* the network: a mimic board, where the bus
bars are engraved into laminate, each bay hangs off the bus in the same place it
occupies in the yard, and an isolator's state is legible from across the control
room because its *shape* changes, not just its colour. When those boards moved to
screens they became the SCADA one-line, and the notation survived the move
intact. SentinelNet is drawn as that board. The estate is a one-line diagram
indexed by bay; the tables are cable schedules; the panels are engraved plates;
and the thing that tells you something is wrong is a lamp, not a chart.

The system exists in two renditions, and neither is the default. The light one is
white plates on a cool grey page; the dark one is a deep slate navy, because a
control screen is never off. They share one blue and one set of lamps, but each
has its own values: neither is computed from the other. The interface picks up
whichever the operating system asks for until someone says otherwise.

The load-bearing rule is that **blue means you can act, and the lamps mean
state**. Blue marks the primary button, links, the current tab and keyboard
focus. Green, amber and red belong to the state of a device and nothing else.
Hierarchy comes first from ink weight, letterspacing and space. That split is
what keeps a single amber lens visible from across a room. The board still works
for an operator who cannot distinguish those hues, because every state carries a
distinct geometry as well.

**Key Characteristics:**

- Two authored renditions of one drawing, never an inversion
- Blue is action, lamps are state; hierarchy is weight and space
- Softly rounded plates, controls and fields; square tags
- State is carried by symbol geometry first and colour second
- Legend capitals for structure, monospace for every measured value
- A plate grain, not a 1px bevel, carries the material

## Colors

Two grounds, one ink family, one blue, four lamps, four conductors, and a separate
CVSS ramp. Nothing else has permission to be coloured. The values below are the
ones in `static/css/dashboard.css`; if the two disagree, one of them is a bug.

### Primary

- **Blue** (`--cta`, #2563eb light / #3b82f6 dark): links, the current tab, focus.
  Filled buttons use #2563eb in both renditions, where white text reads 5.17:1.
- **Light grounds**: page #f4f6f9, plate #ffffff, recess #f8fafc, relief #e2e8f0.
- **Dark grounds**: page #0b0f17, plate #121a24, recess #16202d, relief #1d2a3b.
  Panels are lighter than the page in both renditions.
- Blue as small text belongs on a plate or a recess. On relief it drops below
  4.5:1 (4.19 light, 3.95 dark): use ink there.

### Secondary — the lamps

Four states, each with a geometry as well as a hue, so the board survives
greyscale, distance, and colour blindness.

- **Energised** (#10b981): filled lens, filled isolator.
- **Caution** (#f59e0b): half-filled isolator — the diagonal split
  stays visible with all colour removed.
- **Fault** (#ef4444): hollow isolator, solid outline.
- **Unpolled** (#64748b): hollow isolator, *dashed* outline. This is
  the state of a device that has never been interrogated, and it is deliberately
  not fault — a fresh estate is not a broken one.

The lamp values are the same in both renditions. Text that names a state uses the
`--lamp-*-ink` step instead, which is darker on light and lighter on dark.

### Tertiary — the conductors

- **Conductor A–D** (#2563eb · #f59e0b · #10b981 · #8b5cf6 light; #3b82f6 · #f59e0b
  · #10b981 · #a855f7 dark): the phase-colour
  code, used only for distinguishing lines and series in a diagram — the
  protocol breakdown, the one-line's runs. Never for interface chrome.
- **Trace** (#ec4899 light / #f43f5e dark): reserved for the active path being traced across a
  diagram. It overprints everything, the way a course line does on a map.

### Neutral

- **Ink** (#0f172a) / **Ink Muted** (#475569) / **Ink Soft** (#566579) on the light
  rendition; #f1f5f9 / #94a3b8 / #8796ab on the dark. Three steps, no more. Every
  pair against every surface clears 4.5:1; the tightest is soft ink on relief,
  4.82:1 light and 4.83:1 dark.
- **Score** (#cbd5e1 light / #233245 dark) and **Score Deep** (#94a3b8 / #324760):
  the hairline, and the heavier one around things that float.
- **Engrave Hi / Lo**: the faint highlight and shadow on a control's edge.

### Ink on a lamp

**On Lamp** (#ffffff light, #0b0f17 dark). Text almost never sits on a state
colour — it sits on a plate, next to a lamp. The exception is a control that *is*
the state while you are pressing it: the destructive button's hover. Its fill is
the fault *ink* step, not the lamp: white on the light lamp reads 3.76:1, on the
ink step 6.47:1. Never use this token on a wash: a wash sits over a plate, so the
`-ink` lamp variants apply there.

### CVSS ramp (vulnerability triage only)

**Critical** (#b91c1c) · **High** (#a83808) · **Medium** (#854d0e) · **Low**
(#046349), each on a tinted wash with a matching hairline. Re-inked per
rendition. This ramp maps to a published score and appears in exactly one place.

### Topology palettes (map surfaces only)

The topology map is drawn onto a canvas by vis-network, which cannot resolve
`var(--…)`. Colours there are read from the active rendition at draw time with
`cssVar()` — that is why literals appear in `static/js/topology.js` as
*fallbacks*, never as the value itself. Three populations live there, and only
the first is part of this system:

- **State** — always the lamp ramp via `cssVar('--lamp-*-ink')`. Same four
  states, same meaning, same geometry rule as everywhere else.
- **Device-type and VTP-domain ramps** — categorical encodings, not state. A
  category has no severity, so it may not borrow the lamp ramp; these are
  independent hues chosen for separability at small sizes on both grounds. They
  colour icons, borders and pills, never body text.
- **The minimal map rendition** — a deliberate third rendition, neither light nor
  dark: a white-ground engineering drawing with pastel node fills and dark
  ink, for printing a topology and reading it on paper. It is fixed by intent;
  it does not follow the theme, and it must not be "corrected" to tokens.

### Named Rules

**The Blue Acts, Lamps Report Rule.** Blue says a thing can be pressed, followed
or is where you are now. Lamp colours carry state. Conductors carry diagram
identity. No colour is decoration. A heading icon tinted amber
regardless of what the heading says is the exact violation this rule exists to
catch. If something needs to stand out and is not a state, give it ink weight,
size, or space.

**The Geometry First Rule.** Every state must be distinguishable with all colour
removed. A new state needs a new shape before it is allowed a new hue, and the
legend must draw that shape by reusing the real component, never a hand-styled
copy of it.

**The Unpolled Is Not Fault Rule.** Never-interrogated and unreachable are
different facts and must never share a symbol. Absence of data is its own state.

## Typography

**Legend Font:** Saira Condensed (fallback Arial Narrow, Helvetica Neue)
**Prose Font:** the platform UI stack (-apple-system, Segoe UI, Roboto)
**Data Font:** Azeret Mono (fallback ui-monospace, Cascadia Mono, Consolas)

**Character:** Saira Condensed is the engraved legend plate — condensed,
mechanical, built for uppercase at small sizes with wide tracking, which is
exactly how a panel is labelled. Azeret Mono is squarish and slightly severe,
closer to a plotter or an event printer than to a code editor. Prose is left to
the platform on purpose: it is the smallest part of this interface, and spending
a third webfont on it would buy nothing. **All faces are self-hosted from
`static/fonts/` (86 KB, latin subset) — never a CDN.** An isolated management
LAN is a confirmed deployment, and a legend that silently falls back to the
platform condensed sans there would take the system's whole voice with it.

### Hierarchy

- **Legend Hero** (Saira Condensed 600, 25px, +0.02em): the tab title in the
  title block. One per view.
- **Legend Title** (600, 17px): panel and section headings.
- **Plate Header** (600, 12px, uppercase, +0.14em): the engraved strip across the
  top of a bay panel.
- **Plate Title** (600, 21px): the login title.
  Modal headers do NOT use it — `.modal-header h3` shares the Plate Header
  step with `.panel > h3:first-child`, because a modal header is the same
  engraved strip across the top of a bay.
- **Legend Sub** (600, 15px): sub-section headings inside a bay.
- **Pill Label** (600, 11px, uppercase, +0.1em): status pills, the title-block
  cartouche, the one-line legend. The most repeated small step in the system.
- **Field Label** (600, 11px, uppercase, +0.12em): the label above a field and
  table headers.
- **Plate Label** (600, 10px, uppercase, +0.16em): tags, nav group headings
  (+0.18em).
- **Micro Tag** (600, 9px, uppercase, +0.1em): role pills and inline config chips,
  where a tag must not out-weigh the value beside it.
- **Control Cap** (600, 12.5px, uppercase, +0.08em): every button and tab; 11px on
  a small button, 12px on a filter.
- **Nav Item** (500, 14px, +0.04em, as written): the sidebar entries.
- **Prose** (platform stack, 400, 14px/1.55): explanatory copy, capped at 66ch.
- **Reading** (Azeret Mono 500, 30px, -0.02em): an instrument's value.
- **Data** (Azeret Mono 400, 12.5px): every table cell, every measured value,
  every time stamp — set with `tabular-nums` so columns align. 13px inside a field.

### Named Rules

**The Measured Value Rule.** Anything an engineer compares against another
number — counts, ports, VLANs, byte totals, timestamps, meter readings — is set
in the data face with tabular figures. Prose numbers stay in prose.

**The Uppercase Ceiling Rule.** Uppercase belongs to 13px and below, where wide
tracking makes it an engraved legend. Titles are never uppercased; at 17px and
up the condensed face is already doing the work.

## Layout

A two-column grid: `248px 1fr`, no gutter; the main column carries its own padding. The sidebar
width is a custom property (`--sidebar-w`) so the collapsed rail can rewrite it
to 62px and the main column reflows from the grid definition alone. Only
`grid-template-columns` transitions, never `all`.

The sidebar is the **bay index**: sticky, independently scrolling, its scrollbar
thumb invisible at rest and appearing on hover or focus-within so the board's
edge stays clean. Groups are separated by a scored rule under an uppercase
heading. The active item takes a faint blue wash and a 3px blue spine that
survives the collapsed rail, where
labels drop to `font-size: 0` (never `display: none`, so they stay available to
screen readers and to the RBAC gate that is the only thing allowed to hide a nav
item).

Content follows one spine: **title block → one-line → schedules**. The title
block carries the heading, one sentence of prose, and the single primary control.
The drawing sits on a reticle background — a 24px measuring grid, present only
where something is actually measured.

**Spacing rhythm:** a 2px base with a 4/8/12/14/18/24 structure. One value is
semantic rather than rhythmic: **18px of isolation to the left of every
destructive control**, a deliberate gap so a fault-coloured button is never
adjacent to the thing you meant to press. It collapses to a top margin on narrow
screens rather than disappearing.

**Breakpoints:** 1700px (reading widths clamp to 1560px; tables never clamp),
1200px (hero and instrument rows go single-column), 1100px, 1001px (rail
available above), 1000px (sidebar unsticks and stacks; bays wrap to two per
row), 900px (chat shell stacks), 620px (single column, controls go full width,
schedule padding tightens).

### Named Rules

**The Tables Don't Clamp Rule.** Reading widths are capped; data widths are not.
A firewall policy has twelve columns and needs every pixel an ultrawide offers.

**The Isolation Gap Rule.** A destructive control keeps 18px of empty space
between it and its neighbours, and stays outlined until deliberately focused.
Borrowed from the panel discipline it is named after, where the consequence of a
mis-press is measured in outages.

## Elevation & Depth

Plates rest on the page with a hairline and one soft shadow (`--shadow-lift`).
Inside a plate there are no further shadows: fields, tables and tags separate by
tone step and hairline.

Over that sits the **plate grain**: an feTurbulence fractal-noise data-URI tiled
at 140px, applied as a background *layer* on every panel, card, aside and modal.
Its opacity is baked into the SVG once (0.13 light, 0.09 dark) rather than
multiplied by a second opacity on a wrapper, which is how a grain ends up
mathematically present and visually absent. It is a background layer specifically
so it introduces no stacking context: a `z-index: -1` pseudo-element would have
forced `isolation: isolate` onto nine selectors and trapped every dropdown and
modal inside them.

### Shadow Vocabulary

- **Lift** (`0 4px 12px -2px` light / `0 8px 24px -6px` dark): resting plates.
- **Float** (`0 16px 36px -8px` / `0 20px 44px -12px`): what leaves the board, such
  as modals, the login card, the job monitor.
- **Lamp** (`0 0 0 2px <state wash>, 0 0 6px <state>`): indicator lenses.

### Named Rules

**The One Shadow Rule.** A plate has one shadow, and nothing inside it adds
another. If two surfaces do not read as separate, the tone step is wrong.

**The Grain Must Read Rule.** A material that computes to two levels out of 255
is a token, not a material. Attenuate the grain in exactly one place so its
strength stays legible and adjustable.

## Shapes

Three radii: 8px on plates (`--radius-lg`, `--card-border-radius`), 6px on controls
and fields (`--radius`, `--edge`), 0 on tags, modals and the login card. A fourth value is drift. `--radius-xl` (12px) is for
floating map bars and count badges only.

The other curves in the system are the **lamp lens** (a perfect circle) and the
**status pill** (999px) — both curved because the object they depict is.
The isolator is a 13px square rotated 45°, which is the IEC symbol.

Borders are uniformly 1px, focus rings 2px. There is no dashed stroke except
where dashing *is* the meaning — the unpolled isolator. Interactive elements
change border *colour*, never weight, so nothing shifts by a pixel on hover.

The recurring silhouette beyond the rectangle is the **bay**: a dropper falling
from the bus, an isolator on the dropper, and a labelled node beneath it.

### Named Rules

**The Three Radii Rule.** 8 for a plate, 6 for a control or a field, 0
for the rest. If a new
element needs another value, it is probably one of those three.

## Components

### Controls

One shape per function, whatever page it is on:

| Function | Shape |
|---|---|
| Type a value, or choose from a list | the field: 36px, one look (see Fields) |
| Action in a page header or beside a field | `.btn`, 36px like the field |
| Action in a table row or a panel title | `.btn-small`, 26px, on one line; never a bare text link |
| The same few actions on every row | `.inv-icon-btn`, 28px, icon with a name for screen readers |
| Change view | the tab: 38px, blue underline, no shadow |
| Pick one of a few values | `.seg` |
| Filter on or off | `.chip-choice`, 36px; on = relief fill, blue frame |
| Page title | `.page-head`: 25px, as written, no plate around it, no icon |
| Dialog footer | `.modal-actions`: cancel, then the main action, on the right |
| Close a dialog | a `<button class="modal-close">`, never a bare icon |

The size comes from the class, never from an inline style
(`tests/test_ui_revamp.py` checks it). Page commands sit to the right of the title,
and the tabs of a page come below it.

- **Shape:** 6px radius, full width by default (they were designed for the
  sidebar column); `width: auto` inside a sub-tab bar.
- **Primary:** solid blue (#2563eb) with white text, in both renditions. One per view.
- **Secondary:** recess fill with a scored border, going to relief on hover.
- **Destructive:** outlined in fault, filling only on hover or deliberate focus,
  and separated by the isolation gap.
- **Disabled:** recessed surface, soft ink, no hover response.
- **Icon control:** 28px, 6px radius, ink on hover.
- **Touch:** buttons, fields and filters grow together to 44px when the pointer is
  coarse; small buttons keep their size. A control that appears on hover must be
  visible where there is no hover.

- **Opening and closing:** never the browser's triangle. A section opens from its
  whole row and carries a chevron on the right (`.sum-row`); a short detail says
  Show / Hide after its label; a menu button has its name and a small chevron.
- **Choice of a value:** a filter with up to four short options is a `.seg` radio
  group, all options visible. More options, or a form field, stay a `<select>`.

### Fields

One look for everything the user types in or picks from: text, number, date,
search, dropdown, text area and the trigger of a multiple choice. It is written once
in `static/css/dashboard.css` (section 9) and reaches every field with no class.

| Property | Value |
|---|---|
| Height | 36px, 44px on touch; a text area grows from there, a dropdown too when its choice needs more lines |
| Corner | 6px (`--radius`) |
| Ground | recess (`--surface-2`), inner shadow |
| Border | 1px score (`--border`), soft ink on hover |
| Text | data face, 13px, regular, as typed |
| Padding | 10px; 30px on the left only when there is an icon in the field |
| Dropdown | the same field, chevron on the right; a long choice goes to a second line, never an ellipsis |
| List of tick boxes | `.check-list`: the ground, border and corner of a field around the boxes; it scrolls past 220px |
| Focus | solid 2px blue outline inset by 1px plus a blue border, never a glow |
| Disabled | 60% opacity |

**The One Field Rule.** A page sets the width and the margin of a field and nothing
else: no height, padding, colour, border or font, neither inline nor in a rule of its
own. `tests/test_ui_revamp.py` fails on both. Three fields differ, for a reason:

- the tenant switch in the sidebar, whose frame is the box around it;
- the Endpoint search, 44px and 15px, the first thing to use on that page;
- a value inside an inventory row (`.inv-inline-select`), plain text until used.

No inline `outline: none`: `scripts/check_a11y.py` fails on it. Labels are field
labels above the field. A placeholder that is only an example value
carries no "e.g." and needs no translation; any word goes through
`data-i18n-placeholder`. **Checkboxes and radios are excluded from these rules by
explicit `:not()` selectors**, pinned by a regression test, and stand to the left of
their label, which is a sentence in prose and not a field label.

### Dialogs

Square plate with a relief title strip. A dialog never leaves the screen: when it is
taller than the window it scrolls, and the title and the X stay in sight. It starts
from the first field or the safest button, never from the X. A preview of a document
is the same dialog at full height (`.modal-doc`).

**The No Browser Box Rule.** A notice, a question or a one-line input is `uiAlert()`,
`uiConfirm()` or `uiPrompt()` (`static/js/ui-modal.js`), never `alert()`, `confirm()` or
`prompt()`. A question starts on Cancel, and its answer is awaited:
`tests/test_ui_modal.py` fails on a browser box and on a missing `await`.

### Schedules (tables)

Relief header in plate labels, sticky to the top; the sorted column carries an
arrow (↑ ↓), not the chevron that means open. Cells in the data face at
12.5px with scored bottom rules. Hover fills the row to relief. A row with
unsaved edits takes a caution wash and a 1px caution border-left; a disabled row
drops to 55% opacity with a neutral rule. Wrapped in a scored container that
scrolls on its own. On a desktop the commands of an inventory row stay fixed on the
right while the rest scrolls. Up to 1300px they stand four to a line, so that the table
fits its frame down to about 1150px. A column of commands has no sort arrow.

### Lamps and status pills

An 11px lens with a 1.5px ring and a state halo, paired with an uppercase
legend. The pill variant sets the lamp on a wash of its own state with a
matching hairline. Four states, four geometries — see Colors.

### Bay index (navigation)

See Layout. Group headings are scored; items are nav items; the active item is
marked with a blue spine.

### One-line diagram (signature component)

The estate drawn as a single-line: a 3px ink bus with end-caps, a dropper per
bay, a rotated-square isolator carrying state, and a labelled node holding the
bay's reading. Bays are **tenants**, ordered by size, with the tail aggregated
into one summary bay so the bus never overflows. Below the drawing sits the
**legend** — the symbol contract — built from the real bay components so a
geometry change propagates to it automatically. Below that, the **title block**:
fleet totals in a cartouche strip, where a technical drawing has always put its
quantities.

### Event strip *(removed in 0.65.0)*

Removed with the incidents engine in 0.65.0; the one-line diagram is the
signature component on home.

### Instruments

A plate label over a 30px monospace reading. Used for a measurement that has its
own scale; the meter variant adds a scored track with a state-coloured fill and a
right-aligned numeral of fixed width so a column of readings aligns.

## Do's and Don'ts

### Do:

- **Do** carry every state in a distinct geometry first, then colour.
- **Do** make the primary action the blue button — one per view.
- **Do** set every measured value in Azeret Mono with tabular figures.
- **Do** keep both renditions authored: any new token needs a light value and a
  dark value, and neither may be derived by inverting the other.
- **Do** self-host any new face in `static/fonts/` and reference it via
  `@font-face`. The exe bundles `static/` wholesale, so it ships automatically.
- **Do** resolve tokens through `cssVar()` before handing a colour to a canvas
  library (vis.js, xterm.js) — those cannot parse `var()`.
- **Do** give a destructive control its 18px of isolation. In a table row the small
  button with red text is enough: the confirmation follows.
- **Do** leave a new field without a class or a style: it already looks right.
- **Do** say why a section is empty or withheld, rather than removing it.
- **Do** add both an `it` and an `en` entry to `static/js/i18n.js` for every new
  string.

### Don't:

- **Don't** introduce a second accent colour, and don't use blue on something that
  cannot be pressed or followed.
- **Don't** put a coloured stripe or a tinted icon square on a panel. They are the
  template look.
- **Don't** add a fourth radius, or a shadow inside a plate.
- **Don't** restyle a field or a button for one page. Change the shared rule, or use it as it is.
- **Don't** animate `width`, `height`, `padding` or `margin`.
- **Don't** use the CVSS ramp for anything that is not a CVSS rating.
- **Don't** let a `background:` shorthand overwrite a surface — use
  `background-color`, or the plate grain is silently erased.
- **Don't** create a stacking context (`isolation`, `z-index` on a wrapper,
  `transform` on an ancestor) around content that contains dropdowns or modals.
- **Don't** load a font, icon or library from a CDN without a local fallback:
  isolated management LANs are a confirmed deployment.
- **Don't** hide a first-viewport element behind a role gate without leaving an
  explanation in its place.
