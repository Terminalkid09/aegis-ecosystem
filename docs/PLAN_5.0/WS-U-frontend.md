# WS-U — Frontend and the UI/UX overhaul

Role: frontend and design agent. Branch prefix `5.0/ws-u-`. Wave 2, **after the
schema freeze recorded in `STATUS.md`** — building the timeline before C2 closes
means building it twice. This is the only stream whose output is judged by
people rather than by tests, so the order of work matters more than the speed.

Scope is the **whole product surface**, not three showcase screens: every view in
`frontend/src/` that survives U1 gets rebuilt on the new tokens, and the ones
that do not survive are deleted rather than left half-styled. Today that is 35
files and 8,111 lines across `components/`, `hooks/`, `lib/`, `services/`,
`store/` — large enough to be real work, small enough that "from scratch" is an
afternoon of deleting, not a rewrite of the product.

Owns: `frontend/**`.
Must not touch: `aegis-brain/**`, `services/kraken/templates/**` (WS-K),
`frontend/package.json` dependency additions without the gatekeeper's approval.

Stack that exists, do not replace it: React 19, Vite 8, Tailwind 4,
Radix primitives, TanStack Query, Zustand, Recharts, Playwright, oxlint. The
component vocabulary is already Radix + CVA + tailwind-merge: reuse it instead of
introducing a second design system.

---

## U1 — Audit first, code second

Write `docs/benchmarks/5.0/ui-audit.md` before touching a component. For each
existing screen: what the analyst is trying to decide, what the screen shows,
where they lose time, and what breaks keyboard-only.

- Name the screens that exist today, from `frontend/src/` — not from memory.
- For each: the primary decision, the top three friction points, and whether the
  data needed for that decision is even fetched.
- Deliver a ranked list: which screens matter, which are decoration.
- This document is the input to U2 and U3. Without it, U2 is decoration too.

Acceptance: every screen in `frontend/src/` appears, with a decision attached or
marked "no decision, remove".

## U2 — Design tokens, defined once

Spacing scale, type scale, colour for the five severities
(`info | low | medium | high | critical`, C2), focus ring, elevation, density for
data tables. In Tailwind 4 that is `@theme` in the CSS entry point, not a second
config file and not inline hex values.

- Severity colour is defined once and consumed by badge, row, chart and timeline.
  A severity that renders differently on two screens is a bug, not a style.
- Dark and light both work; contrast meets WCAG AA for text.
- No component gets a colour outside the token set. The lint rule or the review
  checklist that enforces this is named in the audit document.

Acceptance: grep finds no raw hex colour in `frontend/src/components/`.

## U3 — Every screen the audit keeps

Rebuild in the order U1 ranked, starting with the three that carry the product:
**fleet**, **event timeline**, **alert triage**. Then the rest of the ranked list
— dashboard, syslog viewer, audit log, users, settings, and the new screens 5.0
adds: the Kraken console (`frontend/src/components/pages/Kraken.tsx` exists and
is rebuilt here; Kraken's own standalone templates are WS-K's, not yours) and the
policy/visibility screens. They share the same shell, so later screens cost less
than the first three. A screen the audit marks "no decision,
remove" is removed, not restyled.

- Fleet: what is connected, what is stale, what is failing — and the one action
  worth taking per row.
- Timeline: dense but scannable; virtualised if the list exceeds a few hundred
  rows; the detail panel must not require a route change to read.
- Triage: keyboard path for the whole loop (select, read, assign, resolve) with a
  visible focus state, and an undo for a destructive action.
- Every screen: loading, empty, error and permission-denied states. An empty
  screen that looks like a loading screen is the most common defect in SOC UIs.

Acceptance: Playwright covers one keyboard path per screen **in the ranked
list**; `tsc -b` clean; oxlint clean; no `any` introduced. The navigation must
not grow a route for a screen the audit deleted.

## U4 — Bundle: no chunk above 250 kB gzipped

Tracked as `AEGIS-OPS-003` (one 682 kB chunk today). Split by route with
`React.lazy`, keep Recharts out of the initial route if it is only used on
dashboards, and record before/after sizes in the audit document.

Acceptance: the build output lists no chunk above 250 kB gzipped, and first paint
is measured with the same method before and after. Do not claim a speedup
without the number.

## U5 — Kraken UI on the same tokens

Kraken's standalone dashboard lives in its own templates (WS-K owns them). The
contract is: the token values and the severity palette are exported as a small,
versioned file that Kraken's templates import, so the two consoles look like one
product without sharing a build. The file is
`frontend/src/lib/design-tokens.ts` with a generated
`frontend/src/lib/design-tokens.json` beside it (both inside C10's allowed
directories); Kraken reads the JSON and never re-declares a colour. Do not fork
the palette.

## U6 — Accessibility and keyboard, as a rule not an aspiration

- Every interactive element reachable and operable by keyboard.
- Focus visible everywhere; no `outline: none` without a replacement.
- Live regions for alert arrival, so a screen reader announces a new critical
  without stealing focus.

Acceptance: one Playwright run with keyboard-only navigation across the three
screens.

## Report

One block per task in `docs/PLAN_5.0/STATUS.md`, then `scripts/ws_check.sh u`.

## Out of scope

A new component library, a router rewrite, state-management migration, i18n
framework, and any visual concept that requires new data the API cannot serve
(raise it as a C1 change instead).
