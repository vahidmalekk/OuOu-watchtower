# Accessibility record — Phase 1

Target: WCAG 2.2 AA. This is a record of what was checked and how; it is **not** a conformance claim.
Automated tools detect only part of the possible issues, and no assistive technology was used.

## What was run (2026-12-07)

`scripts/e2e.sh` — Playwright 1.65.2 (Chromium) + axe-core 4.14 against a freshly created stack.

- axe rule sets `wcag2a`, `wcag2aa`, `wcag21a`, `wcag21aa`, `wcag22aa`, `best-practice` on: setup, setup
  with errors, sign-in, overview (admin and viewer), settings/account, API tokens (empty, token created,
  revoke dialog open), users (list, add-user dialog with errors), audit logs, audit entry dialog, mobile
  menu open, not-found. Each in **dark and light** theme where applicable. Result: 0 violations.
- Keyboard (automated): skip link is the first focusable element and moves focus to `<main>`; a full Tab
  pass over the overview asserts every stop is visible and has an outline ≥ 2 px; sign-in completed with
  Enter only; dialogs close on Escape and return focus to the invoking button; focus moves to the page
  heading on navigation, to the error summary on a failed sign-in, and to the first rejected field on a
  failed form submit.
- Reflow: no horizontal page scrolling at 320 px width on any authenticated page (1.4.10).
- Screenshots of every state were captured and reviewed by eye (`web/e2e/screenshots/`, not committed).
- Colour tokens: contrast ratios calculated (see `docs/frontend.md`).

## Issues found and fixed

| # | Issue | Barrier | Severity | WCAG | Fix | Verified by |
|---|---|---|---|---|---|---|
| 1 | Scrollable table region had the same accessible name as its enclosing card | Screen-reader landmark lists showed two identical entries | Moderate | 1.3.1, 2.4.6 (best practice `landmark-unique`) | Region name gets a " table" suffix | axe |
| 2 | Visually hidden header text inside wide tables widened the page to ~1000 px at 320 px viewport | Two-dimensional scrolling for zoom and small-screen users | Serious | 1.4.10 Reflow | Scroll container made the containing block (`position: relative`) | Reflow test |
| 3 | Mobile navigation panel content sat outside any landmark | Landmark navigation skipped the menu | Moderate | 1.3.1 (best practice `region`) | Panel is an `<aside aria-label="Sidebar">` | axe |
| 4 | Not-found, error and loading screens had no `<main>` | No main landmark to jump to | Moderate | 1.3.1, 2.4.1 | Wrapped in `<main>` | axe |
| 5 | After a rejected form submit focus stayed on the button | Keyboard and screen-reader users had to hunt for the error | Moderate | 3.3.1 Error Identification | Focus moves to the first invalid field; errors are linked with `aria-describedby` | Playwright focus assertions |
| 6 | A small font file was inlined as a `data:` URI and blocked by the Content-Security-Policy | Not an accessibility barrier, but a console error and a missing glyph range | Low | — | Asset inlining disabled | Console-error assertion |

## Not assessed — needs a person on another system

- Screen readers: NVDA and JAWS (Windows), VoiceOver (macOS, iOS), TalkBack. In particular: toast and
  status announcements, dialog announcements, table navigation, the progress elements.
- Firefox and Safari/WebKit rendering and focus behaviour (only Chromium was run).
- 200 % and 400 % browser zoom by eye; text-spacing override (1.4.12); Windows High Contrast / forced
  colours (a media query exists for progress bars only).
- Speech input and switch access; touch-target comfort on a real phone (targets are ≥ 32 px by design).
- Whether wording and error messages are clear to real users (cognitive accessibility).

## Known gaps

- `eslint-plugin-jsx-a11y` is not set up yet.
- The 15-second overview refresh is silent by design; a "data updated" announcement has not been
  evaluated with screen-reader users.
