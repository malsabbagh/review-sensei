# Public site acceptance: 2026-12-21

**Live `https://reviewsensei.dev/` passed rendered layout, link, keyboard, no-JS,
and automated contrast checks across all six routes, but [#126](https://github.com/malsabbagh/review-sensei/issues/126),
[#130](https://github.com/malsabbagh/review-sensei/issues/130), and
[#91](https://github.com/malsabbagh/review-sensei/issues/91) remain open**
pending the concurrent release deployment updating the inspected cutoff,
`workflow_channel`, and public `@v6` / `@v6-stable` / `@v5`-sunset copy on the
deployed site.

- **Timestamp:** `2026-12-21T08:05:29Z`
- **Browser:** Chromium `153.0.8010.12` (headless, macOS, read-only same-origin GET)
- **Viewports:** Desktop `1440×900`, narrow mobile `390×844` (emulated touch), extra-narrow `320×844` (emulated touch); `prefers-reduced-motion: reduce`
- **Live provenance (`release-provenance.json`):** `v0.9.5`, source `22f452ee1e934cd95a8ac61278a4f54dbf48da32`, tag object `63d9478a68b6b66f8d604f5c9228ac16c860eb64`, release run `50099605914` (attempt `1`), `"workflow_channel": "v5"`
- **Live manifest (`site-manifest.json`):** schema `2.0`, `last_updated: 2026-12-17`, `release_facts.version: 0.9.5` (`v0.9.5`), pinned `support_snapshot.wheel: 0.9.3`, pinned `support_snapshot.workflow: v6@468b005e`
- **Source checkout compared:** `1bf6fbc5` (`release: prepare v0.9.6 and github-v0.3.41`)

## Per-route live results (`https://reviewsensei.dev/`)

All **36/36** route × viewport × JS combinations returned HTTP `200`, had zero
horizontal overflow (`scrollWidth === innerWidth` at `1440px`, `390px`, and
`320px`), zero page errors, and zero same-origin console errors. (Requests to
`static.cloudflareinsights.com` and `www.googletagmanager.com` were aborted by
the read-only same-origin route filter.)

| Route | HTTP | Canonical OK | Overflow (1440 / 390 / 320, JS on & off) | Skip link & focus | Axe violations (1440 / 390) | Axe incomplete contrast (1440 / 390) | Versions / tags rendered |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `/` | 200 | Yes | None (0/6) | Pass (`#main`, `auto/1px`, 11 uniq/12 Tabs) | 0 / 0 | 79 / 69 | None |
| `/security/` | 200 | Yes | None (0/6) | Pass (`#main`, `auto/1px`, 12 uniq/12 Tabs) | 0 / 0 | 77 / 75 | None |
| `/getting-started/` | 200 | Yes | None (0/6) | Pass (`#main`, `auto/1px`, 11–12 uniq/12 Tabs) | 0 / 0 | 23 / 22 | `0.0.1`, `0.9.5`; `@v5`, `@v6`, `v5`, `v6` (`setup-v5` ×1) |
| `/examples/` | 200 | Yes | None (0/6) | Pass (`#main`, `auto/1px`, 10 uniq/12 Tabs) | 0 / 0 | 19 / 22 | None |
| `/providers/` | 200 | Yes | None (0/6) | Pass (`#main`, `auto/1px`, 11 uniq/12 Tabs) | 0 / 0 | 99 / 99 | `0.0.1`, `0.9.3`; `v6` |
| `/releases/` | 200 | Yes | None (0/6) | Pass (`#main`, `auto/1px`, 11 uniq/12 Tabs) | 0 / 0 | 98 / 98 | `0.9.3`, `0.9.5`; `@v5`, `@v6`, `v5`, `v6` |

## Improvements confirmed since 2026-12-03

- **Reflow fixed:** Earlier `390px` and `320px` horizontal overflows on live routes are resolved (`0/36` overflowing combinations).
- **Cloudflare email obfuscation resolved:** Raw `/getting-started/` HTML contains zero `__cf_email__` / `/cdn-cgi/l/email-protection` rewrites, and all four `@reviewsensei/cli@0.9.5` references survive intact with JavaScript disabled.
- **No-JavaScript onboarding complete:** With JS off, `#panel-app`, `#panel-actions`, and `#panel-cli` are all visible and readable.
- **CTA and legacy anchor fixed:** Home's **Try the CLI** links to `/getting-started/#panel-cli` and lands inside `#panel-cli` with JS on and off. Legacy `/getting-started/#cli` also resolves inside `#panel-cli` with JS on and off.
- **Keyboard controls:** Roving tabs on `/getting-started/` advance `tab-app` → `tab-actions` → `tab-cli` via `ArrowRight`; the `#panel-cli` copy control wrote `114` chars to the mocked clipboard API.
- **Links, canonicals, and sitemap:** `sitemap.xml` contains all six canonical routes with zero missing or extra entries. All `127` internal link checks passed (`0` broken, `0` missing fragments). All `33/33` distinct external URLs returned HTTP `200`.
- **Provider matrix:** `/providers/` renders all 10 provider entries (including Ollama Cloud decision, OpenAI-compatible decision, and Google Gemini primary/decision) with `wheel_contains_route: true` from the inspected `0.9.3` wheel, Gemini marked `not-routed` on the signed workflow, and all 10 marked `Unverified` for live quality qualification.
- **Honesty qualifiers present:** `/` (`illustrative`, `schema`, `alpha`), `/security/` (`illustrative`, `schema`, `alpha`, `does not guarantee`), `/examples/` (`illustrative`, `schema`, `alpha`, `does not guarantee`), `/providers/` and `/releases/` (`unverified`).

## Local offline regression (`1bf6fbc5`)

Ran the repository browser suite against local `docs/site/` using Playwright `1.63.0` and `axe-core@4.14.0` (Chromium `153.0.8010.12`):

- `tests/site-browser/route_reflow.cjs`, `tests/site-browser/getting_started.cjs`, `tests/site-browser/onboarding_acceptance.cjs`: **86/86 pass** (`0` fail, `0` skipped).

## Remaining gaps blocking closure of #126, #130, and #91

1. **Stale channel provenance and copy on live `reviewsensei.dev`:**
   - `release-provenance.json` still reports `"workflow_channel": "v5"`.
   - Live `/getting-started/` and `/releases/` do not yet reflect the two-channel v6 model (`@v6` moves with qualified `main`; `@v6-stable` moves with signed library releases) or note that legacy `@v5` / `setup-v5` is being sunset. (Source `README.md` is updated in this PR.)
2. **Evidence cutoff lag (`0.9.3` vs `0.9.5` / upcoming `0.9.6`):**
   - Live `/providers/` and `/releases/` display the pinned `0.9.3` inspected wheel (`review_sensei-0.9.3-py3-none-any.whl`, SHA-256 `16ff96c9…`) and signed `v6@468b005e` workflow snapshot (`scripts/site_evidence/cutoff.json`), trailing the live `0.9.5` release and prepared `0.9.6` commit (`1bf6fbc5`). Left untouched here to avoid conflicting with the concurrent release and `v5`-sunset work.
   - `sitemap.xml` `<lastmod>` entries remain `2026-09-16` (`2026-09-26` for `/releases/`).
3. **Tag alignment at audit time:**
   - `v6-stable` pointed to `v0.9.4` (`930ee374`), `v6` pointed to `4f04ab1b`, `v0.9.5` pointed to `22f452ee`, and `v5` pointed to `40b4f52f` (`0.8.28`).

## Untested platforms and explicit limits

- Automated contrast checks used `axe-core@4.14.0` (`color-contrast`, `button-name`, `link-name`, `image-alt`, `label`, `html-has-lang`, `document-title`, `landmark-one-main`, `aria-valid-attr`, `aria-valid-attr-value`). Zero violations were reported; `incomplete` contrast nodes (elements over gradients/overlays) were not manually audited.
- Tested only in headless Chromium `153.0.8010.12` on macOS. Physical phones (iOS/Android), Safari, Firefox, Edge, screen readers (VoiceOver/NVDA/JAWS), real system clipboard permissions, and browser-level 200%/400% zoom were not tested.
- No live App installation, provider calls, paid requests, tag moves, deployments, or Worker writes were performed.
