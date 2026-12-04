# Public site acceptance: 2026-12-03

**Production has not passed [#130](https://github.com/malsabbagh/review-sensei/issues/130).**
The rendered public site, release bundle, and newer source below are different
things. A source fix or this report does not deploy the website.

| What was checked | Bound identity and result |
|---|---|
| Live site | The [edge provenance](https://reviewsensei.dev/data/release-provenance.json) on this date reported **v0.9.2**, source [783f4ff2](https://github.com/malsabbagh/review-sensei/commit/783f4ff2ec936f92efcb40891fcb98d8b19706c7), [release run](https://github.com/malsabbagh/review-sensei/actions/runs/46830475080), [Pages deployment](https://github.com/malsabbagh/review-sensei/actions/runs/46860093506). Fifteen of the 16 public responses matched the [generated file hashes](../../docs/releases/latest/files.json) exactly. Only getting-started HTML differed: the edge rewrote the three versioned npm references as email addresses and added a decoder. |
| Live browser | Chromium 151.0.7922.34, macOS, same-origin GET only. At widths **1280, 390, 320** and with scripts on/off, all 36 responses returned 200, canonical references were correct and the keyboard skip link worked. At 390px Home, Providers and Security overflowed; **all six** overflowed at 320px. With JavaScript on the npm text was decoded; without it none of the three full package references survived. The complete CLI and manual Actions panels were hidden. |
| Source at [161cbf3b](https://github.com/malsabbagh/review-sensei/commit/161cbf3b0df37ecf51369ffd1bab26a63d3e0d7c) | The six routes passed all **60** reflow combinations (five widths × scripts on/off) and the ten setup interaction checks. [#602](https://github.com/malsabbagh/review-sensei/pull/602), [#609](https://github.com/malsabbagh/review-sensei/pull/609) and [#611](https://github.com/malsabbagh/review-sensei/pull/611) are not in the deployed release. The homepage’s “Try the CLI” pointed to a missing fragment; some homepage and setup text also failed the 4.5:1 contrast threshold. [The focused regression](onboarding_acceptance.cjs) checks these two gaps; run it on the candidate as described in [README](README.md). |

**Links and commands.** The public sitemap contained all six canonical routes.
Twenty-four distinct linked GitHub destinations returned 200, including the App
listing and immutable source evidence. All three linked GitHub fragments were
present. Of 42 internal link occurrences, only the homepage’s
`/getting-started/#cli` had no static destination. The fixture `prepare-diff`
and `plan` commands matched in the release artifact, edge response and source:
the installed release CLI emitted the expected diff and a ready offline plan.
A fresh `doctor` returned the documented actionable status (2) before a ledger
existed. The published core wheel was pinned to 0.9.2
(`e306e2682b0754455ff109f79056217ac96a2101276ef73f277789bb827a8575`).

**Claim-to-proof boundaries.**

- [#124](https://github.com/malsabbagh/review-sensei/issues/124): a provider
  adapter in main, a published CLI, a signed reusable workflow, and an eligible
  hosted installation are separate claims. This pass verified the website and
  the named local package, not a particular provider, model or account.
- [#125](https://github.com/malsabbagh/review-sensei/issues/125): site/schema
  and illustrative fixture tests do not qualify a hosted deployment or promote
  a model. See [#127](https://github.com/malsabbagh/review-sensei/issues/127)
  and [#602’s clean installed proof](https://github.com/malsabbagh/review-sensei/pull/602)
  for matching Python 0.9.2, adapter 0.3.37, npm 0.9.2 and a simulated first
  review; do not describe that as live App installation or inference.

**Retest at the next ordinary website publication.** Repeat the edge provenance
and content comparison, follow “Try the CLI” with scripting both on and off,
and repeat the [route](route_reflow.md) and [onboarding](README.md) browser
checks on the matching artifact. Record screenshots for **Home, Getting
started, Examples, Providers, Security, Releases** with viewport, browser,
timestamp and source. A narrow Chromium viewport is not a physical phone;
automated contrast and keyboard checks are not screen-reader or full WCAG
certification. No live App installation, provider calls, Worker writes, tag
changes, or deployments were part of these site tests.
