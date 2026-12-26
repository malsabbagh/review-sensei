# Getting-started browser regression

These developer tests render the checked-in `docs/site/getting-started/index.html` in an isolated Chromium context. No local server, GitHub account, provider, real clipboard or network service is needed during the test. Do not run any installation commands shown by the fixture. They are page text, not prerequisites for these tests.

With Node 22+ and Playwright available (validated with Playwright 1.63.0):

```sh
# One-time developer tool installation if not already available.
tools_dir="$(mktemp -d)"
npm install --prefix "$tools_dir" --no-save playwright@1.63.0
"$tools_dir/node_modules/.bin/playwright" install chromium

# Run from the repository root; the source site is never modified.
NODE_PATH="$tools_dir/node_modules" node --test tests/site-browser/getting_started.cjs
```

Set `GETTING_STARTED_HTML` to compare another copy of the HTML; set
`ONBOARDING_SCREENSHOTS` to a private output directory for three annotated-by-filename
captures (desktop keyboard selection, mobile manual Actions selection, and the no-JavaScript
Python setup link). The harness prints the actual browser version and viewport. The 320px
and 390px cases exercise narrow CSS viewports and emulated touch, not a physical phone or
all forms of browser zoom. Clipboard success, rejection and absence use controlled browser
API responses; this does not certify system clipboard permissions or assistive-technology
speech. These tests are local-page evidence, not tests of production Pages, the other five
public routes, provider calls, App installation, or the release process.

The focused acceptance test covers the homepage’s **Try the CLI** link,
the legacy bookmark, repeated copies, clipboard denial, missing clipboard
support and fallback links with scripts disabled or blocked. It also checks
small-text contrast in the diff preview and both setup paths. Install its
two developer dependencies outside the checkout:

```sh
tools_dir="$(mktemp -d)"
npm install --prefix "$tools_dir" --no-save playwright@1.63.0 axe-core@4.14.0
"$tools_dir/node_modules/.bin/playwright" install chromium
NODE_PATH="$tools_dir/node_modules" node --test tests/site-browser/onboarding_acceptance.cjs
```

It serves local site files only. The contrast checks are not a full accessibility
audit, physical-device test, or evidence that the same pages are deployed.
