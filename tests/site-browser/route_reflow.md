# Public-route reflow checks

From the repository root, run `node --test tests/site-browser/route_reflow.cjs` with Node 22+ and Playwright on the module path. For example, install developer tooling outside this checkout:

```sh
tools_dir="$(mktemp -d)"
npm install --prefix "$tools_dir" --no-save playwright@1.63.0
"$tools_dir/node_modules/.bin/playwright" install chromium
NODE_PATH="$tools_dir/node_modules" node --test tests/site-browser/route_reflow.cjs
```

The test reads the checked-in static HTML and local assets without serving production requests, loading analytics, or running installation commands. It covers six routes, 320/390/641/768/1280 CSS px (including just above the small-screen breakpoint), and JS on/off, using reduced motion. In addition to whole-document width, it checks that footer and navigation links, both security tables, provider paths and inline schema names actually fit. It also checks the accessible name of each home link. Each JSON example has its own named, focusable region. The test scrolls every overflowing region with the keyboard.

Set `SITE_REFLOW_ROOT` to test a baseline copy of `docs/site`. Set `SITE_REFLOW_SCREENSHOTS` to an empty output directory to retain first-viewport desktop and emulated mobile screenshots. These are layout tests, not full screen-reader, physical-device, browser-zoom, install or production release qualification.
