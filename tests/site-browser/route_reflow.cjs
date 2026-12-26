/* Offline Chromium layout regression. See route_reflow.md for the exact invocation. */
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const {test, before, after} = require('node:test');
const {chromium} = require('playwright');
const base = 'https://site.example.invalid';
const site = process.env.SITE_REFLOW_ROOT || path.resolve(__dirname, '../../docs/site');
const routes = ['/', '/examples/', '/getting-started/', '/providers/', '/releases/', '/security/'];
const files = new Map();
let browser;

before(async () => {
  for (const key of [...routes, '/assets/site.css', '/assets/favicon.svg']) {
    const file = path.join(site, key.slice(1), key.endsWith('/') ? 'index.html' : '');
    files.set(key, await fs.readFile(file));
  }
  browser = await chromium.launch();
});
after(async () => {if (browser) await browser.close();});

async function withinViewport(locator) {
  const good = await locator.evaluateAll(nodes => nodes.length > 0 && nodes.every(node =>
    Array.from(node.getClientRects()).every(box => box.left >= -1 && box.right <= innerWidth + 1)));
  assert(good, 'content extends beyond the viewport');
}

for (const width of [320, 390, 641, 768, 1280]) {
  for (const js of [false, true]) {
    test(width + ' CSS px, JavaScript ' + (js ? 'on' : 'off'), async t => {
      const context = await browser.newContext({viewport: {width, height: width < 768 ? 844 : 800},
        javaScriptEnabled: js, hasTouch: width < 768, reducedMotion: 'reduce', serviceWorkers: 'block'});
      t.after(() => context.close());
      // Serve selected local static assets only. No analytics, GitHub, production site or real clipboard.
      await context.route('**/*', route => {
        const target = new URL(route.request().url());
        if (target.origin !== base || !files.has(target.pathname)) return route.abort();
        return route.fulfill({body: files.get(target.pathname), contentType:
          target.pathname.endsWith('/site.css') ? 'text/css' :
          target.pathname.endsWith('/favicon.svg') ? 'image/svg+xml' : 'text/html; charset=utf-8'});
      });
      t.diagnostic('Chromium ' + browser.version());
      for (const route of routes) await t.test(route, async () => {
        const page = await context.newPage();
        try {
          page.setDefaultTimeout(3000);
          await page.goto(base + route);
          const sizes = await page.evaluate(() => [innerWidth, document.documentElement.scrollWidth, document.body.scrollWidth]);
          if (js && [390, 1280].includes(width) && process.env.SITE_REFLOW_SCREENSHOTS) {
            await fs.mkdir(process.env.SITE_REFLOW_SCREENSHOTS, {recursive: true});
            const name = route.split('/')[1] || 'home';
            await page.screenshot({path: path.join(process.env.SITE_REFLOW_SCREENSHOTS, width + '-' + name + '.png')});
          }
          assert.deepEqual(sizes, [width, width, width], 'viewport, document, body widths: ' + sizes);
          const brand = page.locator('header').getByRole('link', {name: /ReviewSensei\s*\.dev/});
          assert.equal(await brand.count(), 1, 'home link includes its visible name');
          await page.keyboard.press('Tab');
          assert.equal(await page.locator(':focus').getAttribute('href'), '#main');
          await page.keyboard.press('Enter');
          assert.equal(new URL(page.url()).hash, '#main');
          if (route === '/') {
            const links = page.locator('footer .footer-links a');
            await withinViewport(links);
            await links.first().focus();
            for (let i = 0; i < await links.count(); i++) {
              assert.equal(await page.locator(':focus').getAttribute('href'), await links.nth(i).getAttribute('href'));
              if (i + 1 < await links.count()) await page.keyboard.press('Tab');
            }
          } else if (route === '/examples/') {
            await withinViewport(page.locator('.content-block code'));
            const samples = page.locator('pre.json-block');
            assert(await samples.count() > 0);
            for (const sample of await samples.all()) {
              assert.equal(await sample.getAttribute('role'), 'region');
              assert(await sample.getAttribute('aria-label'));
              assert.equal(await sample.getAttribute('tabindex'), '0');
              if (!await sample.evaluate(e => e.scrollWidth > e.clientWidth)) continue;
              await sample.focus();
              assert(await sample.evaluate(el => document.activeElement === el), 'scrollable JSON receives focus');
              await page.keyboard.press('ArrowRight');
              // A page with JS disabled cannot schedule a requestAnimationFrame poll.
              // Poll from Node while the browser performs its native keyboard scroll.
              let offset = 0;
              for (let attempt = 0; attempt < 40 && !offset; attempt++) {
                await new Promise(resolve => setTimeout(resolve, 25));
                offset = await sample.evaluate(el => el.scrollLeft);
              }
              assert(offset > 0, 'right arrow moves the JSON horizontally');
            }
          } else if (route === '/providers/') {
            await withinViewport(page.locator('.provider-grid .card, .card .path-chip'));
          } else if (route === '/releases/') {
            const nav = page.locator('header nav a');
            await withinViewport(nav);
            await nav.first().focus();
            await page.keyboard.press('Tab');
            assert.equal(await page.locator(':focus').getAttribute('href'), await nav.nth(1).getAttribute('href'));
          } else if (route === '/security/') {
            await withinViewport(page.locator('table.data-table th, table.data-table td'));
            assert.equal(await page.getByRole('table').count(), 2);
          }
        } finally {await page.close();}
      });
    });
  }
}
