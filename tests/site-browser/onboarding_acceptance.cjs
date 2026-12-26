/* Render local public pages, not a live installation or the system clipboard. */
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const {after, before, test} = require('node:test');
const {chromium} = require('playwright');
const axe = require.resolve('axe-core/axe.min.js');
const root = path.resolve(__dirname, '../../docs/site');
const origin = 'https://site.example.invalid';
const paths = new Map([['/', 'index.html'], ['/getting-started/', 'getting-started/index.html'],
  ['/assets/site.css', 'assets/site.css'], ['/assets/favicon.svg', 'assets/favicon.svg']]);
let browser;
before(async () => {browser = await chromium.launch();});
after(async () => {if (browser) await browser.close();});

async function pageFor(t, width, javaScriptEnabled = true, blockScript = false) {
  const context = await browser.newContext({viewport: {width, height: 844}, javaScriptEnabled,
    serviceWorkers: 'block', reducedMotion: 'reduce'});
  t.after(() => context.close());
  await context.route('**/*', async route => {
    const {pathname, origin: target} = new URL(route.request().url());
    if (target !== origin || !paths.has(pathname)) return route.abort();
    const type = pathname.endsWith('.css') ? 'text/css' :
      pathname.endsWith('.svg') ? 'image/svg+xml' : 'text/html; charset=utf-8';
    return route.fulfill({contentType: type, body: await fs.readFile(path.join(root, paths.get(pathname))),
      headers: blockScript ? {'Content-Security-Policy': "script-src 'none'"} : {}});
  });
  return context.newPage();
}

for (const js of [true, false]) {
  test('Try the CLI and its legacy bookmark reach the instructions, JS ' + js, async t => {
    const page = await pageFor(t, 390, js);
    await page.goto(origin);
    await page.getByRole('link', {name: 'Try the CLI', exact: true}).click();
    assert.equal(new URL(page.url()).hash, '#panel-cli');
    assert(await page.locator('#panel-cli').isVisible());
    await page.goto(origin + '/getting-started/#cli');
    assert(await page.locator('#cli').isVisible());
    assert.equal(await page.locator('#cli').innerText(), 'Local CLI');
    assert(await page.locator('#panel-cli').isVisible());
    assert(await page.locator('#panel-cli').evaluate(el => el.contains(document.querySelector(':target'))));
    if (js) assert.equal(await page.getByRole('tab', {selected: true}).getAttribute('id'), 'tab-cli');
  });
}

for (const width of [390, 1280]) {
  test('Small-text contrast in the diff preview and every setup path at ' + width + 'px', async t => {
    const page = await pageFor(t, width);
    for (const [route, selectors] of [['/', ['.line .ln', '.cpath', '.feature .tag', '.pipe p']],
      ...['app', 'cli'].map(key => ['/getting-started/#panel-' + key, ['#panel-' + key + ' .meta-item dt']])]) {
      await page.goto(origin + route);
      await page.addScriptTag({path: axe});
      for (const selector of selectors)
        assert(await page.locator(selector).first().isVisible(), 'no visible text matching ' + selector);
      for (const selector of selectors) {
        const results = await page.evaluate(async selector => {
          const result = await axe.run({include: [selector]}, {runOnly: ['color-contrast']});
          const targets = records => records.flatMap(x => x.nodes.map(n => n.target.join(' ')));
          return {pass: targets(result.passes), fail: targets(result.violations), manual: targets(result.incomplete)};
        }, selector);
        assert.deepEqual(results.fail, [], route + ' ' + selector + ': ' + results.fail.join(', '));
        assert(results.pass.length, 'axe could not verify any ' + selector + ' text on ' + route);
        if (results.manual.length) t.diagnostic('Contrast not determined by axe: ' + results.manual.join(', '));
      }
    }
  });
}

for (const mode of ['repeat', 'retry']) {
  test('Only CLI commands reach the clipboard on ' + mode, async t => {
    const page = await pageFor(t, 320);
    await page.setViewportSize({width: 320, height: 218}); // 1280×872 at 400% zoom
    await page.addInitScript(mode => {
      window.writes = [];
      Object.defineProperty(navigator, 'clipboard', {value: {async writeText(text) {
        window.writes.push(text);
        if (mode === 'retry' && window.writes.length === 1)
          throw new DOMException('Denied', 'NotAllowedError');
      }}});
    }, mode);
    await page.goto(origin);
    await page.getByRole('tab', {name: 'GitHub App'}).focus();
    await page.keyboard.press('ArrowRight');
    const panel = page.getByRole('tabpanel', {name: 'Local CLI'});
    assert(await panel.isVisible());
    await page.keyboard.press('Tab');
    assert.equal(await page.locator(':focus').getAttribute('id'), 'copyBtn');
    await page.keyboard.press('Enter');
    const status = panel.getByRole('status');
    const first = await status.innerText();
    const button = panel.getByRole('button', {name: 'Copy CLI commands'});
    const box = await status.boundingBox();
    const control = await button.boundingBox();
    assert(box.y < control.y + control.height && box.y + box.height > control.y,
      'copy feedback stays beside the focused control');
    assert(await panel.evaluate(el => el.scrollWidth <= el.clientWidth), 'commands fit at 320px');
    await page.keyboard.press('Enter');
    const writes = await page.evaluate(() => window.writes);
    assert.equal(writes.length, 2);
    assert.match(writes[0], /^# In a Python virtual environment .*\npip install review-sensei==\S+\n/);
    assert.match(writes[0], /\nreview-sensei --diff pr\.patch --format json --output review\.json$/);
    assert.equal(writes[0].split('\n').length, 7);
    assert.equal(writes[1], writes[0]);
    assert.equal(writes[0], await panel.locator('#cli-commands').innerText());
    assert.match(first, mode === 'retry' ? /manually/ : /Copied/);
    assert.equal(await status.innerText(), 'Copied');
    assert.equal(await button.innerText(), 'Copy');
    await page.keyboard.press('Tab');
    const source = panel.getByRole('region', {name: 'CLI commands'});
    assert.equal(await source.count(), 1);
    assert(await source.evaluate(el => document.activeElement === el && getComputedStyle(el).outlineStyle === 'solid'));
    await page.keyboard.press('Shift+Tab');
    assert(await button.evaluate(el => document.activeElement === el));
  });
}

test('Homepage keeps manual instructions reachable without a clipboard API', async t => {
  const page = await pageFor(t, 390);
  await page.addInitScript(() => Object.defineProperty(navigator, 'clipboard', {value: undefined}));
  await page.goto(origin);
  await page.getByRole('tab', {name: 'GitHub App'}).focus();
  await page.keyboard.press('End');
  const panel = page.getByRole('tabpanel', {name: 'Local CLI'});
  assert.equal(await panel.getByRole('button').count(), 0);
  assert.match(await panel.getByRole('status').innerText(), /manually/);
  await page.keyboard.press('Tab');
  const source = panel.getByRole('region', {name: 'CLI commands'});
  assert.equal(await source.count(), 1);
  assert(await source.evaluate(el => document.activeElement === el));
  assert.match(await source.innerText(), /--output review.json$/);
});

for (const mode of ['disabled', 'blocked']) {
  test('Homepage offers working links without inactive tabs when scripts are ' + mode, async t => {
    const page = await pageFor(t, 390, mode !== 'disabled', mode === 'blocked');
    await page.goto(origin);
    assert(await page.getByRole('link', {name: 'Try the CLI', exact: true}).isVisible());
    assert(await page.locator('#command a[href="https://github.com/apps/reviewsensei"]').isVisible());
    assert.equal(await page.getByRole('tab').count(), 0);
    assert.equal(await page.getByRole('tabpanel').count(), 0);
  });
}
