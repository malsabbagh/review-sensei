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

async function pageFor(t, width, javaScriptEnabled = true) {
  const context = await browser.newContext({viewport: {width, height: 844}, javaScriptEnabled,
    serviceWorkers: 'block', reducedMotion: 'reduce'});
  t.after(() => context.close());
  await context.route('**/*', async route => {
    const {pathname, origin: target} = new URL(route.request().url());
    if (target !== origin || !paths.has(pathname)) return route.abort();
    const type = pathname.endsWith('.css') ? 'text/css' :
      pathname.endsWith('.svg') ? 'image/svg+xml' : 'text/html; charset=utf-8';
    return route.fulfill({contentType: type, body: await fs.readFile(path.join(root, paths.get(pathname)))});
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
    assert(await page.locator('#panel-cli').isVisible());
    assert(await page.locator('#panel-cli').evaluate(el => el.contains(document.querySelector(':target'))));
    if (js) assert.equal(await page.getByRole('tab', {selected: true}).getAttribute('id'), 'tab-cli');
  });
}

for (const width of [390, 1280]) {
  test('Small-text contrast in the diff preview and every setup path at ' + width + 'px', async t => {
    const page = await pageFor(t, width);
    for (const [route, selectors] of [['/', ['.line .ln', '.cpath', '.feature .tag', '.pipe p']],
      ...['app', 'actions', 'cli'].map(key => ['/getting-started/#panel-' + key, ['#panel-' + key + ' .meta-item dt']])]) {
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
