/* Run with Node's built-in test runner and Playwright; see README.md in this directory. */
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const {before, after, test} = require('node:test');
const {chromium} = require('playwright');

const source = process.env.GETTING_STARTED_HTML || path.join(__dirname, '../../docs/site/getting-started/index.html');
const url = 'https://site.example.invalid/getting-started/';
const routes = ['app', 'actions', 'cli'];
let browser, html;
before(async () => {html = await fs.readFile(source); browser = await chromium.launch();});
after(async () => {if (browser) await browser.close();});

async function fixture(t, {javascript = true, csp = false, width = 1280, touch = false, clipboard} = {}) {
  const context = await browser.newContext({
    javaScriptEnabled: javascript, reducedMotion: 'reduce', hasTouch: touch,
    viewport: {width, height: touch ? 844 : 800}, serviceWorkers: 'block',
  });
  t.after(() => context.close());
  // Serve only the exact static document in memory. Never visit an external site,
  // touch a real installation, run a snippet, open a local service, or modify the OS clipboard.
  await context.route('**/*', route => route.request().url() === url
    ? route.fulfill({contentType: 'text/html; charset=utf-8', body: html,
        headers: csp ? {'Content-Security-Policy': "script-src 'none'"} : {}})
    : route.abort());
  if (clipboard) await context.addInitScript(mode => {
    Object.defineProperty(navigator, 'clipboard', {configurable: true, value: mode === 'absent'
      ? undefined : {async writeText(text) {
        if (mode === 'denied') throw new DOMException('Denied', 'NotAllowedError');
        window.copiedSnippet = text;
      }}});
  }, clipboard);
  const page = await context.newPage();
  page.setDefaultTimeout(4000);
  t.diagnostic('Chromium ' + browser.version() + ', viewport ' + width + 'px (local static HTML)');
  return page;
}
async function evidence(page, filename) {
  const destination = process.env.ONBOARDING_SCREENSHOTS;
  if (!destination) return;
  await fs.mkdir(destination, {recursive: true});
  await page.screenshot({path: path.join(destination, filename + '.png')});
}
async function visible(locator, message) {assert.equal(await locator.isVisible(), true, message);}
async function focused(page) {return page.locator(':focus').getAttribute('id');}

for (const [name, options] of [['no JavaScript', {javascript: false}], ['script blocked by CSP', {csp: true}]]) {
  test(name + ': native links expose the same complete instructions, with no dead controls', async t => {
    const page = await fixture(t, {...options, width: 390, touch: true});
    await page.goto(url);
    const menu = page.getByRole('navigation', {name: 'Installation paths'});
    assert.equal(await menu.getByRole('link').count(), 3);
    assert.equal(await page.getByRole('tab').count(), 0);
    assert.equal(await page.getByRole('button', {name: /Copy/}).count(), 0);
    for (const route of routes) {
      await menu.locator('[href="#panel-' + route + '"]').tap();
      assert.equal(new URL(page.url()).hash, '#panel-' + route);
      const panel = page.locator('#panel-' + route);
      for (const text of ['First-success output', 'Cleanup / disable / uninstall', 'Troubleshoot a first review'])
        await visible(panel.getByText(text, {exact: true}), route + ': ' + text);
      for (const cmd of {app: ['cmd-app'], actions: ['cmd-actions','cmd-v5-policy'], cli: ['cmd-cli-npm','cmd-cli-plan','cmd-cli-review']}[route])
        await visible(page.locator('#' + cmd), cmd);
    }
    await page.locator('#panel-actions summary').tap();
    await visible(page.locator('#cmd-actions-install'), 'optional diagnostic inside native details');
    await page.locator('#panel-cli a[href="#first-review-help"]').tap();
    assert.equal(new URL(page.url()).hash, '#first-review-help');
    await page.getByRole('link', {name: 'pinned Python instructions'}).tap();
    await visible(page.locator('#cmd-cli-pip'));
    if (!options.csp) await evidence(page, '390-no-js-pinned-python');
  });
}

test('desktop without JavaScript: keyboard activation follows a real route link', async t => {
  const page = await fixture(t, {javascript: false});
  await page.goto(url);
  await page.locator('#tab-app').focus();
  await page.keyboard.press('Tab');
  assert.equal(await focused(page), 'tab-actions');
  await page.keyboard.press('Enter');
  assert.equal(new URL(page.url()).hash, '#panel-actions');
  await visible(page.locator('#cmd-actions'));
});

test('desktop keyboard: skip, visible focus, roving tabs, tabpanel entry and exit', async t => {
  const page = await fixture(t, {clipboard: 'ok'});
  await page.goto(url);
  await page.keyboard.press('Tab');
  assert.equal(await page.locator(':focus').textContent(), 'Skip to content');
  await page.keyboard.press('Enter');
  assert.equal(await focused(page), 'main');
  for (let step = 0; step < 20 && await focused(page) !== 'tab-app'; step++)
    await page.keyboard.press('Tab');
  assert.equal(await focused(page), 'tab-app', 'setup controls reachable from the skip link');
  const sequence = [['ArrowRight','actions'],['End','cli'],['ArrowRight','app'],['ArrowLeft','cli'],['Home','app']];
  for (const [key, route] of sequence) {
    await page.keyboard.press(key);
    assert.equal(await focused(page), 'tab-' + route);
    assert.equal(await page.getByRole('tab', {selected: true}).count(), 1);
    assert.equal(await page.getByRole('tabpanel').count(), 1);
    assert.equal(await page.getByRole('tabpanel').getAttribute('id'), 'panel-' + route);
    assert.equal(await page.locator(':focus').evaluate(e => getComputedStyle(e).outlineStyle), 'solid');
    assert.equal(new URL(page.url()).hash, '#panel-' + route);
  }
  await page.keyboard.press('End');
  await evidence(page, '1280-keyboard-cli');
  await page.keyboard.press('Tab');
  assert.equal(await focused(page), 'panel-cli');
  await page.keyboard.press('Tab');
  assert.equal(await page.locator(':focus').getAttribute('data-copy'), 'cmd-cli-pip');
  await page.keyboard.press('Shift+Tab');
  await page.keyboard.press('Shift+Tab');
  assert.equal(await focused(page), 'tab-cli');
});

test('nested fragments open the owning route and native disclosures', async t => {
  const page = await fixture(t);
  await page.goto(url + '#cmd-actions-install');
  await visible(page.locator('#cmd-actions-install'));
  assert.equal(await page.getByRole('tab', {selected: true}).getAttribute('id'), 'tab-actions');
  assert.equal(await page.locator('#panel-actions details').getAttribute('open'), '');
  // A normal same-document help link switches FROM another currently visible panel.
  await page.locator('#panel-actions a[href="#first-review-help"]').click();
  await page.getByRole('link', {name: 'pinned Python instructions'}).click();
  await page.locator('#cmd-cli-pip').waitFor({state: 'visible'});
  assert.equal(await page.getByRole('tab', {selected: true}).getAttribute('id'), 'tab-cli');
  assert.equal(await focused(page), 'cmd-cli-pip');
});

for (const mode of ['ok','denied','absent']) {
  test('clipboard ' + mode + ': scoped text, announced outcome, manual text remains', async t => {
    const page = await fixture(t, {clipboard: mode});
    await page.goto(url + '#panel-cli');
    const cmd = page.locator('#cmd-cli-npm');
    const expected = (await cmd.textContent()).trim();
    assert.match(expected, /^npx --yes @reviewsensei\/cli@[\d.]+ --version\n/);
    await visible(cmd);
    const button = page.getByRole('button', {name: 'Copy npm launcher commands'});
    if (mode === 'absent') {assert.equal(await button.count(), 0); return;}
    await button.click();
    const status = cmd.locator('..').getByRole('status');
    if (mode === 'ok') {
      assert.equal(await status.textContent(), 'Copied to clipboard.');
      assert.equal(await page.evaluate(() => window.copiedSnippet), expected);
    } else {
      assert.match(await status.textContent(), /copy it manually/);
      assert.equal(await cmd.textContent().then(t => t.trim()), expected);
    }
    await visible(cmd);
  });
}

for (const width of [320, 390]) {
  test(width + 'px touch and reflow: tabs and wide control matrix remain reachable', async t => {
    const page = await fixture(t, {width, touch: true, clipboard: 'absent'});
    await page.goto(url);
    for (const id of routes) {
      const tab = page.locator('#tab-' + id);
      await tab.tap();
      assert.equal(await page.getByRole('tabpanel').getAttribute('id'), 'panel-' + id);
      const rect = await tab.boundingBox();
      assert(rect.width >= 44 && rect.height >= 44, 'touch target smaller than 44 CSS pixels');
    }
    await visible(page.locator('#cmd-cli-review'));
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
      'whole document overflows horizontally');
    const matrix = page.getByRole('region', {name: 'Scrollable setup-v5 control matrix'});
    await matrix.focus();
    await page.keyboard.press('End');
    await page.keyboard.press('ArrowRight');
    await page.waitForFunction(() => document.activeElement.scrollLeft > 0);
    assert.equal(await page.evaluate(() => getComputedStyle(document.documentElement).scrollBehavior), 'auto');
    if (width === 390) {
      await page.locator('#tab-actions').tap();
      await evidence(page, '390-touch-manual-actions');
    }
  });
}

for (const javascript of [true, false]) {
  test('first-review triage from setup to evidence and cleanup, JS ' + javascript, async t => {
    const page = await fixture(t, {javascript, width: 390});
    for (const route of routes) {
      await page.goto(url + '#panel-' + route);
      await page.locator('#panel-' + route + ' a[href="#first-review-help"]').click();
      const help = page.locator('#first-review-help');
      const menu = help.getByRole('navigation', {name: 'First-review symptoms'});
      for (const [id, clues] of [
        ['review-event', [/draft/i, /current head/i, /automatic_reviews/]],
        ['review-runner', [/runner label/i, /same job/i]],
        ['review-provider', [/secret name/i, /repository variable/i, /offline/i]],
        ['review-support', [/callable/i, /published/i, /strict/i]],
        ['review-read-only', [/writes: false/, /read-only review/i, /artifact/i]],
        ['review-evidence', [/original run/i, /PR (records|ledger)/i, /approval/i]],
        ['review-throttle', [/retry.time/i, /Re-run job/i, /unfinished/i]],
        ['review-denied', [/403/, /FORBIDDEN/, /do not retry/i]],
        ['review-mention', [/authorized/i, /no reply/i]],
        ['review-cli', [/--version/, /platform/i]],
      ]) {
        await menu.locator('a[href="#' + id + '"]').click();
        assert.equal(new URL(page.url()).hash, '#' + id);
        await visible(help.locator('#' + id + ' > h4'), id);
        const text = await help.locator('#' + id).innerText();
        for (const clue of clues) assert.match(text, clue, id);
      }
      const retained = help.locator('#review-cleanup');
      assert.match(await retained.innerText(), /does not erase/i);
      await retained.locator('a[href="#cleanup-' + route + '"]').click();
      await visible(page.locator('#cleanup-' + route), route + ' cleanup');
    }
  });
}
