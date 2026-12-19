import { pathToFileURL } from 'node:url';
import { createServer } from 'node:http';
import { readFileSync, existsSync } from 'node:fs';
import { resolve, extname, sep } from 'node:path';
import assert from 'node:assert/strict';

const { chromium } = await import(process.env.PLAYWRIGHT_PATH
  ? pathToFileURL(process.env.PLAYWRIGHT_PATH).href : 'playwright');
const csp = JSON.parse(readFileSync('vercel.json')).headers[0].headers.find(x => x.key === 'Content-Security-Policy').value;
const root = resolve('public');
const types = { '.html': 'text/html', '.js': 'text/javascript', '.mjs': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml' };
const server = createServer((req, res) => {
  const pathname = new URL(req.url, 'http://localhost').pathname;
  const file = resolve(root, '.' + (pathname === '/' ? '/index.html' : pathname));
  if (!file.startsWith(root + sep) || !existsSync(file) || !types[extname(file)]) {
    res.writeHead(404); res.end(); return;
  }
  res.writeHead(200, { 'Content-Type': types[extname(file)], 'Content-Security-Policy': csp });
  res.end(readFileSync(file));
});
let browser;
try {
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  browser = await chromium.launch(process.env.CHROMIUM_PATH ? { executablePath: process.env.CHROMIUM_PATH } : {});
  for (const width of [320, 390, 1280]) {
    const page = await browser.newPage({ viewport: { width, height: 844 }, isMobile: width === 390, hasTouch: width === 390 });
    const errors = [], requests = [];
    page.on('pageerror', e => errors.push(String(e)));
    page.on('console', m => { if (m.type() === 'error') errors.push(m.text()); });
    page.on('request', r => requests.push(r.url()));
    await page.goto('http://127.0.0.1:' + server.address().port + '/#playground');
    await page.waitForLoadState('networkidle');
    const baseline = requests.length;
    const click = name => page.getByRole('button', { name, exact: true }).click();
    const status = () => page.locator('[data-status]').innerText();
    assert.equal(await page.locator('#playground input, #playground form, #playground textarea').count(), 0);
    assert.equal(await page.locator('.playground-details').getAttribute('open'), null);
    const inspector = async (label, line) => {
      assert.equal(await page.locator('[data-execution]').innerText(), label);
      const active = page.locator('[data-line][data-active="true"]');
      assert.equal(await active.count(), 1);
      assert.equal(await active.getAttribute('data-line'), line);
      assert.equal(await active.isVisible(), true);
    };
    assert.equal(await page.locator('.playground-inspector-code').isVisible(), false);
    assert.equal(await page.locator('.playground-advanced').isVisible(), false);
    assert.equal(await page.locator('[data-summary]').isVisible(), true);
    assert.match(await page.locator('[data-summary]').innerText(), /ready to start/);
    await click('Start sign-in →');
    assert.equal(await status(), 'Waiting for e-ID approval');
    assert.match(await page.locator('[data-summary]').innerText(), /saves your place.*approval arrives/);
    assert.match(await page.locator('[data-description]').innerText(), /BankID.*fake provider/);
    assert.equal(await page.locator('.playground-inspector-code').isVisible(), false);
    await page.locator('.playground-details > summary').click();
    await inspector('Paused', 'wait');
    assert.match(await page.locator('[data-ticket]').innerText(), /Saved/);
    assert.equal(await page.locator('.playground-trace').isVisible(), false);
    await page.locator('.playground-advanced > summary').click();
    await click('Check before approval');
    assert.match(await page.locator('[data-ticket]').innerText(), /#2/);
    await inspector('Pending · saved again', 'resume');
    await click('Reuse old ticket');
    assert.match(await page.locator('[data-trace]').innerText(), /rejected/);
    await inspector('Replay rejected', 'resume');
    assert.equal(await status(), 'Waiting for e-ID approval');
    await click('Approve in mock e-ID →');
    assert.equal(await status(), 'You signed in!');
    assert.match(await page.locator('[data-summary]').innerText(), /resumed your original request/);
    await inspector('Completed', 'resume');
    assert.match(await page.locator('[data-ticket]').innerText(), /cannot be reused/);
    await click('Reuse old ticket');
    assert.equal(await status(), 'You signed in!');
    await click('Try again →');
    await click('Simulate expiry');
    assert.equal(await status(), 'Sign-in expired');
    await inspector('Expired', 'wait');
    await click('Reuse old ticket');
    assert.equal(await status(), 'Sign-in expired');
    await click('Start again →');
    await click('Cancel sign-in');
    assert.equal(await status(), 'Sign-in cancelled');
    await inspector('Cancelled', 'cancel');
    await click('Reset demo');
    assert.equal(await status(), 'Sign in to your demo app');
    await inspector('Ready', 'start');
    await page.locator('.playground-run summary').click();
    assert.match(await page.locator('.playground-run pre').innerText(), /cargo run --locked/);
    assert.equal(await page.evaluate(() => localStorage.length + sessionStorage.length), 0);
    assert.equal(requests.length, baseline);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
    assert.deepEqual(errors, []);
    console.log(width + 'px: interactions, no additional network, no horizontal overflow, no errors');
    await page.close();
  }
} finally {
  if (browser) await browser.close();
  server.close();
}
