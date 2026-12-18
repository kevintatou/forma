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
  browser = await chromium.launch();
  for (const width of [390, 1280]) {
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
    await click('Start sign-in');
    await click('Resume / poll');
    await click('Try old ticket');
    assert.match(await page.locator('[data-trace]').innerText(), /rejected/);
    await click('Approve mock e-ID');
    assert.match(await status(), /ready to resume/);
    await click('Resume / poll');
    assert.equal(await status(), 'Journey completed');
    await click('Reset');
    await click('Start sign-in');
    await click('Expire');
    assert.equal(await status(), 'Journey expired');
    await click('Reset');
    await click('Start sign-in');
    await click('Cancel');
    assert.equal(await status(), 'Journey cancelled');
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
