import { chromium } from '@playwright/test';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// Capture the Kraken operator UI against an already running stack.
// Read-only browser interaction: no settings are changed.
//
//   KRAKEN_URL=http://127.0.0.1:18001 \
//   KRAKEN_USER=... KRAKEN_PASSWORD=... \
//   node frontend/scripts/capture-kraken-screenshots.mjs
//
// For a reverse-proxied deployment use KRAKEN_URL=https://aegis.local:18443/kraken
// with KRAKEN_IGNORE_HTTPS=1 and, for a local lab DNS name,
// KRAKEN_HOST_RESOLVER="MAP aegis.local 127.0.0.1". Direct Kraken login is still
// required unless the browser already has a Kraken SSO session.
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const base = (process.env.KRAKEN_URL || 'http://127.0.0.1:18001').replace(/\/+$/, '');
const user = process.env.KRAKEN_USER || '';
const password = process.env.KRAKEN_PASSWORD || '';
const outDir = path.join(root, 'docs', 'assets', 'demo');
const launchArgs = process.env.KRAKEN_HOST_RESOLVER
  ? [`--host-resolver-rules=${process.env.KRAKEN_HOST_RESOLVER}`]
  : [];

if (!user || !password) {
  console.error('KRAKEN_USER and KRAKEN_PASSWORD are required');
  process.exit(2);
}

const shots = [];
const browser = await chromium.launch({ args: launchArgs });
const context = await browser.newContext({
  viewport: { width: 1440, height: 1000 },
  deviceScaleFactor: 1,
  ignoreHTTPSErrors: process.env.KRAKEN_IGNORE_HTTPS === '1',
});
const page = await context.newPage();
page.on('console', message => {
  if (message.type() === 'error') console.error(`console error: ${message.text()}`);
});

await page.goto(`${base}/login`, { waitUntil: 'networkidle' });
await page.locator('#login-btn').waitFor({ state: 'visible', timeout: 15000 });
await page.screenshot({ path: path.join(outDir, '13-kraken-login.png') });
shots.push('13-kraken-login.png');

await page.fill('#username', user);
await page.fill('#password', password);
await page.click('#login-btn');
await page.waitForURL(url => !url.pathname.endsWith('/login'), { timeout: 15000 });
await page.waitForLoadState('networkidle');
await page.screenshot({ path: path.join(outDir, '14-kraken-dashboard.png') });
shots.push('14-kraken-dashboard.png');

for (const [route, filename] of [
  ['events', '15-kraken-events.png'],
  ['operations', '16-kraken-operations.png'],
  ['plugins', '17-kraken-plugins.png'],
  ['reports', '18-kraken-reports.png'],
]) {
  await page.goto(`${base}/${route}`, { waitUntil: 'networkidle' });
  await page.screenshot({ path: path.join(outDir, filename) });
  shots.push(filename);
}

await browser.close();
console.log(JSON.stringify({ base, shots }, null, 2));
