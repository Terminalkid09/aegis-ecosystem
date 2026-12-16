// U4 first-paint measurement: same Playwright/Chromium method for the old and
// new production builds (unauthenticated entry route, fresh context per run).
// Usage: node scripts/measure-fcp.mjs <base-url>
import { chromium } from '@playwright/test';

const base = process.argv[2];
if (!base) {
  console.error('usage: node scripts/measure-fcp.mjs <base-url>');
  process.exit(2);
}

const browser = await chromium.launch();
const runs = [];
for (let i = 0; i < 3; i++) {
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await context.newPage();
  await page.goto(`${base}/`, { waitUntil: 'load' });
  await page.waitForSelector('[data-testid="login-email"]', { timeout: 20000 });
  await page.waitForTimeout(1500);
  const m = await page.evaluate(() => {
    const nav = performance.getEntriesByType('navigation')[0];
    const fcp = performance.getEntriesByName('first-contentful-paint')[0];
    const resources = performance.getEntriesByType('resource');
    return {
      fcpMs: fcp ? Math.round(fcp.startTime) : null,
      domContentLoadedMs: nav ? Math.round(nav.domContentLoadedEventEnd) : null,
      loadMs: nav ? Math.round(nav.loadEventEnd) : null,
      jsTransferBytes: resources
        .filter((r) => r.name.endsWith('.js'))
        .reduce((sum, r) => sum + (r.transferSize || 0), 0),
      jsResourceCount: resources.filter((r) => r.name.endsWith('.js')).length,
    };
  });
  runs.push(m);
  await context.close();
}
await browser.close();

const median = (key) => {
  const values = runs.map((r) => r[key]).filter((v) => typeof v === 'number').sort((a, b) => a - b);
  return values.length ? values[Math.floor(values.length / 2)] : null;
};
console.log(JSON.stringify({
  base,
  runs,
  median: {
    fcpMs: median('fcpMs'),
    domContentLoadedMs: median('domContentLoadedMs'),
    loadMs: median('loadMs'),
    jsTransferBytes: median('jsTransferBytes'),
    jsResourceCount: median('jsResourceCount'),
  },
}, null, 2));
