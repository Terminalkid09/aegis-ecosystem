// Record a clean live walkthrough + light-theme and mobile screenshots.
// Run from frontend/ with E2E_EMAIL and E2E_PASSWORD set (no secrets printed):
//   E2E_BASE_URL=http://localhost:13000 node scripts/capture-demo-walkthrough.mjs
import { chromium } from 'playwright';
import { copyFileSync, mkdirSync, rmSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const demoDir = join(here, '..', '..', 'docs', 'assets', 'demo');
const videoTmp = join(demoDir, '.video-tmp');
const baseUrl = process.env.E2E_BASE_URL || 'http://localhost:13000';
const email = process.env.E2E_EMAIL;
const password = process.env.E2E_PASSWORD;
if (!email || !password) throw new Error('E2E_EMAIL and E2E_PASSWORD are required');
mkdirSync(demoDir, { recursive: true });
rmSync(videoTmp, { recursive: true, force: true });
mkdirSync(videoTmp, { recursive: true });

const browser = await chromium.launch();
const errors = [];
async function waitHealthy(p) {
  await p.waitForFunction(
    () => /database:healthy/.test(document.querySelector('main')?.innerText || ''),
    null,
    { timeout: 12000 },
  ).catch(() => {});
  await p.waitForTimeout(400);
}
let failure = null;
try {
  const context = await browser.newContext({
    ignoreHTTPSErrors: true,
    viewport: { width: 1440, height: 900 },
    recordVideo: { dir: videoTmp, size: { width: 1440, height: 900 } },
  });
  const page = await context.newPage();
  page.on('pageerror', (err) => errors.push(String(err)));
  await page.goto(`${baseUrl}/`, { waitUntil: 'domcontentloaded' });
  await page.getByTestId('login-email').fill(email);
  await page.getByTestId('login-password').fill(password);
  await page.locator('form').getByRole('button', { name: 'Sign In' }).click();
  await page.locator('#nav-dashboard').waitFor({ state: 'visible', timeout: 20000 });
  await waitHealthy(page);
  await page.locator('#nav-sentinel').click();
  await page.waitForTimeout(1600);
  await page.locator('#nav-coverage').click();
  await page.waitForTimeout(1600);
  await page.locator('#nav-firewall').click();
  await page.waitForTimeout(1200);
  await page.locator('#nav-dns').click();
  await page.waitForTimeout(1200);
  await page.locator('#nav-kraken').click();
  await page.waitForTimeout(1200);

  // Kraken opens in a popup through SSO. Capture its URL, close it after the
  // session cookie is set, then continue in the recorded page so the video
  // includes the native multi-host lab start/stop.
  const popupPromise = context.waitForEvent('page', { timeout: 20000 });
  await page.getByTestId('open-kraken').click();
  const krakenPopup = await popupPromise;
  await krakenPopup.waitForLoadState('domcontentloaded');
  await krakenPopup.waitForLoadState('networkidle');
  const krakenOrigin = new URL(krakenPopup.url()).origin;
  await krakenPopup.close();
  await page.goto(`${krakenOrigin}/kraken/`, { waitUntil: 'domcontentloaded' });
  await page.locator('#native-lab-panel').waitFor({ state: 'visible', timeout: 20000 });
  await page.locator('#lab-template').selectOption('redteam-range');
  await page.locator('#lab-start').click();
  await page.waitForFunction(() => /Lab active/i.test(document.querySelector('#lab-status')?.textContent || ''), null, { timeout: 15000 });
  await page.waitForTimeout(1400);
  await page.screenshot({ path: join(demoDir, '19-kraken-native-lab.png'), fullPage: false });
  await page.locator('#lab-stop').click();
  await page.waitForFunction(() => /Lab off/i.test(document.querySelector('#lab-status')?.textContent || ''), null, { timeout: 15000 });
  await page.waitForTimeout(700);
  await page.goto(`${baseUrl}/`, { waitUntil: 'domcontentloaded' });
  await page.locator('#nav-dashboard').waitFor({ state: 'visible', timeout: 20000 });
  await page.waitForTimeout(900);

  const video = page.video();
  await page.close();
  const rawVideo = await video.path();
  const demoVideo = join(demoDir, 'aegis-5.0-demo.webm');
  copyFileSync(rawVideo, demoVideo);
  console.log(`video=${demoVideo}`);

  // Light theme screenshots using the same authenticated context.
  const lightPage = await context.newPage();
  await lightPage.goto(`${baseUrl}/`, { waitUntil: 'domcontentloaded' });
  await lightPage.locator('#nav-dashboard').waitFor({ state: 'visible', timeout: 20000 });
  await waitHealthy(lightPage);
  await lightPage.getByRole('button', { name: 'Switch to light theme' }).click();
  await lightPage.waitForTimeout(900);
  await lightPage.screenshot({ path: join(demoDir, '20-light-dashboard.png'), fullPage: false });
  await lightPage.locator('#nav-sentinel').click();
  await lightPage.waitForTimeout(1200);
  await lightPage.screenshot({ path: join(demoDir, '20b-light-sentinelx.png'), fullPage: false });
  console.log('light_theme=ok');
  const state = await context.storageState();

  // Mobile 390x844 smoke and screenshot.
  const mobile = await browser.newContext({
    ignoreHTTPSErrors: true,
    viewport: { width: 390, height: 844 },
    storageState: state,
  });
  const mobilePage = await mobile.newPage();
  mobilePage.on('pageerror', (err) => errors.push(`mobile: ${err}`));
  await mobilePage.goto(`${baseUrl}/`, { waitUntil: 'domcontentloaded' });
  await mobilePage.locator('#nav-dashboard').waitFor({ state: 'visible', timeout: 20000 });
  await waitHealthy(mobilePage);
  const overflow = await mobilePage.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    innerWidth: window.innerWidth,
  }));
  await mobilePage.screenshot({ path: join(demoDir, '21-mobile-dashboard.png'), fullPage: false });
  await mobilePage.getByRole('button', { name: 'Open navigation' }).click();
  await mobilePage.waitForTimeout(300);
  await mobilePage.screenshot({ path: join(demoDir, '21b-mobile-nav.png'), fullPage: false });
  await mobilePage.locator('#nav-sentinel').click();
  await mobilePage.waitForTimeout(900);
  const mobileState = await mobilePage.evaluate(() => {
    const rect = document.querySelector('#app-sidebar')?.getBoundingClientRect();
    return {
      sidebarRight: rect ? Math.round(rect.right) : null,
      sentinelHeading: !!Array.from(document.querySelectorAll('h1,h2')).find((el) => /SentinelX/i.test(el.textContent || '')),
    };
  });
  await mobilePage.screenshot({ path: join(demoDir, '21c-mobile-sentinelx.png'), fullPage: false });
  console.log(`mobile=${JSON.stringify({ ...overflow, ...mobileState })}`);
  await mobile.close();
  await context.close();
  console.log(`page_errors=${errors.length}`);
  if (errors.length) console.log(errors.join('\n'));
  if (overflow.scrollWidth > overflow.innerWidth + 1) process.exitCode = 1;
  if ((mobileState.sidebarRight ?? 99) > 1) process.exitCode = 1;
  if (!mobileState.sentinelHeading) process.exitCode = 1;
  if (errors.length) process.exitCode = 1;
} catch (err) {
  failure = err;
  console.error(`capture failed: ${err?.stack || err}`);
  process.exitCode = 1;
} finally {
  await browser.close();
  try {
    rmSync(videoTmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 150 });
  } catch {
    // Windows may keep the last video handle open briefly; the folder is ignored.
  }
  if (failure) console.error('capture_result=failed');
}
