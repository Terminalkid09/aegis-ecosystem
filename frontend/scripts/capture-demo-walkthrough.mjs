// Record a clean live walkthrough + filter screenshots, light theme and mobile.
// Run from frontend/ with E2E_EMAIL and E2E_PASSWORD set (no secrets printed):
//   E2E_BASE_URL=http://localhost:13000 E2E_EMAIL=... E2E_PASSWORD=... \
//     node scripts/capture-demo-walkthrough.mjs
// For a local session where only a short-lived JWT cookie is available, set
// E2E_TOKEN_FILE to a file containing that cookie value instead of credentials.
import { chromium } from 'playwright';
import { copyFileSync, mkdirSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const demoDir = join(here, '..', '..', 'docs', 'assets', 'demo');
const videoTmp = join(demoDir, '.video-tmp');
const baseUrl = process.env.E2E_BASE_URL || 'http://localhost:13000';
const email = process.env.E2E_EMAIL;
const password = process.env.E2E_PASSWORD;
const tokenFile = process.env.E2E_TOKEN_FILE;
if ((!email || !password) && !tokenFile) {
  throw new Error('E2E_EMAIL and E2E_PASSWORD are required (or E2E_TOKEN_FILE for a local session)');
}
if (tokenFile && !existsSync(tokenFile)) throw new Error(`E2E_TOKEN_FILE not found: ${tokenFile}`);
mkdirSync(demoDir, { recursive: true });
rmSync(videoTmp, { recursive: true, force: true });
mkdirSync(videoTmp, { recursive: true });

const PAUSE = Number(process.env.E2E_DEMO_PAUSE_MS || 1200);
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
async function openPage(page, area, id) {
  const nav = page.locator(`#nav-${id}`);
  await page.locator(`#nav-dashboard`).waitFor({ state: 'visible', timeout: 20000 });
  if (!(await nav.isVisible().catch(() => false))) {
    const areaBtn = page.locator(`#area-${area}`);
    if (await areaBtn.isVisible().catch(() => false)) await areaBtn.click();
  }
  await page.locator(`#nav-${id}`).click();
  await page.waitForLoadState('networkidle', { timeout: 5000 }).catch(() => {});
  await page.waitForTimeout(PAUSE);
}
async function shot(page, name) {
  await page.screenshot({ path: join(demoDir, name), fullPage: false });
  console.log(`shot=${name}`);
}

let failure = null;
try {
  const context = await browser.newContext({
    ignoreHTTPSErrors: true,
    viewport: { width: 1440, height: 900 },
    recordVideo: { dir: videoTmp, size: { width: 1440, height: 900 } },
  });
  if (tokenFile) {
    const token = readFileSync(tokenFile, 'utf-8').trim();
    await context.addCookies([{ name: 'aegis_token', value: token, domain: '127.0.0.1', path: '/' }]);
  }
  const page = await context.newPage();
  page.on('pageerror', (err) => errors.push(String(err)));
  await page.goto(`${baseUrl}/`, { waitUntil: 'domcontentloaded' });
  if (!tokenFile) {
    await page.getByTestId('login-email').fill(email);
    await page.getByTestId('login-password').fill(password);
    await page.locator('form').getByRole('button', { name: 'Sign In' }).click();
  }
  await page.locator('#nav-dashboard').waitFor({ state: 'visible', timeout: 20000 });
  await waitHealthy(page);

  // Core Aegis tour.
  await openPage(page, 'investigate', 'sentinel');
  await page.waitForTimeout(500);
  await openPage(page, 'investigate', 'coverage');
  await openPage(page, 'fleet', 'firewall');
  await openPage(page, 'fleet', 'dns');

  // Log Search: show all server-side filterable fields.
  await openPage(page, 'investigate', 'search');
  await page.getByRole('heading', { name: /Log Search/ }).waitFor({ state: 'visible', timeout: 15000 });
  await page.waitForTimeout(700);
  const timeWindow = page.getByLabel('Search time window');
  if (await timeWindow.isVisible().catch(() => false)) {
    await timeWindow.selectOption('720').catch(() => {});
    await page.waitForTimeout(700);
  }
  const showAll = page.getByRole('button', { name: /Show all \d+ fields/ });
  if (await showAll.isVisible().catch(() => false)) await showAll.click();
  await page.waitForTimeout(600);
  await shot(page, '22-log-search-filters.png');

  // Packet Capture: filter bar and interface/preset controls (no mutation).
  await openPage(page, 'fleet', 'capture');
  await page.getByRole('heading', { name: /Packet Capture/ }).waitFor({ state: 'visible', timeout: 15000 });
  await page.waitForTimeout(700);
  const stateFilter = page.getByTestId('capture-filter-state');
  if (await stateFilter.isVisible().catch(() => false)) {
    await stateFilter.selectOption('completed').catch(() => {});
    await page.waitForTimeout(400);
  }
  await shot(page, '23-packet-capture-filters.png');

  // Syslog: severity filter.
  await openPage(page, 'system', 'syslog');
  await page.getByRole('heading', { name: /Syslog Events/ }).waitFor({ state: 'visible', timeout: 15000 });
  await page.waitForTimeout(700);
  const syslogSeverity = page.getByTestId('syslog-severity');
  if (await syslogSeverity.isVisible().catch(() => false)) {
    await syslogSeverity.selectOption('2').catch(() => {});
    await page.waitForTimeout(500);
  }
  await shot(page, '24-syslog-filters.png');

  // Log Sources: type filter.
  await openPage(page, 'system', 'logsources');
  await page.getByRole('heading', { name: /Log Sources/ }).waitFor({ state: 'visible', timeout: 15000 });
  await page.waitForTimeout(700);
  const sourceType = page.getByTestId('logsource-filter-type');
  if (await sourceType.isVisible().catch(() => false)) {
    await sourceType.selectOption('syslog').catch(() => {});
    await page.waitForTimeout(500);
  }
  await shot(page, '25-log-sources-filters.png');

  // Kraken through the real SSO popup. The native multi-host lab is retired.
  await openPage(page, 'triage', 'kraken');
  await page.waitForTimeout(500);
  const popupPromise = context.waitForEvent('page', { timeout: 20000 });
  await page.getByTestId('open-kraken').click();
  const krakenPopup = await popupPromise;
  await krakenPopup.waitForLoadState('domcontentloaded');
  await krakenPopup.waitForLoadState('networkidle').catch(() => {});
  const krakenOrigin = new URL(krakenPopup.url()).origin;
  await krakenPopup.close();
  await page.goto(`${krakenOrigin}/kraken/`, { waitUntil: 'domcontentloaded' });
  await page.waitForLoadState('networkidle', { timeout: 8000 }).catch(() => {});
  await page.locator('#activation-panel').waitFor({ state: 'visible', timeout: 20000 });
  await page.waitForFunction(() => !/Loading/i.test(document.querySelector('#activation-status')?.textContent || ''), null, { timeout: 15000 }).catch(() => {});
  await page.waitForTimeout(PAUSE);
  await shot(page, '19-kraken-dashboard.png');
  await page.screenshot({ path: join(demoDir, '19-kraken-deception.png'), fullPage: false });
  await page.goto(`${krakenOrigin}/kraken/events`, { waitUntil: 'domcontentloaded' });
  await page.waitForFunction(
    () => !/Loading/i.test(document.querySelector('#events-tbody')?.innerText || ''),
    null,
    { timeout: 15000 },
  ).catch(() => {});
  await page.waitForTimeout(500);
  const pageSize = page.locator('#filter-page-size');
  if (await pageSize.isVisible().catch(() => false)) {
    await pageSize.selectOption('100').catch(() => {});
    await page.waitForTimeout(500);
  }
  await shot(page, '19b-kraken-events.png');
  await page.goto(`${krakenOrigin}/kraken/analysis`, { waitUntil: 'domcontentloaded' });
  await page.locator('#analysis-managed-vm').waitFor({ state: 'visible', timeout: 15000 });
  await page.waitForFunction(
    () => !/Loading analysis jobs/i.test(document.querySelector('#analysis-body')?.innerText || ''),
    null,
    { timeout: 15000 },
  ).catch(() => {});
  await page.waitForTimeout(500);
  await shot(page, '19c-kraken-analysis.png');
  await page.waitForTimeout(300);
  await page.screenshot({ path: join(demoDir, '19b-kraken-analysis.png'), fullPage: false });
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
  await shot(lightPage, '20-light-dashboard.png');
  await openPage(lightPage, 'investigate', 'sentinel');
  await shot(lightPage, '20b-light-sentinelx.png');
  await openPage(lightPage, 'investigate', 'search');
  await lightPage.getByRole('heading', { name: /Log Search/ }).waitFor({ state: 'visible', timeout: 15000 });
  await lightPage.waitForTimeout(500);
  const lightWindow = lightPage.getByLabel('Search time window');
  if (await lightWindow.isVisible().catch(() => false)) {
    await lightWindow.selectOption('720').catch(() => {});
    await lightPage.waitForTimeout(700);
  }
  await shot(lightPage, '20c-light-log-search.png');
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
  await shot(mobilePage, '21-mobile-dashboard.png');
  await mobilePage.getByRole('button', { name: 'Open navigation' }).click();
  await mobilePage.waitForTimeout(300);
  await shot(mobilePage, '21b-mobile-nav.png');
  const mobileSentinel = mobilePage.locator('#nav-sentinel');
  if (!(await mobileSentinel.isVisible().catch(() => false))) {
    const mobileArea = mobilePage.locator('#area-investigate');
    if (await mobileArea.isVisible().catch(() => false)) await mobileArea.click();
  }
  await mobileSentinel.click();
  await mobilePage.waitForTimeout(900);
  const mobileState = await mobilePage.evaluate(() => {
    const rect = document.querySelector('#app-sidebar')?.getBoundingClientRect();
    return {
      sidebarRight: rect ? Math.round(rect.right) : null,
      sentinelHeading: !!Array.from(document.querySelectorAll('h1,h2')).find((el) => /SentinelX/i.test(el.textContent || '')),
    };
  });
  await shot(mobilePage, '21c-mobile-sentinelx.png');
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
