// Real outage/recovery E2E check (UI-E2) for the isolated test stack.
// It stops ONLY the container named by E2E_OUTAGE_CONTAINER (default refuses
// to run unless E2E_OUTAGE_ALLOW_STOP=1) and always starts it again in finally.
// Run from frontend/ with E2E_BASE_URL and the isolated env loaded.
import { chromium } from 'playwright';
import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';

const baseUrl = process.env.E2E_BASE_URL;
const container = process.env.E2E_OUTAGE_CONTAINER || '';
const email = process.env.E2E_EMAIL;
const password = process.env.E2E_PASSWORD;
if (!baseUrl) throw new Error('E2E_BASE_URL required');
if (process.env.E2E_OUTAGE_ALLOW_STOP !== '1') throw new Error('Set E2E_OUTAGE_ALLOW_STOP=1 for the isolated outage drill');
if (container !== 'aegisfe-e2e-brain' && container !== 'aegisfe-e2e-brain-1') {
  throw new Error('Refusing to stop a container outside the isolated aegisfe-e2e stack');
}

function docker(...args) {
  return execFileSync('docker', args, { encoding: 'utf8' }).trim();
}

const browser = await chromium.launch();
let stopped = false;
let failure = null;
try {
  const context = await browser.newContext({
    baseURL: baseUrl,
    storageState: existsSync('e2e/.auth/state.json') ? 'e2e/.auth/state.json' : undefined,
  });
  const page = await context.newPage();
  const pageErrors = [];
  const responses = [];
  const watchErrors = (target) => target.on('pageerror', (err) => pageErrors.push(String(err)));
  watchErrors(page);
  page.on('response', (res) => {
    if (res.url().includes('/api/')) responses.push(`${res.status()} ${new URL(res.url()).pathname}`);
  });

  await page.goto(`${baseUrl}/#alerts`);
  if (await page.getByTestId('login-email').isVisible().catch(() => false)) {
    await page.getByTestId('login-email').fill(email || '');
    await page.getByTestId('login-password').fill(password || '');
    await page.locator('form').getByRole('button', { name: 'Sign In' }).click();
  }
  await page.locator('[aria-controls^="alert-detail-"]').first().waitFor({ state: 'visible', timeout: 15000 });

  // Second tab stays on Settings so the Telegram outage/retry path is real too.
  const settingsPage = await context.newPage();
  watchErrors(settingsPage);
  await settingsPage.goto(`${baseUrl}/#settings`);
  await settingsPage.getByTestId('settings-nav').getByRole('tab', { name: 'Notifications' }).click();
  await settingsPage.getByTestId('telegram-token-status').waitFor({ state: 'visible', timeout: 15000 });

  docker('stop', container);
  stopped = true;
  const directStatus = await page.evaluate(async () => {
    try {
      const r = await fetch('/api/v1/telemetry/alerts?limit=1');
      return r.status;
    } catch (e) {
      return `ERR:${String(e)}`;
    }
  });
  console.error('direct fetch during outage:', directStatus);
  await page.getByRole('button', { name: 'Refresh alerts' }).click();
  try {
    await page.getByTestId('state-error').or(page.getByTestId('state-stale')).first()
      .waitFor({ state: 'visible', timeout: 25000 });
  } catch (err) {
    console.error('responses during outage:', responses.join(', '));
    console.error('main text during outage:', (await page.locator('main').innerText()).slice(0, 800));
    throw err;
  }
  // With last known alerts on screen the page must mark the data as stale and
  // keep it visible; a cold page shows the full error state instead.
  const stale = page.getByTestId('state-stale');
  if ((await stale.count()) > 0) {
    const staleText = await stale.innerText();
    if (!/Showing last known data/i.test(staleText) || !/refresh failed/i.test(staleText) || !/Retry/i.test(staleText)) {
      throw new Error(`unexpected stale state text: ${staleText}`);
    }
    await page.locator('[aria-controls^="alert-detail-"]').first().waitFor({ state: 'visible', timeout: 5000 });
  } else {
    const errorText = await page.getByTestId('state-error').innerText();
    if (!/could not be loaded/i.test(errorText) || !/Retry/i.test(errorText)) {
      throw new Error(`unexpected error state text: ${errorText}`);
    }
  }

  // Telegram settings must show an error + Retry during the same outage.
  await settingsPage.evaluate(() => { window.location.hash = '#dashboard'; });
  await settingsPage.evaluate(() => { window.location.hash = '#settings'; });
  await settingsPage.getByTestId('settings-nav').getByRole('tab', { name: 'Notifications' }).click();
  await settingsPage.getByTestId('telegram-load-error').waitFor({ state: 'visible', timeout: 25000 });
  const telegramError = await settingsPage.getByTestId('telegram-load-error').innerText();
  if (!/Telegram configuration could not be loaded/i.test(telegramError)) {
    throw new Error(`unexpected Telegram error text: ${telegramError}`);
  }

  // A fresh page while Brain is down must show a retryable session error,
  // not silently fall back to the login form or call remember-me.
  const probeContext = await browser.newContext({
    baseURL: baseUrl,
    storageState: existsSync('e2e/.auth/state.json') ? 'e2e/.auth/state.json' : undefined,
  });
  const probePage = await probeContext.newPage();
  watchErrors(probePage);
  await probePage.goto(`${baseUrl}/`);
  await probePage.getByTestId('session-probe-error').waitFor({ state: 'visible', timeout: 15000 });
  const probeText = await probePage.getByTestId('session-probe-error').innerText();
  if (!/Session could not be verified/i.test(probeText) || !/Retry session check/i.test(probeText)) {
    throw new Error(`unexpected session error text: ${probeText}`);
  }
  if (await probePage.getByTestId('login-email').count()) {
    throw new Error('login form was shown for a transient session-check failure');
  }

  docker('start', container);
  stopped = false;
  for (let i = 0; i < 40; i += 1) {
    try {
      if (docker('inspect', '-f', '{{.State.Health.Status}}', container) === 'healthy') break;
    } catch { /* keep waiting */ }
    await new Promise((r) => setTimeout(r, 1000));
  }
  if ((await page.getByTestId('state-stale').count()) > 0) {
    await page.getByTestId('state-stale').getByRole('button', { name: 'Retry' }).click();
  } else {
    await page.getByTestId('state-error').getByRole('button', { name: 'Retry' }).click();
  }
  await page.locator('[aria-controls^="alert-detail-"]').first().waitFor({ state: 'visible', timeout: 15000 });
  await page.getByTestId('state-stale').waitFor({ state: 'hidden', timeout: 15000 });
  await settingsPage.getByTestId('telegram-retry').click();
  await settingsPage.getByTestId('telegram-token-status').waitFor({ state: 'visible', timeout: 15000 });
  // The probe page may already have recovered by its automatic backoff retry.
  // If it is still showing the error, the manual Retry must also work.
  if (await probePage.getByRole('button', { name: 'Retry session check' }).isVisible().catch(() => false)) {
    await probePage.getByRole('button', { name: 'Retry session check' }).click();
  }
  await probePage.locator('#nav-dashboard').waitFor({ state: 'visible', timeout: 25000 });
  if (pageErrors.length) throw new Error(`page errors: ${pageErrors.join(' | ')}`);
  console.log('OUTAGE_E2E_PASS: Alerts stale/Retry, Telegram and /auth/me session check show retryable errors during a real 502 outage and recover after Brain restart (manual or automatic retry)');
  await probeContext.close();
  await context.close();
} catch (err) {
  failure = err;
} finally {
  if (stopped) {
    try { docker('start', container); } catch { /* report below */ }
  }
  await browser.close();
}
if (failure) {
  console.error('OUTAGE_E2E_FAIL:', failure.message || failure);
  process.exit(1);
}
