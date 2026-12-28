import { test, expect } from '@playwright/test';
import { openPage } from './nav';

// Live test against the real Aegis -> Kraken SSO stack. No route mocks.
// Run explicitly:
//   E2E_LIVE_KRAKEN_LAB=1 E2E_BASE_URL=http://localhost:13000 E2E_NO_SERVER=1 \
//   npx playwright test e2e/live-kraken-lab.spec.ts --project=chromium

test.describe('live Kraken native multi-host lab', () => {
  test.skip(process.env.E2E_LIVE_KRAKEN_LAB !== '1', 'E2E_LIVE_KRAKEN_LAB non impostato');

  test('admin starts and stops the redteam-range lab from the Kraken dashboard', async ({ page, context }) => {
    test.setTimeout(60000);
    await page.goto('/');
    await expect(page.locator('#nav-dashboard')).toBeVisible({ timeout: 20000 });
    await openPage(page, 'kraken');
    await expect(page.getByRole('heading', { name: 'Kraken Deception' })).toBeVisible({ timeout: 20000 });

    const ssoPromise = page.waitForResponse((r) => (
      r.url().endsWith('/api/v1/deception/token') && r.request().method() === 'POST'
    ));
    const [kraken, , ssoResponse] = await Promise.all([
      context.waitForEvent('page', { timeout: 20000 }),
      page.getByTestId('open-kraken').click(),
      ssoPromise,
    ]);
    expect((await ssoResponse).status()).toBe(200);
    await kraken.waitForLoadState('domcontentloaded');
    await expect(kraken).toHaveURL(/\/kraken\/$/, { timeout: 20000 });
    await expect(kraken.locator('#native-lab-panel')).toBeVisible({ timeout: 20000 });
    await expect(kraken.locator('#lab-template option[value="redteam-range"]')).toHaveCount(1, { timeout: 20000 });
    await expect(kraken.locator('#lab-status')).toContainText(/Lab off/i, { timeout: 20000 });
    await expect(kraken.locator('#lab-warning')).toContainText(/loopback aliases 127\.77\.0\.x/i);

    await kraken.locator('#lab-template').selectOption('redteam-range');
    const startResponse = kraken.waitForResponse((r) => (
      r.url().includes('/api/v1/lab/start') && r.request().method() === 'POST'
    ));
    await kraken.locator('#lab-start').click();
    expect((await startResponse).status()).toBe(200);

    try {
      await expect(kraken.locator('#lab-status')).toContainText('Lab active', { timeout: 15000 });
      await expect(kraken.locator('#lab-status')).toContainText('redteam-range');
      await expect(kraken.locator('#lab-listeners')).toContainText('target-a');
      await expect(kraken.locator('#lab-listeners')).toContainText('target-b');
      await expect(kraken.locator('#lab-listeners')).toContainText('127.77.0.1:2017');
      await expect(kraken.locator('#lab-listeners')).toContainText('127.77.0.2:2017');
      await expect(kraken.locator('#lab-listeners')).toContainText('OpenSSH_for_Windows_8.6');
      await expect(kraken.locator('#lab-stop')).toBeEnabled();
      // The running lab panel polls events; no manual refresh control exists.
      await kraken.waitForResponse((r) => (
        r.url().includes('/api/v1/lab/events') && r.request().method() === 'GET'
      ), { timeout: 10000 });
    } finally {
      if (await kraken.locator('#lab-stop').isEnabled()) {
        const stopResponse = kraken.waitForResponse((r) => (
          r.url().includes('/api/v1/lab/stop') && r.request().method() === 'POST'
        ));
        await kraken.locator('#lab-stop').click();
        expect((await stopResponse).status()).toBe(200);
      }
    }

    await expect(kraken.locator('#lab-status')).toContainText(/Lab off/i, { timeout: 15000 });
    await expect(kraken.locator('#lab-listeners')).toContainText(/No active listeners/i);
    await expect(kraken.locator('#lab-stop')).toBeDisabled();
    await expect(kraken.locator('#lab-start')).toBeEnabled();
  });
});
