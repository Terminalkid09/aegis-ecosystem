import { test, expect } from '@playwright/test';
import { openPage } from './nav';

// Live test against the real Aegis -> Kraken SSO stack. No route mocks.
// Run explicitly:
//   E2E_LIVE_KRAKEN_UI=1 E2E_BASE_URL=http://localhost:13000 E2E_NO_SERVER=1 \
//   npx playwright test e2e/live-kraken-pages.spec.ts --project=chromium

test.describe('live Kraken deception and analysis pages', () => {
  test.skip(process.env.E2E_LIVE_KRAKEN_UI !== '1', 'E2E_LIVE_KRAKEN_UI non impostato');

  test('admin opens Kraken deception and analysis without the retired native lab', async ({ page, context }) => {
    test.setTimeout(60000);
    const labRequests: string[] = [];
    page.on('request', (request) => {
      if (/\/api\/v1\/lab\//.test(request.url())) labRequests.push(request.url());
    });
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
    await expect(kraken.getByText('Dashboard', { exact: true }).first()).toBeVisible({ timeout: 20000 });
    await expect(kraken.locator('#activation-panel')).toBeVisible({ timeout: 20000 });
    await expect(kraken.locator('#native-lab-panel')).toHaveCount(0);
    await expect(kraken.locator('#lab-form')).toHaveCount(0);
    await expect(kraken.locator('#lab-start')).toHaveCount(0);
    await expect(kraken.getByText('Deception & analysis', { exact: true })).toBeVisible();

    await kraken.getByRole('link', { name: 'File Analysis' }).click();
    await expect(kraken).toHaveURL(/\/kraken\/analysis$/, { timeout: 20000 });
    await expect(kraken.getByRole('heading', { name: 'File Analysis' })).toBeVisible({ timeout: 20000 });
    await expect(kraken.locator('#engine-kraken-state')).toContainText('Available', { timeout: 15000 });
    const managedVm = kraken.locator('#analysis-managed-vm');
    await expect(managedVm).toContainText('Managed VM profiles are unavailable', { timeout: 15000 });
    await expect(managedVm).toContainText('not a VM sandbox');
    await expect(managedVm).not.toContainText('status is unknown');
    const detonationState = kraken.locator('#engine-detonation-state');
    await expect(detonationState).not.toContainText(/ready/i);
    await expect(kraken.locator('#analysis-submit')).toBeVisible();

    expect(labRequests).toEqual([]);
  });
});
