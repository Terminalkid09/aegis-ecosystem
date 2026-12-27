import { test, expect, type Page } from '@playwright/test';
import { openPage, waitForAuthRecovery } from './nav';

// Regression: when the API has not delivered counts yet, the dashboard must
// not claim a reassuring posture ("Normal") or zero counters, and the Kraken
// cockpit must not invent an "INFO" severity or zero stats. Missing data is
// shown as "Not available" / "—" / "unknown" instead.
// The two API responses are stubbed empty on purpose: a real stack always
// returns counts, so the missing-data state cannot be reproduced otherwise.
// Authentication still uses the real session from global.setup.ts.
const EMAIL = process.env.E2E_EMAIL ?? '';
const PASSWORD = process.env.E2E_PASSWORD ?? '';

async function login(page: Page) {
  await page.goto('/');
  await waitForAuthRecovery(page);
  const sidebar = page.locator('#nav-dashboard');
  if (await sidebar.isVisible().catch(() => false)) return;
  await page.getByTestId('login-email').fill(EMAIL);
  await page.getByTestId('login-password').fill(PASSWORD);
  await page.locator('form').getByRole('button', { name: 'Sign In' }).click();
  await expect(sidebar).toBeVisible({ timeout: 20000 });
}

test.describe('missing data honesty', () => {
  test.skip(!EMAIL || !PASSWORD, 'E2E_EMAIL/E2E_PASSWORD non impostati');

  test('dashboard shows Not available posture instead of Normal when alert counts are missing', async ({ page }) => {
    await login(page);
    // Keep the websocket live-stats feed off so only the stubbed REST response
    // feeds the posture counters; otherwise real counts mask the missing data.
    await page.addInitScript(() => {
      localStorage.setItem('aegis-store', JSON.stringify({
        state: { settings: { autoRefresh: false, notifications: false, soundAlerts: false }, shortcuts: {}, sidebarCollapsed: false },
        version: 1,
      }));
    });
    await page.route('**/api/v1/telemetry/stats', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: '{}' }),
    );
    await page.goto('/');
    const stats = page.getByTestId('dashboard-stats');
    await expect(stats).toContainText('—', { timeout: 20000 });
    await expect(page.getByText('Not available')).toBeVisible();
    await expect(page.getByText('Normal')).toHaveCount(0);
    await expect(stats).not.toContainText('Total alerts0');
  });

  test('kraken cockpit shows unknown severity and dashes instead of INFO and zeros', async ({ page }) => {
    await login(page);
    await page.route('**/api/v1/deception/overview*', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          stats: {},
          events: [],
          alerts: [{ id: 1, timestamp: new Date().toISOString(), description: 'probe', process_name: 'probe' }],
          incidents: [],
          sso_enabled: false,
        }),
      }),
    );
    await page.goto('/');
    await openPage(page, 'kraken');
    await expect(page.getByRole('heading', { name: 'Kraken Deception' })).toBeVisible({ timeout: 20000 });
    await expect(page.getByText('unknown', { exact: true })).toBeVisible();
    await expect(page.getByText('INFO', { exact: true })).toHaveCount(0);
    await expect(page.locator('.card').filter({ hasText: 'Events 24h' })).toContainText('—');
  });
});
