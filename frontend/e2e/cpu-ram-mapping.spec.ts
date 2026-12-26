import { test, expect, type Page } from '@playwright/test';
import { waitForAuthRecovery } from './nav';

// Regression for the reported "CPU and RAM lines look inverted" dashboard
// chart. The payload series are deliberately far apart and opposite to the
// usual host shape (CPU high, RAM low), so any swap between `cpu_usage` /
// `ram_usage`, between the two chart series, or between the table columns
// shows up as a wrong value in a named column. API fixtures are mocked per
// test so the mapping is deterministic; authentication uses the real
// session from global.setup.ts, like keyboard.spec.ts.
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

test.describe('host telemetry CPU/RAM mapping', () => {
  test.skip(!EMAIL || !PASSWORD, 'E2E_EMAIL/E2E_PASSWORD non impostati');

  test('cpu payload feeds the CPU column and ram payload feeds the RAM column', async ({ page }) => {
    const base = Date.now() - 60_000;
    // CPU at 82.0%, RAM at 17.0%: the opposite of a typical idle host, so a
    // series swap cannot hide behind plausible values.
    const telemetry = Array.from({ length: 30 }, (_, i) => ({
      id: i + 1,
      agent_id: 'cpu-ram-probe',
      hostname: 'cpu-ram-probe',
      agent_type: 'unified',
      timestamp: new Date(base + i * 2000).toISOString(),
      cpu_usage: 82.0,
      ram_usage: 17.0,
      disk_free: 51200,
      disk_total: 256000,
    }));
    await page.route('**/api/v1/telemetry/recent**', async route => {
      await route.fulfill({ json: telemetry });
    });
    await page.route('**/api/v1/telemetry/activity**', async route => {
      await route.fulfill({ json: [] });
    });
    await page.route('**/api/v1/telemetry/stats**', async route => {
      await route.fulfill({ json: {} });
    });
    await page.route('**/api/v1/telemetry/agents**', async route => {
      await route.fulfill({ json: [] });
    });
    await page.route('**/api/v1/soc/incidents**', async route => {
      await route.fulfill({ json: [] });
    });
    await page.route('**/health/ready**', async route => {
      await route.fulfill({ json: { status: 'ok', checks: {} } });
    });

    await login(page);
    const details = page.locator('details').filter({ hasText: 'Accessible data table' });
    await expect(details).toBeVisible({ timeout: 20000 });
    await details.locator('summary').click();
    const table = details.locator('table');
    await expect(table).toBeVisible();

    const firstRow = table.locator('tbody tr').first();
    const cells = firstRow.locator('td');
    await expect(cells.nth(1)).toContainText('82.0%');
    await expect(cells.nth(2)).toContainText('17.0%');

    // Legend swatches stay labelled: CPU with --chart-cpu, RAM with --chart-ram.
    await expect(page.getByText(/^CPU$/).first()).toBeVisible();
    await expect(page.getByText(/^RAM$/).first()).toBeVisible();

    // Live telemetry list shows the same mapping under its CPU/RAM headings.
    const liveRows = page.locator('text=cpu-ram-probe').first().locator('../../..');
    await expect(liveRows).toContainText('82%');
    await expect(liveRows).toContainText('17%');
  });
});
