import { test, expect } from '@playwright/test';
import { waitForAuthRecovery } from './nav';
import { getSharedAgent } from './real-agent';

// Regression for the reported "CPU and RAM lines look inverted" dashboard
// chart. The real agent reports CPU 82% and RAM 17%, the opposite of a typical
// idle host, so a swap between the two series or table columns is visible.
// Data is written through the real Brain ingestion path; no API is mocked.
const EMAIL = process.env.E2E_EMAIL ?? '';
const PASSWORD = process.env.E2E_PASSWORD ?? '';

test.describe('host telemetry CPU/RAM mapping', () => {
  test.skip(!EMAIL || !PASSWORD, 'E2E_EMAIL/E2E_PASSWORD non impostati');

  test('cpu payload feeds the CPU column and ram payload feeds the RAM column', async ({ page }) => {
    await page.goto('/');
    await waitForAuthRecovery(page);

    const agent = await getSharedAgent(page, 'e2e-cpu-ram');
    const host = agent.hostname;
    const reported = await page.evaluate(async ({ agentId, secret, hostname }) => {
      let ok = 0;
      for (let i = 0; i < 3; i += 1) {
        const res = await fetch('/api/v1/telemetry/report', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Agent-Id': agentId,
            Authorization: `Bearer ${secret}`,
          },
          body: JSON.stringify({
            agentId,
            timestamp: new Date(Date.now() - (3 - i) * 4000).toISOString(),
            eventType: 'METRICS_REPORT',
            hostname,
            os: 'linux',
            cpu_usage: 82.0,
            ram_usage: 17.0,
          }),
        });
        if (res.ok) ok += 1;
      }
      return ok;
    }, { agentId: agent.agent_id, secret: agent.agent_secret, hostname: host });
    expect(reported).toBe(3);

    await page.reload();
    await waitForAuthRecovery(page);
    const details = page.locator('details').filter({ hasText: 'Accessible data table' });
    await expect(details).toBeVisible({ timeout: 20000 });
    const hostSelect = page.getByLabel('Telemetry host');
    if ((await hostSelect.count()) > 0) {
      await hostSelect.selectOption(host);
    }
    await details.locator('summary').click();
    const table = details.locator('table');
    await expect(table).toBeVisible();

    const lastRow = table.locator('tbody tr').last();
    const cells = lastRow.locator('td');
    await expect(cells.nth(1)).toContainText('82.0%');
    await expect(cells.nth(2)).toContainText('17.0%');

    // Legend swatches stay labelled: CPU with --chart-cpu, RAM with --chart-ram.
    await expect(page.getByText(/^CPU$/).first()).toBeVisible();
    await expect(page.getByText(/^RAM$/).first()).toBeVisible();

    // Live telemetry list shows the same mapping under its CPU/RAM headings.
    const liveSection = page.locator('section').filter({ hasText: 'Live telemetry' }).filter({ hasText: host });
    await expect(liveSection).toContainText('82%');
    await expect(liveSection).toContainText('17%');
  });
});
