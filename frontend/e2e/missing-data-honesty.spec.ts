import { test, expect, type Page } from '@playwright/test';
import { openPage, waitForAuthRecovery } from './nav';

// Honesty checks against the real backend (no product API is mocked):
// - dashboard posture is derived from the real alert counts, and a missing
//   counter never silently becomes zero or a reassuring posture;
// - a registered log source that never received events is reported as
//   `no_data` with "No event timestamp"/"lag —", not as a healthy source;
// - Kraken cockpit stat cards match the real overview payload (or "—" when a
//   stat is missing) and an alert without severity is shown as unknown.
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

  test('dashboard posture follows real alert counters without inventing values', async ({ page }) => {
    await page.addInitScript(() => {
      localStorage.setItem('aegis-store', JSON.stringify({
        state: { settings: { autoRefresh: false, notifications: false, soundAlerts: false }, shortcuts: {}, sidebarCollapsed: false },
        version: 1,
      }));
    });
    await login(page);
    await expect(page.getByText('Current posture', { exact: true })).toBeVisible({ timeout: 20000 });

    const stats = await page.evaluate(async () => {
      const res = await fetch('/api/v1/telemetry/stats');
      if (!res.ok) throw new Error(`stats failed: ${res.status}`);
      return res.json();
    });
    const keys = [
      ['current_critical_alerts', 'critical alerts'],
      ['current_high_alerts', 'high alerts'],
      ['current_medium_alerts', 'medium alerts'],
      ['unresolved_alerts', 'unresolved alerts'],
    ] as const;
    const missing = keys.filter(([key]) => stats[key] == null).map(([, label]) => label);
    let expected: string;
    if (missing.length === keys.length) {
      expected = 'Not available';
    } else if ((stats.current_critical_alerts ?? 0) > 0) {
      expected = 'Critical';
    } else if (missing.length > 0) {
      expected = 'Partial data';
    } else if ((stats.current_high_alerts ?? 0) > 2 || (stats.unresolved_alerts ?? 0) > 20) {
      expected = 'Warning';
    } else if ((stats.current_high_alerts ?? 0) > 0 || (stats.current_medium_alerts ?? 0) > 5 || (stats.unresolved_alerts ?? 0) > 5) {
      expected = 'Elevated';
    } else if ((stats.unresolved_alerts ?? 0) > 0) {
      expected = 'Guarded';
    } else {
      expected = 'Normal';
    }

    const posture = page.locator('section').filter({ hasText: 'Current posture' }).first();
    await expect(posture).toContainText(expected);
    if (expected === 'Not available') {
      await expect(posture).toContainText('Alert counts have not arrived yet');
    }
    if (missing.length > 0) {
      await expect(posture).not.toHaveText(/^Normal$/);
    }
    // Missing counters are rendered as an em dash, never as a fabricated zero.
    const statsPanel = page.getByTestId('dashboard-stats');
    if (stats.unresolved_alerts == null) await expect(statsPanel).toContainText('—');
  });

  test('ingest health reports a source with no events as no_data and no timestamp', async ({ page }) => {
    await login(page);
    const sourceName = 'e2e-missing-data-source';
    const created = await page.evaluate(async (name) => {
      const res = await fetch('/api/v1/ingest/sources', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name, parser: 'auto', source_type: 'syslog', description: 'E2E missing-data honesty source' }),
      });
      return res.status;
    }, sourceName);
    expect([200, 201]).toContain(created);

    const health = await page.evaluate(async (name) => {
      const res = await fetch('/api/v1/soc/ingest-health');
      if (!res.ok) throw new Error(`ingest health failed: ${res.status}`);
      const body = await res.json();
      const item = (body.sources ?? body.items ?? []).find((row: { name: string }) => row.name === name);
      return { topLevelKeys: Object.keys(body), item };
    }, sourceName);
    expect(health.item, `ingest health keys: ${health.topLevelKeys.join(',')}`).toBeTruthy();
    expect(health.item.state).toBe('no_data');
    expect(health.item.last_event_at).toBeNull();

    await openPage(page, 'logsources');
    const panel = page.getByTestId('ingest-health-panel');
    await expect(panel).toBeVisible({ timeout: 20000 });
    await expect(panel.getByTestId(`ingest-state-${sourceName}`)).toHaveText('no data');
    const row = panel.locator('tr').filter({ hasText: sourceName });
    await expect(row).toContainText('No event timestamp');
    await expect(row).toContainText('lag —');
  });

  test('kraken cockpit stats match the real overview and missing severity is unknown', async ({ page }) => {
    await login(page);
    await openPage(page, 'kraken');
    await expect(page.getByRole('heading', { name: 'Kraken Deception' })).toBeVisible({ timeout: 20000 });

    const overview = await page.evaluate(async () => {
      const res = await fetch('/api/v1/deception/overview?hours=24');
      if (!res.ok) throw new Error(`overview failed: ${res.status}`);
      return res.json();
    });
    const stats = overview.stats ?? {};
    const cards: Array<[string, string]> = [
      ['Events 24h', stats.events == null ? '—' : String(stats.events)],
      ['Source IPs', stats.unique_source_ips == null ? '—' : String(stats.unique_source_ips)],
      ['Deception alerts', stats.deception_alerts == null ? '—' : String(stats.deception_alerts)],
      ['Open alerts', stats.open_deception_alerts == null ? '—' : String(stats.open_deception_alerts)],
      ['Incidents', stats.incidents == null ? '—' : String(stats.incidents)],
    ];
    for (const [label, value] of cards) {
      const card = page.locator('.card').filter({ hasText: label }).first();
      await expect(card).toContainText(value);
    }
    const alerts: Array<{ severity?: string | null }> = Array.isArray(overview.alerts) ? overview.alerts : [];
    const missingSeverity = alerts.filter(alert => !alert.severity);
    if (missingSeverity.length > 0) {
      const linked = page.locator('.card').filter({ hasText: 'Linked alerts' }).first();
      await expect(linked.getByText('unknown', { exact: true }).first()).toBeVisible();
    }
    // Severity is never fabricated from missing data.
    if (!alerts.some(alert => alert.severity === 'INFO')) {
      await expect(page.getByText('INFO', { exact: true })).toHaveCount(0);
    }
  });
});
