import { test, expect, type Page } from '@playwright/test';
import { openPage, waitForAuthRecovery } from './nav';
import { getSharedAgent } from './real-agent';
import { createFreshAlert } from './alert-case-remediation';

// U3/U6 keyboard acceptance on the real stack:
// - deep keyboard paths for product screens (fleet, alerts, rules, log
//   sources, dashboard, settings)
// - one keyboard-only navigation path for every screen kept by the U1 audit.
// Data is seeded through the real Brain APIs; no product API is mocked.
const EMAIL = process.env.E2E_EMAIL ?? '';
const PASSWORD = process.env.E2E_PASSWORD ?? '';

const KEPT_SCREENS: { id: string; label: string }[] = [
  { id: 'dashboard', label: 'Dashboard' },
  { id: 'alerts', label: 'Alerts' },
  { id: 'workbench', label: 'SOC Workbench' },
  { id: 'agents', label: 'Endpoints' },
  { id: 'incidents', label: 'Incidents' },
  { id: 'discovery', label: 'Discovery' },
  { id: 'deploy', label: 'Deploy' },
  { id: 'sentinel', label: 'SentinelX' },
  { id: 'ai', label: 'AI' },
  { id: 'playbooks', label: 'Playbooks' },
  { id: 'rules', label: 'Rules' },
  { id: 'audit', label: 'Audit' },
  { id: 'syslog', label: 'Syslog' },
  { id: 'logsources', label: 'Log Sources' },
  { id: 'search', label: 'Search' },
  { id: 'timeline', label: 'Timeline' },
  { id: 'coverage', label: 'ATT&CK Coverage' },
  { id: 'suppressions', label: 'Suppressions' },
  { id: 'firewall', label: 'Firewall' },
  { id: 'dns', label: 'DNS' },
  { id: 'kraken', label: 'Kraken' },
  { id: 'yara', label: 'YARA & FIM' },
  { id: 'settings', label: 'Settings' },
  { id: 'users', label: 'Users & Roles' },
];

async function login(page: Page) {
  await page.goto('/');
  await waitForAuthRecovery(page);
  const sidebar = page.locator('#nav-dashboard');
  const emailField = page.getByTestId('login-email');
  if (await sidebar.isVisible().catch(() => false)) return;
  await emailField.fill(EMAIL);
  await page.getByTestId('login-password').fill(PASSWORD);
  await page.locator('form').getByRole('button', { name: 'Sign In' }).click();
  await expect(sidebar).toBeVisible({ timeout: 20000 });
}

async function keyboardNavigate(page: Page, id: string) {
  await openPage(page, id, { keyboard: true, waitNetworkIdle: true });
}

test.describe('keyboard paths', () => {
  test.skip(!EMAIL || !PASSWORD, 'E2E_EMAIL/E2E_PASSWORD non impostati');

  test('dashboard: posture cards move with arrows and Enter opens Alerts', async ({ page }) => {
    await login(page);
    await keyboardNavigate(page, 'dashboard');
    await expect(page.getByRole('heading', { name: 'Security Dashboard' })).toBeVisible({ timeout: 15000 });
    const cards = page.getByTestId('dashboard-stats').getByRole('button');
    await expect(cards.first()).toBeVisible();
    await cards.first().focus();
    await page.keyboard.press('ArrowRight');
    await expect(cards.nth(1)).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page.locator('#nav-alerts')).toHaveAttribute('aria-current', 'page');
  });

  test('fleet: / search, Enter selects first action, Enter isolates a real agent', async ({ page }) => {
    await login(page);
    const agent = await getSharedAgent(page, 'e2e-keyboard-fleet');
    await keyboardNavigate(page, 'agents');
    await expect(page.getByRole('heading', { name: /Fleet/ })).toBeVisible({ timeout: 15000 });
    await expect(page.getByText(agent.hostname, { exact: true })).toBeVisible({ timeout: 15000 });

    await page.keyboard.press('/');
    await expect(page.getByLabel('Search fleet')).toBeFocused();
    await page.keyboard.type(agent.hostname);
    await page.keyboard.press('Enter');
    const isolate = page.getByRole('button', { name: `Isolate host ${agent.hostname}` });
    await expect(isolate).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page.getByText('Isolate queued.')).toBeVisible({ timeout: 15000 });

    // Cleanup through the real release endpoint so the test host stays usable.
    const released = await page.evaluate(async (id) => {
      const res = await fetch(`/api/v1/telemetry/agents/${encodeURIComponent(id)}/release`, { method: 'POST' });
      return res.status;
    }, agent.agent_id);
    expect([200, 202, 204]).toContain(released);
  });

  test('alerts: Enter reads real evidence and dedup, R resolves, U undoes', async ({ page }) => {
    await login(page);
    // A process name unique to this test avoids another parallel spec's
    // temporary auto-playbook (triggered on powershell.exe) attaching a
    // remediation to this alert while the global SOAR trigger is active.
    const alert = await createFreshAlert(page, `e2e-keyboard-${Date.now()}.exe`);
    await keyboardNavigate(page, 'alerts');
    await expect(page.getByRole('heading', { name: /Alerts/ })).toBeVisible({ timeout: 15000 });
    await page.getByRole('button', { name: 'Unresolved' }).click();
    await page.getByRole('button', { name: 'Refresh alerts' }).click();

    const row = page.getByRole('button', { name: `${alert.process_name} alert ${alert.id}` });
    await expect(row).toBeVisible({ timeout: 15000 });
    await row.focus();
    await page.keyboard.press('Enter');
    const alertDetail = page.getByRole('region', { name: `Alert ${alert.id} details` });
    await expect(alertDetail).toBeVisible();
    await expect(alertDetail).not.toContainText('[object Object]');
    await expect(alertDetail).not.toContainText('Prevalence={');
    const dedup = alertDetail.getByTestId('alert-dedup-detail');
    await expect(dedup).toBeVisible();
    await expect(dedup).toContainText('Seen count (aggregated)');
    await expect(dedup).toContainText('Deduplication key');
    await expect(dedup.locator('dd').nth(1)).not.toHaveText('Not reported');

    await row.focus();
    await page.keyboard.press('r');
    // Suspicious-path alerts carry active risk signals: confirm through the
    // real dialog with a required reason before the server accepts resolve.
    const riskDialog = page.getByTestId('confirm-dialog');
    await expect(riskDialog).toBeVisible({ timeout: 10000 });
    await expect(riskDialog).toContainText('active risk signals');
    const reason = riskDialog.getByLabel('Reason for resolving active-risk alert (required)');
    await reason.focus();
    await page.keyboard.type('Keyboard E2E: isolated synthetic alert, active risk accepted');
    const confirm = riskDialog.getByTestId('confirm-dialog-confirm');
    await expect(confirm).toBeEnabled();
    await confirm.focus();
    await page.keyboard.press('Enter');
    await expect(page.getByText(/Marked resolved/)).toBeVisible({ timeout: 15000 });
    const undo = page.getByRole('button', { name: 'Undo' });
    await expect(undo).toBeVisible();
    await undo.focus();
    await page.keyboard.press('Enter');
    await expect(page.getByText(/Alert re-opened/)).toBeVisible({ timeout: 15000 });
  });

  test('log sources: rows and detail use keyboard; sources lead the page', async ({ page }) => {
    await login(page);
    const sourceName = 'e2e-keyboard-source';
    const created = await page.evaluate(async (name) => {
      const res = await fetch('/api/v1/ingest/sources', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name, parser: 'auto', source_type: 'syslog', description: 'E2E keyboard source' }),
      });
      return res.status;
    }, sourceName);
    expect([200, 201]).toContain(created);

    await keyboardNavigate(page, 'logsources');
    await expect(page.getByRole('heading', { name: /Log Sources/ })).toBeVisible({ timeout: 15000 });
    const panel = page.getByTestId('ingest-health-panel');
    await expect(panel).toBeVisible({ timeout: 15000 });
    const rows = page.getByTestId('log-sources-table').locator('tbody tr');
    const sourceRow = rows.filter({ hasText: sourceName }).first();
    await expect(sourceRow).toBeVisible({ timeout: 15000 });
    await sourceRow.focus();
    await page.keyboard.press('Enter');
    await expect(page.getByTestId('source-detail')).toContainText(sourceName);
    await page.keyboard.press('Escape');
    await expect(page.getByTestId('source-detail')).toHaveCount(0);
    const tableY = (await page.getByTestId('log-sources-table').boundingBox())!.y;
    const formY = (await page.getByRole('heading', { name: /Register a source/ }).boundingBox())!.y;
    expect(tableY).toBeLessThan(formY);
  });

  test('rules: tabs and real custom rules move with arrows, Enter opens details', async ({ page }) => {
    await login(page);
    const stamp = Date.now().toString(36);
    const ruleName = `E2E keyboard rule ${stamp}`;
    const description = `Detects encoded PowerShell ${stamp}`;
    const ruleId = await page.evaluate(async ({ ruleName, description }) => {
      const res = await fetch('/api/v1/rules/', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: ruleName,
          description,
          severity: 'HIGH',
          target_field: 'process_name',
          pattern: 'powershell.*-enc',
          is_active: true,
        }),
      });
      if (!res.ok) throw new Error(`rule create failed: ${res.status} ${await res.text()}`);
      const body = await res.json();
      return body.id as number;
    }, { ruleName, description });

    try {
      await keyboardNavigate(page, 'rules');
      await expect(page.getByRole('heading', { name: /Detection Rules/ })).toBeVisible({ timeout: 15000 });
      const tabs = page.getByTestId('rules-tabs').getByRole('tab');
      await tabs.first().focus();
      await page.keyboard.press('ArrowRight');
      await expect(tabs.nth(1)).toBeFocused();
      await page.keyboard.press('ArrowLeft');
      await expect(tabs.first()).toBeFocused();
      await page.keyboard.press('Enter');
      const row = page.getByRole('row', { name: new RegExp(ruleName) });
      await expect(row).toBeVisible({ timeout: 15000 });
      await row.focus();
      await page.keyboard.press('Enter');
      await expect(page.getByTestId('rule-detail')).toContainText(description);
      await page.keyboard.press('Escape');
      await expect(page.getByTestId('rule-detail')).toHaveCount(0);
    } finally {
      await page.evaluate(async (id) => {
        await fetch(`/api/v1/rules/${id}`, { method: 'DELETE' });
      }, ruleId);
    }
  });

  test('settings: section tabs move with arrows and Enter jumps to the section', async ({ page }) => {
    await login(page);
    await keyboardNavigate(page, 'settings');
    await expect(page.getByRole('heading', { name: /Platform Settings/ })).toBeVisible({ timeout: 15000 });
    const tabs = page.getByTestId('settings-nav').getByRole('tab');
    await tabs.first().focus();
    await page.keyboard.press('ArrowRight');
    await expect(tabs.nth(1)).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(tabs.nth(1)).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator('#settings-ai')).toBeVisible();
  });

  test('keyboard reaches every kept screen without the error boundary', async ({ page }) => {
    test.setTimeout(120_000);
    await login(page);
    const broken: string[] = [];
    for (const { id, label } of KEPT_SCREENS) {
      await keyboardNavigate(page, id);
      try {
        await expect
          .poll(async () => (await page.locator('main').innerText()).trim().length, { timeout: 15000 })
          .toBeGreaterThan(40);
      } catch {
        // reported below with the measured text length
      }
      const crashed = await page.getByText('This view hit an error').count();
      const text = (await page.locator('main').innerText()).trim();
      if (crashed > 0 || text.length <= 40) {
        broken.push(`${label} (boundary=${crashed > 0}, length=${text.length})`);
      }
    }
    expect(broken, `screens not reachable by keyboard: ${broken.join('; ')}`).toEqual([]);
  });
});
