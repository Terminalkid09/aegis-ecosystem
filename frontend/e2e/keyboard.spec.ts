import { test, expect, type Page } from '@playwright/test';

// U3/U6 keyboard acceptance:
// - deep keyboard paths for the three product screens (fleet, timeline, triage)
// - one keyboard-only navigation path for every screen kept by the U1 audit
// API fixtures are mocked per test so the paths are deterministic on a fresh CI
// database; authentication still uses the real session from global.setup.ts.
const EMAIL = process.env.E2E_EMAIL ?? '';
const PASSWORD = process.env.E2E_PASSWORD ?? '';

const KEPT_SCREENS: { id: string; label: string }[] = [
  { id: 'dashboard', label: 'Dashboard' },
  { id: 'alerts', label: 'Alerts' },
  { id: 'agents', label: 'Endpoints' },
  { id: 'incidents', label: 'Incidents' },
  { id: 'discovery', label: 'Discovery' },
  { id: 'deploy', label: 'Deploy' },
  { id: 'sentinel', label: 'SentinelX' },
  { id: 'total', label: 'Aegis Total' },
  { id: 'ai', label: 'AI' },
  { id: 'vault', label: 'VaultX' },
  { id: 'playbooks', label: 'Playbooks' },
  { id: 'rules', label: 'Rules' },
  { id: 'audit', label: 'Audit' },
  { id: 'syslog', label: 'Syslog' },
  { id: 'logsources', label: 'Log Sources' },
  { id: 'search', label: 'Search' },
  { id: 'timeline', label: 'Timeline' },
  { id: 'coverage', label: 'ATT&CK Coverage' },
  { id: 'suppressions', label: 'Suppressions' },
  { id: 'kraken', label: 'Kraken' },
  { id: 'yara', label: 'YARA & FIM' },
  { id: 'settings', label: 'Settings' },
  { id: 'users', label: 'Users & Roles' },
];

async function login(page: Page) {
  await page.goto('/');
  const sidebar = page.locator('#nav-dashboard');
  const emailField = page.getByTestId('login-email');
  await expect(sidebar.or(emailField).first()).toBeVisible({ timeout: 20000 });
  if (await sidebar.isVisible().catch(() => false)) return;
  await emailField.fill(EMAIL);
  await page.getByTestId('login-password').fill(PASSWORD);
  await page.locator('form').getByRole('button', { name: 'Sign In' }).click();
  await expect(sidebar).toBeVisible({ timeout: 20000 });
}

async function keyboardNavigate(page: Page, id: string) {
  const nav = page.locator(`#nav-${id}`);
  await expect(nav).toBeVisible({ timeout: 20000 });
  await nav.focus();
  await page.keyboard.press('Enter');
}

test.describe('keyboard paths', () => {
  test.skip(!EMAIL || !PASSWORD, 'E2E_EMAIL/E2E_PASSWORD non impostati');

  test('fleet: / search, Enter selects first action, Enter isolates', async ({ page }) => {
    await page.route('**/api/v1/telemetry/**', async route => {
      const url = new URL(route.request().url());
      const path = url.pathname;
      if (path.endsWith('/telemetry/agents')) {
        await route.fulfill({
          json: [
            {
              agent_id: 'agent-web-01',
              hostname: 'web-01',
              os_type: 'linux',
              agent_version: '5.0.0',
              status: 'online',
              last_seen: new Date().toISOString(),
              isolated: false,
              capabilities: { sensor_mode: 'ebpf', device_cert_sha256: 'abc' },
            },
            {
              agent_id: 'agent-db-01',
              hostname: 'db-01',
              os_type: 'windows',
              agent_version: '5.0.0',
              status: 'stale',
              last_seen: new Date(Date.now() - 3600_000).toISOString(),
              isolated: false,
              capabilities: { sensor_mode: 'none' },
            },
          ],
        });
        return;
      }
      if (path.endsWith('/telemetry/stats')) {
        await route.fulfill({ json: { active_agents: 1, stale_agents: 1, offline_agents: 0, isolated_agents: 0 } });
        return;
      }
      if (path.includes('/telemetry/agents/') && path.endsWith('/isolate')) {
        await route.fulfill({ json: { status: 'queued' } });
        return;
      }
      await route.continue();
    });

    await login(page);
    await keyboardNavigate(page, 'agents');
    await expect(page.getByRole('heading', { name: /Fleet/ })).toBeVisible({ timeout: 15000 });
    await expect(page.getByText('coverage: ebpf')).toBeVisible();

    await page.keyboard.press('/');
    await expect(page.getByLabel('Search fleet')).toBeFocused();
    await page.keyboard.type('web-01');
    await page.keyboard.press('Enter');
    const isolate = page.getByRole('button', { name: 'Isolate host web-01' });
    await expect(isolate).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page.getByText('Isolate queued.')).toBeVisible();
  });

  test('timeline: arrows select, Enter reads details in place, Escape closes', async ({ page }) => {
    await page.route('**/api/v1/timeline**', async route => {
      await route.fulfill({
        json: {
          items: [
            {
              id: 'evt-1',
              source: 'siem',
              time: new Date().toISOString(),
              severity: 'HIGH',
              title: 'Suspicious PowerShell',
              detail: 'encoded command',
              host: 'web-01',
              ip: '203.0.113.10',
              link: { page: 'alerts', id: 1 },
            },
            {
              id: 'evt-2',
              source: 'alert',
              time: new Date().toISOString(),
              severity: 'CRITICAL',
              title: 'Credential dumping attempt',
              detail: 'lsass access',
              host: 'db-01',
              ip: '203.0.113.11',
              link: { page: 'alerts', id: 2 },
            },
          ],
          counts: { siem: 1, alert: 1, deception: 0, incident: 0, telemetry: 0 },
        },
      });
    });

    await login(page);
    await keyboardNavigate(page, 'timeline');
    await expect(page.getByRole('heading', { name: /Unified Timeline/ })).toBeVisible({ timeout: 15000 });
    const viewport = page.getByTestId('timeline-viewport');
    await expect(viewport).toBeVisible();
    await viewport.focus();
    await page.keyboard.press('ArrowDown');
    await page.keyboard.press('Enter');
    const detail = page.getByTestId('timeline-detail');
    await expect(detail).toContainText('Credential dumping attempt');
    await expect(detail).toContainText('203.0.113.11');
    await expect(page.getByRole('heading', { name: /Unified Timeline/ })).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(detail).toContainText('Select an event');
  });

  test('alerts: arrows select, Enter reads, R resolves, U undoes', async ({ page }) => {
    const resolveCalls: boolean[] = [];
    await page.route('**/api/v1/telemetry/**', async route => {
      const url = new URL(route.request().url());
      const path = url.pathname;
      if (path.endsWith('/telemetry/alerts')) {
        await route.fulfill({
          json: [
            {
              id: 101,
              severity: 'CRITICAL',
              process_name: 'powershell.exe',
              description: 'Encoded command detected',
              timestamp: new Date().toISOString(),
              is_resolved: false,
              agent_id: 'agent-web-01',
              mitre_technique_id: 'T1059.001',
            },
            {
              id: 102,
              severity: 'HIGH',
              process_name: 'cmd.exe',
              description: 'Suspicious child process',
              timestamp: new Date().toISOString(),
              is_resolved: false,
              agent_id: 'agent-db-01',
            },
          ],
        });
        return;
      }
      if (path.includes('/telemetry/alerts/') && path.endsWith('/resolve')) {
        const body = route.request().postDataJSON() as { resolved?: boolean };
        resolveCalls.push(Boolean(body?.resolved));
        await route.fulfill({ json: { status: 'ok', triage_muted_seconds: 0 } });
        return;
      }
      await route.continue();
    });

    await login(page);
    await keyboardNavigate(page, 'alerts');
    await expect(page.getByRole('heading', { name: /Alerts/ })).toBeVisible({ timeout: 15000 });
    const firstRow = page.getByRole('button', { name: 'powershell.exe alert 101' });
    await expect(firstRow).toBeVisible();
    await firstRow.focus();
    await page.keyboard.press('Enter');
    await expect(page.getByRole('region', { name: 'Alert 101 details' })).toBeVisible();
    await page.keyboard.press('ArrowDown');
    await expect(page.getByRole('button', { name: 'cmd.exe alert 102' })).toBeFocused();
    await page.keyboard.press('ArrowUp');
    await expect(firstRow).toBeFocused();
    await page.keyboard.press('r');
    await expect(page.getByText('Marked resolved.')).toBeVisible();
    const undo = page.getByRole('button', { name: 'Undo' });
    await expect(undo).toBeVisible();
    await undo.focus();
    await page.keyboard.press('Enter');
    await expect(page.getByText('Alert re-opened')).toBeVisible();
    expect(resolveCalls).toEqual([true, false]);
  });

  test('incidents: expand, assign and change status by keyboard, undo status', async ({ page }) => {
    const patches: Record<string, unknown>[] = [];
    await page.route('**/api/v1/soc/incidents**', async route => {
      const url = new URL(route.request().url());
      if (route.request().method() === 'GET') {
        await route.fulfill({
          json: {
            items: [
              {
                id: 7,
                title: 'Intrusion WEB-03',
                severity: 'HIGH',
                status: 'open',
                alert_count: 2,
                assignee_id: null,
                assignee: null,
                timeline: [],
              },
            ],
          },
        });
        return;
      }
      if (route.request().method() === 'PATCH') {
        patches.push(route.request().postDataJSON() as Record<string, unknown>);
        await route.fulfill({ json: { status: 'ok' } });
        return;
      }
      await route.continue();
    });
    await page.route('**/api/v1/users', async route => {
      await route.fulfill({ json: { users: [{ id: 1, username: 'analyst' }] } });
    });

    await login(page);
    await keyboardNavigate(page, 'incidents');
    await expect(page.getByRole('heading', { name: /Incidents/ })).toBeVisible({ timeout: 15000 });
    const expand = page.getByRole('button', { name: /Intrusion WEB-03/ });
    await expand.focus();
    await page.keyboard.press('Enter');
    await expect(page.getByLabel('Assignee for incident 7')).toBeVisible();

    const assignee = page.getByLabel('Assignee for incident 7');
    await assignee.focus();
    await page.keyboard.press('ArrowDown');
    await expect.poll(() => patches.some(p => p.assignee_id === 1)).toBe(true);

    const statusButton = page.getByRole('button', { name: '→ investigating' });
    await statusButton.focus();
    await page.keyboard.press('Enter');
    await expect(page.getByText('Incident #7 → investigating.')).toBeVisible();
    const undo = page.getByRole('button', { name: 'Undo status change' });
    await undo.focus();
    await page.keyboard.press('Enter');
    await expect(page.getByText('Incident #7 → open.')).toBeVisible();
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
