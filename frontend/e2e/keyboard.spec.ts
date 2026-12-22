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
  // Dev StrictMode mounts each lazy route twice; wait for both fixture fetches
  // to settle so a late list replacement cannot steal keyboard focus.
  await page.waitForLoadState('networkidle', { timeout: 4000 }).catch(() => {});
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
    await expect(viewport).toBeFocused();
    await page.keyboard.press('ArrowDown');
    await expect(viewport).toHaveAttribute('aria-activedescendant', 'timeline-item-1');
    await expect(viewport).toBeFocused();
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
              description: "Script interpreter 'powershell.exe' detected. | Reason: Script interpreter 'powershell.exe' detected. | Confidence=low | TrustedSigned=False | Prevalence={'process': 'powershell.exe', 'seen_count': 1, 'hash': None} | Lineage=aegis-agent.exe->powershell.exe",
              timestamp: new Date().toISOString(),
              is_resolved: false,
              agent_id: 'agent-web-01',
              mitre_technique_id: 'T1059.001',
              evidence: {
                process: {
                  name: 'powershell.exe',
                  path: null,
                  pid: 8996,
                  parent: 'aegis-agent.exe',
                  parent_pid: 5388,
                  user: null,
                  role: 'standard',
                  cmdline: null,
                },
                identity: { signature: 'unknown', publisher: null, trusted: false, hash: null },
                network: { connections: null, proto: null, direction: null },
                provenance: {
                  provenance: 'polling',
                  quality: 'degraded:pid-reuse-unknown+parent-chain-incomplete',
                  sampling: null,
                },
                rules: [
                  {
                    id: 'AEGIS-S009',
                    version: '1.0',
                    severity: 'MEDIUM',
                    confidence: 'low',
                    description: "Script interpreter 'powershell.exe' detected.",
                    mitre: 'T1059',
                  },
                ],
                prevalence: { process: 'powershell.exe', seen_count: 1, hash: null },
              },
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
    const alertDetail = page.getByRole('region', { name: 'Alert 101 details' });
    await expect(alertDetail).toBeVisible();
    await expect(alertDetail).toContainText('AEGIS-S009');
    await expect(alertDetail).toContainText('provenance=polling');
    await expect(alertDetail).toContainText('Not collected for this event');
    await expect(alertDetail).not.toContainText('[object Object]');
    await expect(alertDetail).not.toContainText('Reason:');
    await expect(alertDetail).not.toContainText('Prevalence={');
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
      if (route.request().method() === 'GET' && route.request().url().endsWith('/soc/incidents/assignees')) {
        await route.fulfill({ json: { users: [{ id: 1, username: 'analyst', role: 'analyst' }] } });
        return;
      }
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
    await expect(page.getByText('Incident context')).toBeVisible();
    await expect(page.getByText('Source / Agent')).toBeVisible();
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

  test('discovery: arrows move across hosts, Enter builds the deployment plan', async ({ page }) => {
    let planBody: Record<string, unknown> | null = null;
    await page.route('**/api/v1/telemetry/agents**', async route => {
      await route.fulfill({ json: [] });
    });
    await page.route('**/api/v1/discovery/**', async route => {
      const url = new URL(route.request().url());
      if (url.pathname.endsWith('/discovery/hosts')) {
        await route.fulfill({
          json: {
            items: [
              { ip_address: '10.0.0.5', hostname: 'web-01', status: 'up', os_guess: 'Linux', os_confidence: 0.9, open_ports: [22] },
              { ip_address: '10.0.0.6', hostname: 'db-01', status: 'up', os_guess: 'Windows', os_confidence: 0.7, open_ports: [445] },
            ],
          },
        });
        return;
      }
      if (url.pathname.endsWith('/discovery/reputation')) {
        await route.fulfill({ json: { items: [] } });
        return;
      }
      if (url.pathname.endsWith('/discovery/deployment/plan')) {
        planBody = route.request().postDataJSON() as Record<string, unknown>;
        await route.fulfill({ json: { ip_address: '10.0.0.5', agent_type: 'unified', method: 'local', deploy_command: 'install.ps1', note: 'ready' } });
        return;
      }
      await route.continue();
    });
    await login(page);
    await keyboardNavigate(page, 'discovery');
    await expect(page.getByRole('heading', { name: /Aegis Discovery/ })).toBeVisible({ timeout: 15000 });
    const rows = page.getByTestId('discovery-hosts').locator('tbody tr');
    await expect(rows).toHaveCount(2);
    await rows.first().focus();
    await page.keyboard.press('ArrowDown');
    await expect(rows.nth(1)).toBeFocused();
    await page.keyboard.press('ArrowUp');
    await expect(rows.first()).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page.getByText('install.ps1').first()).toBeVisible();
    expect(planBody?.ip_address).toBe('10.0.0.5');
  });

  test('search: Enter expands event JSON, Escape closes it', async ({ page }) => {
    await page.route('**/api/v1/search/**', async route => {
      const url = new URL(route.request().url());
      if (url.pathname.endsWith('/search/events')) {
        await route.fulfill({
          json: {
            items: [
              { id: 1, time: new Date().toISOString(), source: 'syslog', source_type: 'network', severity: 'high', hostname: 'web-01', user: null, src_ip: '203.0.113.5', dst_ip: null, process_name: null, message: 'login failed' },
              { id: 2, time: new Date().toISOString(), source: 'syslog', source_type: 'network', severity: 'low', hostname: 'web-02', user: null, src_ip: '203.0.113.6', dst_ip: null, process_name: null, message: 'session opened' },
            ],
            total: 2,
          },
        });
        return;
      }
      if (url.pathname.endsWith('/search/stats')) {
        await route.fulfill({ json: { total: 2, by_severity: {} } });
        return;
      }
      if (url.pathname.endsWith('/search/fields')) {
        await route.fulfill({ json: { fields: [{ field: 'hostname', description: 'Host name' }] } });
        return;
      }
      await route.continue();
    });
    await login(page);
    await keyboardNavigate(page, 'search');
    await expect(page.getByRole('heading', { name: /Log Search/ })).toBeVisible({ timeout: 15000 });
    const rows = page.getByTestId('search-results').locator('tbody tr[data-roving-item]');
    await rows.first().focus();
    await page.keyboard.press('ArrowDown');
    await expect(rows.nth(1)).toBeFocused();
    await page.keyboard.press('ArrowUp');
    await page.keyboard.press('Enter');
    await expect(page.getByTestId('search-results').locator('pre')).toContainText('login failed');
    await page.keyboard.press('Escape');
    await expect(page.getByTestId('search-results').locator('pre')).toHaveCount(0);
  });

  test('syslog: arrows select a row, Enter reads the message, Escape closes', async ({ page }) => {
    await page.route('**/api/v1/syslog/events**', async route => {
      await route.fulfill({
        json: [
          { id: 11, timestamp: new Date().toISOString(), severity: 3, hostname: 'fw-01', app_name: 'sshd', message: 'Failed password for admin' },
          { id: 12, timestamp: new Date().toISOString(), severity: 5, hostname: 'fw-01', app_name: 'daemon', message: 'link up' },
        ],
      });
    });
    await login(page);
    await keyboardNavigate(page, 'syslog');
    await expect(page.getByRole('heading', { name: /Syslog Events/ })).toBeVisible({ timeout: 15000 });
    const rows = page.getByTestId('syslog-table').locator('tbody tr');
    await rows.first().focus();
    await page.keyboard.press('ArrowDown');
    await expect(rows.nth(1)).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page.getByTestId('syslog-detail')).toContainText('link up');
    await page.keyboard.press('Escape');
    await expect(page.getByTestId('syslog-detail')).toHaveCount(0);
  });

  test('log sources: rows and detail use keyboard; sources lead the page', async ({ page }) => {
    await page.route('**/api/v1/ingest/**', async route => {
      const url = new URL(route.request().url());
      if (url.pathname.endsWith('/ingest/sources')) {
        await route.fulfill({
          json: {
            items: [
              { id: 1, name: 'fw-01', source_type: 'syslog', parser: 'auto', description: null, enabled: true, events_total: 120, events_invalid: 2, last_event_at: new Date().toISOString(), last_error: null },
              { id: 2, name: 'win-dc', source_type: 'winevent', parser: 'winevent', description: null, enabled: true, events_total: 40, events_invalid: 0, last_event_at: new Date().toISOString(), last_error: null },
            ],
          },
        });
        return;
      }
      if (url.pathname.endsWith('/ingest/catalog')) {
        await route.fulfill({ json: { parsers: [{ name: 'auto', description: 'Auto' }] } });
        return;
      }
      if (url.pathname.endsWith('/ingest/stats')) {
        await route.fulfill({ json: { total: 160, events_per_second: 0.1, detection: {} } });
        return;
      }
      if (url.pathname.endsWith('/ingest/detection-coverage')) {
        await route.fulfill({ json: { sigma: { by_level: {}, mitre_techniques: [], excluded: [] }, correlation: { by_type: {}, mitre_techniques: [], excluded: [] } } });
        return;
      }
      await route.continue();
    });
    await login(page);
    await keyboardNavigate(page, 'logsources');
    await expect(page.getByRole('heading', { name: /Log Sources/ })).toBeVisible({ timeout: 15000 });
    const rows = page.getByTestId('log-sources-table').locator('tbody tr');
    await expect(rows).toHaveCount(2);
    await rows.first().focus();
    await page.keyboard.press('ArrowDown');
    await expect(rows.nth(1)).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page.getByTestId('source-detail')).toContainText('win-dc');
    await page.keyboard.press('Escape');
    await expect(page.getByTestId('source-detail')).toHaveCount(0);
    const tableY = (await page.getByTestId('log-sources-table').boundingBox())!.y;
    const formY = (await page.getByRole('heading', { name: /Register a source/ }).boundingBox())!.y;
    expect(tableY).toBeLessThan(formY);
  });

  test('rules: tabs and rules move with arrows, Enter opens rule details', async ({ page }) => {
    await page.route('**/api/v1/rules**', async route => {
      const url = new URL(route.request().url());
      if (url.pathname.endsWith('/rules/static')) {
        await route.fulfill({ json: [] });
        return;
      }
      if (url.pathname.endsWith('/rules') || url.pathname.endsWith('/rules/')) {
        await route.fulfill({
          json: [
            { id: 'r-1', name: 'Encoded PowerShell', description: 'Detects encoded PowerShell', severity: 'HIGH', target_field: 'process_name', pattern: 'powershell.*-enc', is_active: true },
            { id: 'r-2', name: 'Suspicious LSASS', description: 'LSASS access', severity: 'CRITICAL', target_field: 'process_name', pattern: 'lsass', is_active: true },
          ],
        });
        return;
      }
      await route.continue();
    });
    await login(page);
    await keyboardNavigate(page, 'rules');
    await expect(page.getByRole('heading', { name: /Detection Rules/ })).toBeVisible({ timeout: 15000 });
    const tabs = page.getByTestId('rules-tabs').getByRole('tab');
    await tabs.first().focus();
    await page.keyboard.press('ArrowRight');
    await expect(tabs.nth(1)).toBeFocused();
    await page.keyboard.press('ArrowLeft');
    await expect(tabs.first()).toBeFocused();
    await page.keyboard.press('Enter');
    const row = page.getByRole('row', { name: /Encoded PowerShell/ });
    await expect(row).toBeVisible();
    await row.focus();
    await page.keyboard.press('Enter');
    await expect(page.getByTestId('rule-detail')).toContainText('Detects encoded PowerShell');
    await page.keyboard.press('Escape');
    await expect(page.getByTestId('rule-detail')).toHaveCount(0);
  });

  test('yara: arrows move across rules, Enter reads rule state', async ({ page }) => {
    await page.route('**/api/v1/yara/rules**', async route => {
      await route.fulfill({
        json: {
          items: [
            { id: 1, name: 'Maze_Ransomware_Note', content: 'rule x {}', is_active: true, severity: 'critical', source: 'local' },
            { id: 2, name: 'Suspicious_PS', content: 'rule y {}', is_active: false, severity: 'high', source: 'feed', bundle_version: '2026.12' },
          ],
        },
      });
    });
    await page.route('**/api/v1/yara/feeds/status**', async route => {
      await route.fulfill({ json: { enabled: false, sources: [] } });
    });
    await page.route('**/api/v1/telemetry/agents**', async route => {
      await route.fulfill({ json: [] });
    });
    await login(page);
    await keyboardNavigate(page, 'yara');
    await expect(page.getByRole('heading', { name: /YARA/ })).toBeVisible({ timeout: 15000 });
    const rows = page.getByTestId('yara-rules').locator('[data-roving-item]');
    await rows.first().focus();
    await page.keyboard.press('ArrowDown');
    await expect(rows.nth(1)).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page.getByTestId('yara-rule-detail')).toContainText('Suspicious_PS');
    await expect(page.getByTestId('yara-rule-detail')).toContainText('2026.12');
  });

  test('playbooks: executions lead the page and open with keyboard', async ({ page }) => {
    await page.route('**/api/v1/soar/playbooks**', async route => {
      await route.fulfill({ json: [{ id: 1, name: 'Isolate web', description: 'Contain host', is_active: true, actions: [] }] });
    });
    await page.route('**/api/v1/soar/playbook-executions**', async route => {
      await route.fulfill({
        json: [
          { id: 10, playbook_id: 1, status: 'completed', alert_id: 5 },
          { id: 11, playbook_id: 1, status: 'failed', alert_id: 6 },
        ],
      });
    });
    await login(page);
    await keyboardNavigate(page, 'playbooks');
    await expect(page.getByRole('heading', { name: /SOAR Playbooks/ })).toBeVisible({ timeout: 15000 });
    const headings = await page.locator('main h3').allInnerTexts();
    const execIndex = headings.findIndex(t => t.toLowerCase().includes('recent executions'));
    const listIndex = headings.findIndex(t => t.toLowerCase().includes('active playbooks'));
    expect(execIndex).toBeGreaterThanOrEqual(0);
    expect(execIndex).toBeLessThan(listIndex);
    const rows = page.getByTestId('playbook-executions').locator('[data-roving-item]');
    await rows.first().focus();
    await page.keyboard.press('ArrowDown');
    await expect(rows.nth(1)).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page.getByTestId('playbook-execution-detail')).toContainText('Execution #11');
    await expect(page.getByTestId('playbook-execution-detail')).toContainText('failed');
    await page.keyboard.press('Escape');
    await expect(page.getByTestId('playbook-execution-detail')).toHaveCount(0);
  });

  test('deploy: jobs move with arrows, Enter reads targets, Escape closes', async ({ page }) => {
    await page.route('**/api/v1/deploy/**', async route => {
      const url = new URL(route.request().url());
      if (url.pathname.endsWith('/deploy/token')) {
        await route.fulfill({ json: { items: [] } });
        return;
      }
      if (url.pathname.endsWith('/deploy/artifacts')) {
        await route.fulfill({ json: { items: [] } });
        return;
      }
      if (url.pathname.endsWith('/deploy/jobs')) {
        await route.fulfill({
          json: {
            items: [
              { id: 41, agent_type: 'unified', agent_version: '5.0.0', status: 'running', created_at: new Date().toISOString(), results: { '10.0.0.5': { status: 'ok' } } },
              { id: 42, agent_type: 'unified', agent_version: '5.0.0', status: 'failed', created_at: new Date().toISOString(), results: { '10.0.0.6': { status: 'failed' } } },
            ],
          },
        });
        return;
      }
      await route.continue();
    });
    await login(page);
    await keyboardNavigate(page, 'deploy');
    await expect(page.getByRole('heading', { name: /Deployment Manager/ })).toBeVisible({ timeout: 15000 });
    const rows = page.getByTestId('deploy-jobs-table').locator('tbody tr');
    await rows.first().focus();
    await page.keyboard.press('ArrowDown');
    await expect(rows.nth(1)).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page.getByTestId('deploy-job-detail')).toContainText('Job #42');
    await expect(page.getByTestId('deploy-job-detail')).toContainText('10.0.0.6 (failed)');
    await page.keyboard.press('Escape');
    await expect(page.getByTestId('deploy-job-detail')).toHaveCount(0);
  });

  test('users: arrows move across rows, Enter focuses the role select', async ({ page }) => {
    await page.route('**/api/v1/users', async route => {
      await route.fulfill({
        json: {
          users: [
            { id: 1, username: 'alice', email: 'alice@example.test', role: 'analyst', active: true },
            { id: 2, username: 'bob', email: 'bob@example.test', role: 'viewer', active: true },
          ],
        },
      });
    });
    await login(page);
    await keyboardNavigate(page, 'users');
    await expect(page.getByRole('heading', { name: /Users & Roles/ })).toBeVisible({ timeout: 15000 });
    const first = page.getByTestId('user-row-1');
    const second = page.getByTestId('user-row-2');
    await first.focus();
    await page.keyboard.press('ArrowDown');
    await expect(second).toBeFocused();
    await page.keyboard.press('ArrowUp');
    await expect(first).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(first.locator('select')).toBeFocused();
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

  test('coverage: arrows move across techniques, Enter opens rules, Escape closes', async ({ page }) => {
    await page.route('**/api/v1/detections/coverage**', async route => {
      await route.fulfill({
        json: {
          items: [
            { technique_id: 'T1059', technique: 'Command and Scripting Interpreter', tactic: 'Execution', platforms: ['windows'], rules: [{ id: 'r1', title: 'Encoded PowerShell', engine: 'sigma' }], covered: true },
            { technique_id: 'T1003', technique: 'OS Credential Dumping', tactic: 'Credential Access', platforms: ['windows'], rules: [], covered: false },
          ],
          platforms: ['all', 'windows'],
          rules_total: 1,
          engines: { sigma: { rules_executable: 1 } },
        },
      });
    });
    await login(page);
    await keyboardNavigate(page, 'coverage');
    await expect(page.getByRole('heading', { name: /ATT&CK Coverage/ })).toBeVisible({ timeout: 15000 });
    const rows = page.getByTestId('coverage-table').locator('tbody tr');
    await rows.first().focus();
    await page.keyboard.press('ArrowDown');
    await expect(rows.nth(1)).toBeFocused();
    await page.keyboard.press('ArrowUp');
    await page.keyboard.press('Enter');
    await expect(page.getByTestId('coverage-detail')).toContainText('T1059');
    await expect(page.getByTestId('coverage-detail')).toContainText('Encoded PowerShell');
    await page.keyboard.press('Escape');
    await expect(page.getByTestId('coverage-detail')).toHaveCount(0);
  });

  test('suppressions: rows open expiry detail with Enter and close with Escape', async ({ page }) => {
    await page.route('**/api/v1/suppressions**', async route => {
      await route.fulfill({
        json: {
          items: [
            { id: 1, rule_id: 'sigma-1', scope: { hostname: 'web-01' }, reason: 'Known scanner', expires_at: new Date(Date.now() + 3600_000).toISOString(), state: 'active', suppressed_count: 3, last_suppressed_at: new Date().toISOString() },
            { id: 2, rule_id: 'sigma-2', scope: {}, reason: 'Maintenance window', expires_at: new Date(Date.now() + 7200_000).toISOString(), state: 'active', suppressed_count: 1, last_suppressed_at: null },
          ],
        },
      });
    });
    await login(page);
    await keyboardNavigate(page, 'suppressions');
    await expect(page.getByRole('heading', { name: /Governed Suppressions/ })).toBeVisible({ timeout: 15000 });
    const rows = page.getByTestId('suppressions-table').locator('tbody tr');
    await rows.first().focus();
    await page.keyboard.press('ArrowDown');
    await expect(rows.nth(1)).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page.getByTestId('suppression-detail')).toContainText('Maintenance window');
    await page.keyboard.press('Escape');
    await expect(page.getByTestId('suppression-detail')).toHaveCount(0);
  });

  test('firewall policy: rows open approval and device detail with Enter and close with Escape', async ({ page }) => {
    const now = new Date().toISOString();
    const rules = [
      { id: 'pol-2', created_by: 'admin', created_at: now, action: 'block', selector: 'ip', value: '203.0.113.10', ttl_s: 300, scope: 'egress', reason: 'Block C2 destination', state: 'applied', provider: 'aegis_agent', target_type: 'agent', target: 'web-01', target_label: 'web-01', match: { dst_cidr: '203.0.113.10/32', proto: 'tcp', dst_ports: [443] }, expires_at: now },
    ];
    await page.route('**/api/v1/firewall/**', async route => {
      const url = new URL(route.request().url());
      if (url.pathname.endsWith('/firewall/rules') && route.request().method() === 'GET') {
        await route.fulfill({ json: rules });
        return;
      }
      if (url.pathname.endsWith('/firewall/targets')) {
        await route.fulfill({ json: { agents: [{ agent_id: 'web-01', hostname: 'web-01', os_type: 'linux', group: 'servers', is_demo: false }], groups: ['servers'] } });
        return;
      }
      if (url.pathname.endsWith('/devices')) {
        await route.fulfill({ json: [{ device_id: 'web-01', device_label: 'web-01', status: 'applied', applied_ruleset_hash: 'abcdef1234567890', detail: 'ack ok', confirmed_at: now }] });
        return;
      }
      await route.continue();
    });
    await page.route('**/api/v1/flows**', async route => {
      await route.fulfill({
        json: {
          count: 1,
          flows: [
            { id: 1, agent_id: 'web-01', agent_hostname: 'web-01', flow_id: 'f-1', timestamp: now, src_ip: '10.0.0.5', src_port: 51244, dst_ip: '203.0.113.10', dst_port: 443, flow_proto: 'tcp', direction: 'outbound', flow_state: 'closed', flow_bytes: 4096, flow_packets: 12, owner_process: 'curl', dns_qname: 'ads.example', flow_sensor: 'conntrack', flow_truncated: false },
          ],
        },
      });
    });
    await login(page);
    await keyboardNavigate(page, 'firewall');
    await expect(page.getByRole('heading', { name: /Firewall Policy/ })).toBeVisible({ timeout: 15000 });
    const rows = page.getByTestId('policy-rules-table').locator('tbody tr');
    await expect(rows).toHaveCount(1);
    await rows.first().focus();
    await page.keyboard.press('Enter');
    await expect(page.getByTestId('policy-rule-detail')).toContainText('Block C2 destination');
    await expect(page.getByTestId('policy-device-list')).toContainText('applied');
    await page.keyboard.press('Escape');
    await expect(page.getByTestId('policy-rule-detail')).toHaveCount(0);
    await expect(page.getByTestId('policy-flows-table')).toContainText('ads.example');
    await expect(page.getByTestId('policy-flows-table')).toContainText('web-01');
  });

  test('dns policy: rows open detail with Enter and Escape, flow prefills a DNS rule', async ({ page }) => {
    const now = new Date().toISOString();
    const rules = [
      { id: 'pol-dns-1', created_by: 'admin', created_at: now, action: 'block', selector: 'domain_suffix', value: 'ads.example', ttl_s: 3600, scope: 'both', reason: 'Block ads domain', state: 'proposed', provider: 'dns_sinkhole', match: {} },
    ];
    const flows = [
      { id: 1, agent_id: 'web-01', agent_hostname: 'web-01', flow_id: 'f-1', timestamp: now, src_ip: '10.0.0.5', src_port: 51244, dst_ip: '203.0.113.10', dst_port: 443, flow_proto: 'tcp', direction: 'outbound', flow_state: 'closed', flow_bytes: 4096, flow_packets: 12, owner_process: 'curl', dns_qname: 'ads.example', flow_sensor: 'conntrack', flow_truncated: false },
    ];
    await page.route('**/api/v1/dns/**', async route => {
      const url = new URL(route.request().url());
      if (url.pathname.endsWith('/dns/rules') && route.request().method() === 'GET') {
        await route.fulfill({ json: rules });
        return;
      }
      if (url.pathname.endsWith('/devices')) {
        await route.fulfill({ json: [{ device_id: 'dnsmasq', status: 'pending', detail: 'proposed' }] });
        return;
      }
      await route.continue();
    });
    await page.route('**/api/v1/flows**', async route => {
      await route.fulfill({ json: { count: 1, flows } });
    });
    await login(page);
    await keyboardNavigate(page, 'dns');
    await expect(page.getByRole('heading', { name: /DNS Policy/ })).toBeVisible({ timeout: 15000 });
    const rows = page.getByTestId('policy-rules-table').locator('tbody tr');
    await expect(rows).toHaveCount(1);
    await rows.first().focus();
    await page.keyboard.press('Enter');
    await expect(page.getByTestId('policy-rule-detail')).toContainText('Block ads domain');
    await page.keyboard.press('Escape');
    await expect(page.getByTestId('policy-rule-detail')).toHaveCount(0);
    await expect(page.getByTestId('dns-flows-table')).toContainText('ads.example');
    await page.getByTestId('dns-flows-table').getByRole('button', { name: 'Block' }).first().click();
    await expect(page.getByLabel('Domain')).toHaveValue('ads.example');
  });

  test('audit log: rows open the full record with Enter and close with Escape', async ({ page }) => {
    await page.route('**/api/v1/audit/logs**', async route => {
      await route.fulfill({
        json: [
          { id: 1, created_at: new Date().toISOString(), username: 'alice', action: 'rule.update', resource: 'rule', resource_id: 'r-1', details: { enabled: false }, ip_address: '10.0.0.2' },
          { id: 2, created_at: new Date().toISOString(), username: 'bob', action: 'user.delete', resource: 'user', resource_id: '9', details: { ok: true }, ip_address: '10.0.0.3' },
        ],
      });
    });
    await login(page);
    await keyboardNavigate(page, 'audit');
    await expect(page.getByRole('heading', { name: /Audit/ })).toBeVisible({ timeout: 15000 });
    const rows = page.getByTestId('audit-table').locator('tbody tr');
    await rows.first().focus();
    await page.keyboard.press('ArrowDown');
    await expect(rows.nth(1)).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page.getByTestId('audit-detail')).toContainText('user.delete');
    await page.keyboard.press('Escape');
    await expect(page.getByTestId('audit-detail')).toHaveCount(0);
  });

  test('kraken: events move with arrows, Enter opens the deception event, Escape closes', async ({ page }) => {
    await page.route('**/api/v1/deception/overview**', async route => {
      await route.fulfill({
        json: {
          sso_enabled: true,
          stats: { events: 2, alerts: 0 },
          events: [
            { id: 1, time: new Date().toISOString(), src_ip: '203.0.113.5', process_name: 'sshd', category: 'ssh', message: 'login attempt', severity: 'high', event_id: 'ev-1' },
            { id: 2, time: new Date().toISOString(), src_ip: '203.0.113.6', process_name: 'httpd', category: 'http', message: 'canary token touched', severity: 'critical', event_id: 'ev-2' },
          ],
          alerts: [],
          incidents: [],
        },
      });
    });
    await login(page);
    await keyboardNavigate(page, 'kraken');
    await expect(page.getByRole('heading', { name: /Kraken Deception/ })).toBeVisible({ timeout: 15000 });
    const rows = page.getByTestId('kraken-events-table').locator('tbody tr');
    await rows.first().focus();
    await page.keyboard.press('ArrowDown');
    await expect(rows.nth(1)).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page.getByTestId('kraken-event-detail')).toContainText('canary token touched');
    await page.keyboard.press('Escape');
    await expect(page.getByTestId('kraken-event-detail')).toHaveCount(0);
  });

  test('sentinelx: history rows load into the form with Enter', async ({ page }) => {
    await page.route('**/api/v1/osint/history**', async route => {
      await route.fulfill({
        json: {
          items: [
            { query: '8.8.8.8', source: 'ip' },
            { query: 'example.com', source: 'domain' },
          ],
        },
      });
    });
    await login(page);
    await keyboardNavigate(page, 'sentinel');
    await expect(page.getByRole('heading', { name: /SentinelX/ })).toBeVisible({ timeout: 15000 });
    const rows = page.getByTestId('sentinel-history').getByRole('button');
    await rows.first().focus();
    await page.keyboard.press('ArrowDown');
    await expect(rows.nth(1)).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page.getByTestId('sentinel-target')).toHaveValue('example.com');
  });

  test('ai chat: threads move with arrows and Enter loads messages once', async ({ page }) => {
    const messageFetches: string[] = [];
    await page.route('**/api/v1/ai/**', async route => {
      const url = new URL(route.request().url());
      if (url.pathname.endsWith('/ai/threads')) {
        await route.fulfill({ json: [{ id: 1, title: 'Thread one' }, { id: 2, title: 'Thread two' }] });
        return;
      }
      if (url.pathname.endsWith('/ai/threads/2/messages')) {
        messageFetches.push(url.pathname);
        await route.fulfill({ json: [{ role: 'user', content: 'Check host web-01' }, { role: 'assistant', content: 'No anomaly found' }] });
        return;
      }
      if (url.pathname.endsWith('/ai/threads/1/messages')) {
        await route.fulfill({ json: [{ role: 'user', content: 'First thread question' }] });
        return;
      }
      if (url.pathname.endsWith('/ai/status')) {
        await route.fulfill({ json: { configured: true, provider: 'ollama', model: 'test' } });
        return;
      }
      await route.continue();
    });
    await login(page);
    await keyboardNavigate(page, 'ai');
    await expect(page.getByRole('heading', { name: /AI/ })).toBeVisible({ timeout: 15000 });
    const threadButtons = page.getByTestId('ai-threads').locator('button[data-roving-item]');
    await expect(threadButtons).toHaveCount(2);
    await threadButtons.first().focus();
    await page.keyboard.press('ArrowDown');
    await expect(threadButtons.nth(1)).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page.getByTestId('ai-messages')).toContainText('Check host web-01');
    expect(messageFetches.length).toBe(1);
  });

  test('aegis total: reports open with Enter and close with Escape', async ({ page }) => {
    const sha2 = 'b'.repeat(64);
    await page.route('**/api/v1/total/**', async route => {
      const url = new URL(route.request().url());
      if (url.pathname.endsWith('/total/reports')) {
        await route.fulfill({
          json: {
            items: [
              { sha256: 'a'.repeat(64), filename: 'sample1.bin', verdict: 'clean', score: 0 },
              { sha256: sha2, filename: 'sample2.bin', verdict: 'malicious', score: 85 },
            ],
          },
        });
        return;
      }
      if (url.pathname.endsWith(`/total/reports/${sha2}`)) {
        await route.fulfill({ json: { sha256: sha2, filename: 'sample2.bin', verdict: 'malicious', score: 85, files: [], engines: {} } });
        return;
      }
      if (url.pathname.endsWith('/total/disclaimer')) {
        await route.fulfill({ json: { disclaimer: 'Defensive analysis only.' } });
        return;
      }
      if (url.pathname.endsWith('/total/formats')) {
        await route.fulfill({ json: {} });
        return;
      }
      await route.continue();
    });
    await login(page);
    await keyboardNavigate(page, 'total');
    await expect(page.getByRole('heading', { name: /Aegis Total/ })).toBeVisible({ timeout: 15000 });
    const buttons = page.getByTestId('total-reports').locator('[data-roving-item]');
    await expect(buttons).toHaveCount(2);
    await buttons.first().focus();
    await page.keyboard.press('ArrowDown');
    await expect(buttons.nth(1)).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page.locator('main h3', { hasText: 'sample2.bin' })).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(page.locator('main h3', { hasText: 'sample2.bin' })).toHaveCount(0);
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
