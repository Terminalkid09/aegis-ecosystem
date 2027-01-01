import { test, expect, type Page } from '@playwright/test';
import { openPage, waitForAuthRecovery } from './nav';

// Guided filters and flow readability on the Firewall page:
// - selectable protocol filter narrows the observed flows table
// - loopback-only and zero-traffic-only checkboxes filter by observation
//   markers (badges stay visible, values stay "unknown" when missing)
// - a combination that matches nothing shows an honest empty state with a
//   clear action instead of the generic "no flows" message
// - rule state/provider filters narrow the rules table
// API fixtures are mocked per test; authentication uses the real session
// from global.setup.ts, like keyboard.spec.ts.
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

test.describe('firewall flow filters', () => {
  test.skip(!EMAIL || !PASSWORD, 'E2E_EMAIL/E2E_PASSWORD non impostati');

  test('guided filters narrow flows and rules, and clear restores them', async ({ page }) => {
    const now = new Date().toISOString();
    const rules = [
      { id: 'pol-applied', created_by: 'admin', created_at: now, action: 'block', selector: 'ip', value: '203.0.113.10', ttl_s: 300, scope: 'egress', reason: 'Block C2 destination', state: 'applied', provider: 'aegis_agent', match: {} },
      { id: 'pol-proposed', created_by: 'admin', created_at: now, action: 'block', selector: 'ip', value: '198.51.100.7', ttl_s: 300, scope: 'ingress', reason: 'Block scanner source', state: 'proposed', provider: 'nftables', match: {} },
    ];
    const flows = [
      // Loopback + zero traffic: both observation markers must show.
      { id: 1, agent_id: 'web-01', agent_hostname: 'web-01', flow_id: 'f-1', timestamp: now, src_ip: '127.0.0.1', src_port: 51000, dst_ip: '127.0.0.1', dst_port: 8080, flow_proto: 'tcp', direction: 'inbound', flow_state: 'closed', flow_bytes: 0, flow_packets: 0, owner_process: 'healthcheck', dns_qname: null, flow_sensor: 'conntrack', flow_truncated: false },
      // Ordinary outbound traffic with a DNS name.
      { id: 2, agent_id: 'web-01', agent_hostname: 'web-01', flow_id: 'f-2', timestamp: now, src_ip: '10.0.0.5', src_port: 51244, dst_ip: '203.0.113.10', dst_port: 443, flow_proto: 'tcp', direction: 'outbound', flow_state: 'established', flow_bytes: 4096, flow_packets: 12, owner_process: 'curl', dns_qname: 'ads.example', flow_sensor: 'conntrack', flow_truncated: false },
      // Same flow_id, later update: the UI must not discard either record.
      { id: 4, agent_id: 'web-01', agent_hostname: 'web-01', flow_id: 'f-2', timestamp: new Date(new Date(now).getTime() + 5000).toISOString(), src_ip: '10.0.0.5', src_port: 51244, dst_ip: '203.0.113.10', dst_port: 443, flow_proto: 'tcp', direction: 'outbound', flow_state: 'closed', flow_bytes: 8192, flow_packets: 20, owner_process: 'curl', dns_qname: null, flow_sensor: 'conntrack', flow_truncated: false },
      // Windows owner-table flow: counters and ports unknown, direction
      // unknown. Unknown must stay readable, never zero traffic.
      { id: 5, agent_id: 'win-01', agent_hostname: 'win-01', flow_id: 'f-5', timestamp: now, src_ip: '10.0.0.7', src_port: null, dst_ip: '198.51.100.20', dst_port: null, flow_proto: 'tcp', direction: 'unknown', flow_state: 'established', flow_bytes: null, flow_packets: null, owner_process: 'svchost.exe', dns_qname: null, flow_sensor: 'proc', flow_truncated: false },
      // UDP with missing process/state: unknown must stay readable.
      { id: 3, agent_id: 'web-01', agent_hostname: 'web-01', flow_id: 'f-3', timestamp: now, src_ip: '10.0.0.5', src_port: 5353, dst_ip: '198.51.100.53', dst_port: 53, flow_proto: 'udp', direction: 'outbound', flow_state: null, flow_bytes: 512, flow_packets: 4, owner_process: null, dns_qname: null, flow_sensor: 'conntrack', flow_truncated: false },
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
      await route.continue();
    });
    await page.route('**/api/v1/flows**', async route => {
      const url = new URL(route.request().url());
      const limit = Number(url.searchParams.get('limit') ?? 100);
      const offset = Number(url.searchParams.get('offset') ?? 0);
      const pageFlows = flows.slice(offset, offset + limit);
      await route.fulfill({ json: { count: pageFlows.length, total: flows.length, offset, limit, flows: pageFlows } });
    });
    await page.route('**/api/v1/detections/network-coverage**', async route => {
      await route.fulfill({ json: {} });
    });

    await login(page);
    await openPage(page, 'firewall');
    await expect(page.getByRole('heading', { name: /Firewall Policy/ })).toBeVisible({ timeout: 15000 });

    const flowTable = page.getByTestId('policy-flows-table');
    // Null counters stay unknown: no zero-traffic badge, no invented
    // wildcard port; both f-2 updates stay visible; direction unknown
    // is not forced into inbound/outbound.
    await expect(flowTable.locator('tbody tr')).toHaveCount(5);
    await expect(flowTable).toContainText('loopback');
    await expect(flowTable).toContainText('zero traffic');
    await expect(flowTable).toContainText('unknown');
    await expect(flowTable).toContainText('4.0 KB');
    await expect(flowTable).toContainText('8.0 KB');
    await expect(flowTable.locator('tbody tr')).toHaveCount(5);
    const zeroBadges = await flowTable.getByText('zero traffic').count();
    expect(zeroBadges).toBe(1);
    await expect(page.getByText('observation, not a verdict')).toBeVisible();

    // Protocol filter: UDP leaves the loopback TCP row out.
    await page.getByLabel('Filter by protocol').selectOption('udp');
    await expect(flowTable.locator('tbody tr')).toHaveCount(1);
    await expect(flowTable).toContainText('198.51.100.53');
    await expect(flowTable).not.toContainText('healthcheck');

    // Loopback-only checkbox: the remaining UDP row has no loopback endpoint.
    await page.getByLabel('Filter by protocol').selectOption('');
    await page.getByLabel('Show loopback flows only').check();
    await expect(flowTable.locator('tbody tr')).toHaveCount(1);
    await expect(flowTable).toContainText('healthcheck');

    // Zero-traffic-only narrows to flows with both counters numeric zero;
    // the null-counter Windows flow must not match.
    await page.getByLabel('Show loopback flows only').uncheck();
    await page.getByLabel('Show zero-traffic flows only').check();
    await expect(flowTable.locator('tbody tr')).toHaveCount(1);
    await expect(flowTable).toContainText('healthcheck');
    // Direction filter keeps unknown selectable and exact.
    await page.getByLabel('Show zero-traffic flows only').uncheck();
    await page.getByLabel('Filter by direction').selectOption('unknown');
    await expect(flowTable.locator('tbody tr')).toHaveCount(1);
    await expect(flowTable).toContainText('svchost.exe');
    await expect(flowTable).not.toContainText('healthcheck');
    await page.getByLabel('Filter by direction').selectOption('');
    await page.getByLabel('Show zero-traffic flows only').check();

    // A combination matching nothing is explicit and recoverable.
    await page.getByLabel('Filter by protocol').selectOption('udp');
    await expect(flowTable).toHaveCount(0);
    await expect(page.getByText(/No flows match the current filters/)).toBeVisible();
    await page.getByRole('button', { name: /Clear filters to see all 5 records/ }).click();
    await expect(flowTable.locator('tbody tr')).toHaveCount(5);

    // Rule filters: state narrows the rules table, clear restores it.
    const ruleTable = page.getByTestId('policy-rules-table');
    await expect(ruleTable.locator('tbody tr')).toHaveCount(2);
    await page.getByLabel('Filter by rule state').selectOption('applied');
    await expect(ruleTable.locator('tbody tr')).toHaveCount(1);
    await expect(ruleTable).toContainText('203.0.113.10');
    await expect(ruleTable).not.toContainText('198.51.100.7');
    await page.getByLabel('Filter by rule state').selectOption('');
    await expect(ruleTable.locator('tbody tr')).toHaveCount(2);
  });
});
