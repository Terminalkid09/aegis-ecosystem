import { test, expect } from '@playwright/test';
import { openPage, waitForAuthRecovery } from './nav';
import { getSharedAgent } from './real-agent';

// Guided filters and flow readability on the Firewall page, exercised against
// the real Brain API: NETWORK_FLOW observations are ingested through
// /api/v1/telemetry/report, firewall rules are created through /api/v1/firewall/rules.
// No product API is mocked.
const EMAIL = process.env.E2E_EMAIL ?? '';
const PASSWORD = process.env.E2E_PASSWORD ?? '';

test.describe('firewall flow filters', () => {
  test.skip(!EMAIL || !PASSWORD, 'E2E_EMAIL/E2E_PASSWORD non impostati');

  test('guided filters narrow flows and rules, and clear restores them', async ({ page }) => {
    test.setTimeout(120_000);
    await page.goto('/');
    await waitForAuthRecovery(page);

    const agent = await getSharedAgent(page, 'e2e-flows');
    const host = agent.hostname;
    const stamp = Date.now().toString(36);
    // Unique source IP keeps the seeded flows isolated from other real data.
    const srcIp = `198.18.${Math.floor(Math.random() * 200) + 1}.${Math.floor(Math.random() * 200) + 10}`;
    // Small future offset keeps these five synthetic records in the newest
    // page even when a live host agent is emitting real flows concurrently.
    const baseMs = Date.now() + 3_600_000;
    const nowIso = new Date(baseMs).toISOString();
    const laterIso = new Date(baseMs + 5000).toISOString();
    const flows = [
      { flow_id: `f-${stamp}-1`, timestamp: nowIso, src_ip: '127.0.0.1', src_port: 51000, dst_ip: '127.0.0.1', dst_port: 8080, flow_proto: 'tcp', direction: 'inbound', flow_state: 'closed', flow_bytes: 0, flow_packets: 0, owner_process: `healthcheck-${stamp}`, dns_qname: null, flow_sensor: 'conntrack', flow_truncated: false },
      { flow_id: `f-${stamp}-2`, timestamp: nowIso, src_ip: srcIp, src_port: 51244, dst_ip: '203.0.113.10', dst_port: 443, flow_proto: 'tcp', direction: 'outbound', flow_state: 'established', flow_bytes: 4096, flow_packets: 12, owner_process: `curl-${stamp}`, dns_qname: `ads-${stamp}.example`, flow_sensor: 'conntrack', flow_truncated: false },
      { flow_id: `f-${stamp}-2`, timestamp: laterIso, src_ip: srcIp, src_port: 51244, dst_ip: '203.0.113.10', dst_port: 443, flow_proto: 'tcp', direction: 'outbound', flow_state: 'closed', flow_bytes: 8192, flow_packets: 20, owner_process: `curl-${stamp}`, dns_qname: null, flow_sensor: 'conntrack', flow_truncated: false },
      { flow_id: `f-${stamp}-5`, timestamp: nowIso, src_ip: srcIp, src_port: null, dst_ip: '198.51.100.20', dst_port: null, flow_proto: 'tcp', direction: 'unknown', flow_state: 'established', flow_bytes: null, flow_packets: null, owner_process: `svchost-${stamp}.exe`, dns_qname: null, flow_sensor: 'proc', flow_truncated: false },
      { flow_id: `f-${stamp}-3`, timestamp: nowIso, src_ip: srcIp, src_port: 5353, dst_ip: '198.51.100.53', dst_port: 53, flow_proto: 'udp', direction: 'outbound', flow_state: null, flow_bytes: 512, flow_packets: 4, owner_process: `resolver-${stamp}`, dns_qname: null, flow_sensor: 'conntrack', flow_truncated: false },
    ];
    const postedFlows = await page.evaluate(async ({ agentId, secret, hostname, rows }) => {
      let ok = 0;
      for (const row of rows) {
        const res = await fetch('/api/v1/telemetry/report', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Agent-Id': agentId,
            Authorization: `Bearer ${secret}`,
          },
          body: JSON.stringify({
            agentId,
            hostname,
            os: 'linux',
            eventType: 'NETWORK_FLOW',
            ...row,
          }),
        });
        if (res.ok) ok += 1;
      }
      return ok;
    }, { agentId: agent.agent_id, secret: agent.agent_secret, hostname: host, rows: flows });
    expect(postedFlows).toBe(5);

    // Firewall rules for the guided rule filters (state + free-text search).
    const reasonToken = `e2e-flow-filter-${stamp}`;
    const proposedIp = `198.18.${srcIp.split('.')[2]}.${Number(srcIp.split('.')[3]) + 1}`;
    const ruleResult = await page.evaluate(async ({ proposedIp, reasonToken }) => {
      const created: string[] = [];
      const statuses: number[] = [];
      for (const [value, scope] of [['203.0.113.10', 'egress'], [proposedIp, 'ingress']]) {
        const res = await fetch('/api/v1/firewall/rules', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            action: 'block',
            selector: 'ip',
            value,
            scope,
            ttl_s: 300,
            reason: `${reasonToken} block ${value}`,
            provider: 'nftables',
          }),
        });
        statuses.push(res.status);
        if (res.ok) {
          const body = await res.json();
          created.push(String(body.id));
        }
      }
      if (created[1]) {
        const approve = await fetch(`/api/v1/firewall/rules/${encodeURIComponent(created[1])}/approve`, { method: 'POST' });
        statuses.push(approve.status);
      }
      return { created, statuses };
    }, { proposedIp, reasonToken });
    expect(ruleResult.statuses).toEqual([201, 201, 200]);

    await openPage(page, 'firewall');
    await expect(page.getByRole('heading', { name: /Firewall Policy/ })).toBeVisible({ timeout: 15000 });

    const flowTable = page.getByTestId('policy-flows-table');
    // Narrow the server-side flow query to the flows created above. The
    // loopback healthcheck row is deliberately excluded by src_ip.
    await page.getByLabel('Filter source IP').fill(srcIp);
    await expect(flowTable.locator('tbody tr')).toHaveCount(4, { timeout: 15000 });
    // Null counters stay unknown: no zero-traffic badge, no invented
    // wildcard port; both f-2 updates stay visible; direction unknown
    // is not forced into inbound/outbound.
    await expect(flowTable).not.toContainText(`healthcheck-${stamp}`);
    await expect(flowTable).not.toContainText('loopback');
    await expect(flowTable).toContainText('unknown');
    await expect(flowTable).toContainText('4.0 KB');
    await expect(flowTable).toContainText('8.0 KB');
    await expect(flowTable.getByText('zero traffic')).toHaveCount(0);

    // Clear the server-side IP filter, then isolate the seeded rows from any
    // other real endpoint traffic with the guided process filter.
    const flowResponse = page.waitForResponse(res =>
      res.url().includes('/api/v1/flows') && res.request().method() === 'GET',
    );
    await page.getByLabel('Filter source IP').fill('');
    await flowResponse;
    await page.getByLabel('Filter by owning process').fill(stamp);
    await expect(flowTable.locator('tbody tr')).toHaveCount(5, { timeout: 15000 });
    await expect(flowTable).toContainText('loopback');
    await expect(flowTable).toContainText('zero traffic');
    await expect(flowTable).toContainText('unknown');
    await expect(flowTable.getByText('zero traffic')).toHaveCount(1);

    // Protocol filter: UDP leaves the loopback TCP row out.
    await page.getByLabel('Filter by protocol').selectOption('udp');
    await expect(flowTable.locator('tbody tr')).toHaveCount(1);
    await expect(flowTable).toContainText('198.51.100.53');
    await expect(flowTable).not.toContainText(`healthcheck-${stamp}`);

    // Loopback-only checkbox: the remaining UDP row has no loopback endpoint.
    await page.getByLabel('Filter by protocol').selectOption('');
    await page.getByLabel('Show loopback flows only').check();
    await expect(flowTable.locator('tbody tr')).toHaveCount(1);
    await expect(flowTable).toContainText(`healthcheck-${stamp}`);

    // Zero-traffic-only narrows to flows with both counters numeric zero;
    // the null-counter Windows flow must not match.
    await page.getByLabel('Show loopback flows only').uncheck();
    await page.getByLabel('Show zero-traffic flows only').check();
    await expect(flowTable.locator('tbody tr')).toHaveCount(1);
    await expect(flowTable).toContainText(`healthcheck-${stamp}`);
    // Direction filter keeps unknown selectable and exact.
    await page.getByLabel('Show zero-traffic flows only').uncheck();
    await page.getByLabel('Filter by direction').selectOption('unknown');
    await expect(flowTable.locator('tbody tr')).toHaveCount(1);
    await expect(flowTable).toContainText(`svchost-${stamp}.exe`);
    await expect(flowTable).not.toContainText(`healthcheck-${stamp}`);
    await page.getByLabel('Filter by direction').selectOption('');
    await page.getByLabel('Show zero-traffic flows only').check();

    // A combination matching nothing is explicit and recoverable.
    await page.getByLabel('Filter by protocol').selectOption('udp');
    await expect(flowTable).toHaveCount(0);
    await expect(page.getByText(/No flows match the current filters/)).toBeVisible();
    await page.getByRole('button', { name: /Clear filters to see all \d+ records/ }).click();
    await expect(page.getByLabel('Filter by owning process')).toHaveValue('');
    await expect(page.getByLabel('Filter source IP')).toHaveValue('');
    // Re-isolate the seeded rows: clear restored both server-side and guided
    // filtering without losing the five ingested records.
    await page.getByLabel('Filter by owning process').fill(stamp);
    await expect(flowTable.locator('tbody tr')).toHaveCount(5, { timeout: 15000 });
    await expect(flowTable).toContainText(`curl-${stamp}`);
    await expect(flowTable).toContainText(`healthcheck-${stamp}`);
    await expect(flowTable).toContainText(`svchost-${stamp}.exe`);
    await expect(flowTable).toContainText(`resolver-${stamp}`);
    await expect(flowTable).toContainText('198.51.100.53');
    await expect(flowTable).toContainText('198.51.100.20');

    // Rule filters: unique reason narrows to the rules created above; state
    // narrows to the still-proposed rule; clearing restores both.
    const ruleTable = page.getByTestId('policy-rules-table');
    await page.getByLabel('Search rules by value, reason or id').fill(reasonToken);
    await expect(ruleTable.locator('tbody tr')).toHaveCount(2);
    await page.getByLabel('Filter by rule state').selectOption('proposed');
    await expect(ruleTable.locator('tbody tr')).toHaveCount(1);
    // The second rule was approved above; the first one is still proposed.
    await expect(ruleTable).toContainText('203.0.113.10');
    await expect(ruleTable).not.toContainText(proposedIp);
    await page.getByLabel('Filter by rule state').selectOption('');
    await expect(ruleTable.locator('tbody tr')).toHaveCount(2);
  });
});
