import { test, expect } from '@playwright/test';
import * as dgram from 'node:dgram';

// Live tests against a running stack. No route mocks: every request reaches the
// real Brain, Postgres, Redis and dnsmasq. Run explicitly:
//   E2E_LIVE_POLICY=1 E2E_BASE_URL=http://localhost:13000 E2E_NO_SERVER=1 \
//   npx playwright test e2e/live-policy.spec.ts

const DNS_HOST = process.env.E2E_LIVE_DNS_HOST ?? '127.0.0.1';
const DNS_PORT = Number(process.env.E2E_LIVE_DNS_PORT ?? '15353');

function skipName(buf: Buffer, start: number): number {
  let pos = start;
  while (pos < buf.length) {
    const len = buf[pos];
    if (len === 0) return pos + 1;
    if ((len & 0xc0) === 0xc0) return pos + 2;
    pos += 1 + len;
  }
  return pos;
}

function dnsQuery(name: string): Promise<{ rcode: number; a: string | null }> {
  return new Promise((resolve, reject) => {
    const labels = name.split('.').filter(Boolean);
    const size = 12 + labels.reduce((total, label) => total + label.length + 1, 0) + 1 + 4;
    const query = Buffer.alloc(size);
    query.writeUInt16BE(0x4242, 0);
    query.writeUInt16BE(0x0100, 2);
    query.writeUInt16BE(1, 4);
    let offset = 12;
    for (const label of labels) {
      query.writeUInt8(label.length, offset);
      offset += 1;
      query.write(label, offset, 'ascii');
      offset += label.length;
    }
    query.writeUInt8(0, offset);
    offset += 1;
    query.writeUInt16BE(1, offset);
    offset += 2;
    query.writeUInt16BE(1, offset);

    const socket = dgram.createSocket('udp4');
    const timer = setTimeout(() => {
      socket.close();
      reject(new Error(`DNS query timed out for ${name}`));
    }, 3000);
    socket.on('error', (error) => {
      clearTimeout(timer);
      socket.close();
      reject(error);
    });
    socket.on('message', (message) => {
      clearTimeout(timer);
      socket.close();
      const rcode = message[3] & 0x0f;
      const questions = message.readUInt16BE(4);
      const answers = message.readUInt16BE(6);
      let cursor = 12;
      for (let i = 0; i < questions; i += 1) cursor = skipName(message, cursor) + 4;
      let a: string | null = null;
      for (let i = 0; i < answers; i += 1) {
        cursor = skipName(message, cursor);
        const type = message.readUInt16BE(cursor);
        cursor += 8;
        const rdlength = message.readUInt16BE(cursor);
        cursor += 2;
        if (type === 1 && rdlength === 4) {
          a = [...message.subarray(cursor, cursor + 4)].join('.');
        }
        cursor += rdlength;
      }
      resolve({ rcode, a });
    });
    socket.send(query, DNS_PORT, DNS_HOST);
  });
}

test.describe('live policy stack', () => {
  test.skip(process.env.E2E_LIVE_POLICY !== '1', 'E2E_LIVE_POLICY non impostato');

  test('DNS sinkhole rule: propose, dry-run, approve, apply, live resolver, rollback', async ({ page }) => {
    const domain = 'example.com';
    const reason = `Live E2E sinkhole ${Date.now()}`;
    const baseline = await dnsQuery(domain);
    expect(baseline.rcode, 'baseline example.com must resolve before the rule').toBe(0);
    expect(baseline.a, 'baseline must not already be sinkholed').not.toBe('0.0.0.0');

    await page.goto('/');
    await expect(page.locator('#nav-dns')).toBeVisible();
    await page.locator('#nav-dns').click();
    await expect(page.getByTestId('dns-rule-form')).toBeVisible();

    await page.getByLabel('DNS action').selectOption('sinkhole');
    await page.getByLabel('DNS selector').selectOption('domain');
    await page.getByLabel('Domain', { exact: true }).fill(domain);
    await page.getByLabel('Reason', { exact: true }).fill(reason);
    const createResponse = page.waitForResponse((response) => (
      response.url().endsWith('/api/v1/dns/rules') && response.request().method() === 'POST'
    ));
    await page.getByRole('button', { name: 'Propose DNS rule' }).click();
    const created = await createResponse;
    expect(created.status()).toBe(201);
    const rule = await created.json();
    const ruleId = String(rule.id);

    const row = page.locator('[data-testid="policy-rules-table"] tbody tr', { hasText: reason }).first();
    await expect(row).toBeVisible();
    await row.click();
    await expect(page.getByTestId('policy-rule-detail')).toContainText(ruleId);

    const dryRunResponse = page.waitForResponse((response) => (
      response.url().endsWith(`/api/v1/dns/rules/${ruleId}/dry-run`) && response.request().method() === 'POST'
    ));
    await page.getByRole('button', { name: /Dry-run/ }).click();
    expect((await dryRunResponse).status()).toBe(200);
    await expect(page.getByTestId('policy-dry-run-output')).toContainText(`address=/${domain}/`);

    const approveResponse = page.waitForResponse((response) => (
      response.url().endsWith(`/api/v1/dns/rules/${ruleId}/approve`) && response.request().method() === 'POST'
    ));
    await page.getByRole('button', { name: 'Approve' }).click();
    expect((await approveResponse).status()).toBe(200);
    await expect(page.getByRole('button', { name: 'Apply' })).toBeVisible();

    let applied = false;
    try {
      const applyResponse = page.waitForResponse((response) => (
        response.url().endsWith(`/api/v1/dns/rules/${ruleId}/apply`) && response.request().method() === 'POST'
      ));
      await page.getByRole('button', { name: 'Apply' }).click();
      const appliedResponse = await applyResponse;
      expect(appliedResponse.status()).toBe(200);
      applied = true;
      await expect(row).toContainText('applied');
      await expect.poll(async () => (await dnsQuery(domain)).a, { timeout: 15000 }).toBe('0.0.0.0');
    } finally {
      if (applied) {
        const rollbackResponse = page.waitForResponse((response) => (
          response.url().endsWith(`/api/v1/dns/rules/${ruleId}/rollback`) && response.request().method() === 'POST'
        ));
        await page.getByRole('button', { name: 'Rollback' }).click();
        expect((await rollbackResponse).status()).toBe(200);
      } else {
        await page.request.post(`/api/v1/dns/rules/${ruleId}/rollback`).catch(() => undefined);
      }
    }
    await expect(row).toContainText('rolled_back');
    await expect.poll(async () => (await dnsQuery(domain)).a, { timeout: 15000 }).not.toBe('0.0.0.0');
  });

  test('firewall page: endpoint targets use hostnames and dry-run is literal', async ({ page }) => {
    await page.goto('/');
    await expect(page.locator('#nav-firewall')).toBeVisible();
    const targetsResponse = await page.request.get('/api/v1/firewall/targets');
    expect(targetsResponse.status()).toBe(200);
    const targets = await targetsResponse.json();
    const linux = (targets.agents as Array<{ agent_id: string; hostname?: string; os_type?: string }>)
      .find((agent) => String(agent.os_type ?? '').toLowerCase() === 'linux' && agent.hostname);
    expect(linux, 'at least one enrolled Linux endpoint with a hostname').toBeTruthy();

    await page.locator('#nav-firewall').click();
    await expect(page.getByTestId('firewall-page')).toBeVisible();
    const targetSelect = page.getByLabel('Target endpoint or group');
    await expect.poll(async () => targetSelect.locator('option').count(), { timeout: 15000 }).toBeGreaterThan(1);
    const optionText = await targetSelect.locator(`option[value="${linux!.agent_id}"]`).innerText();
    expect(optionText).toContain(linux!.hostname);
    expect(optionText.toLowerCase()).toContain('linux');

    const marker = `198.51.100.55`;
    const reason = `Live E2E firewall dry-run ${Date.now()}`;
    await page.getByLabel('Rule value').fill(marker);
    await page.getByLabel('Scope').selectOption('egress');
    await page.getByLabel('Provider').selectOption('aegis_agent');
    await targetSelect.selectOption(linux!.agent_id);
    await page.getByLabel('Reason', { exact: true }).fill(reason);
    const createResponse = page.waitForResponse((response) => (
      response.url().endsWith('/api/v1/firewall/rules') && response.request().method() === 'POST'
    ));
    await page.getByRole('button', { name: 'Propose rule' }).click();
    const created = await createResponse;
    expect(created.status()).toBe(201);
    const rule = await created.json();
    const ruleId = String(rule.id);
    expect(rule.target_label).toBe(linux!.hostname);

    const row = page.locator('[data-testid="policy-rules-table"] tbody tr', { hasText: reason }).first();
    await expect(row).toBeVisible();
    await expect(row).toContainText(linux!.hostname!);
    await row.click();
    await expect(page.getByTestId('policy-rule-detail')).toContainText(ruleId);

    const dryRunResponse = page.waitForResponse((response) => (
      response.url().endsWith(`/api/v1/firewall/rules/${ruleId}/dry-run`) && response.request().method() === 'POST'
    ));
    await page.getByRole('button', { name: /Dry-run/ }).click();
    expect((await dryRunResponse).status()).toBe(200);
    const output = page.getByTestId('policy-dry-run-output');
    await expect(output).toContainText('POLICY_APPLY');
    await expect(output).toContainText('nft');
    await expect(output).toContainText('comment');
  });

  test('packet capture: UI request, agent pcap upload and browser download', async ({ page }) => {
    const endpointName = process.env.E2E_LIVE_CAPTURE_ENDPOINT ?? '';
    test.skip(!endpointName, 'E2E_LIVE_CAPTURE_ENDPOINT non impostato');
    await page.goto('/');
    await expect(page.locator('#nav-capture')).toBeVisible();
    const targetsResponse = await page.request.get('/api/v1/firewall/targets');
    expect(targetsResponse.status()).toBe(200);
    const targets = await targetsResponse.json();
    const endpoint = (targets.agents as Array<{ agent_id: string; hostname?: string }>)
      .find((agent) => agent.hostname === endpointName);
    expect(endpoint, `enrolled endpoint ${endpointName}`).toBeTruthy();

    await page.locator('#nav-capture').click();
    await expect(page.getByTestId('capture-page')).toBeVisible();
    const agentSelect = page.getByTestId('capture-agent');
    await expect(agentSelect).toBeVisible({ timeout: 15000 });
    await expect.poll(async () => agentSelect.locator(`option[value="${endpoint!.agent_id}"]`).count(), { timeout: 15000 }).toBe(1);
    await agentSelect.selectOption(endpoint!.agent_id);
    await page.getByTestId('capture-iface').fill('lo');
    await page.getByTestId('capture-duration').fill('3');
    const reason = `Live E2E capture ${Date.now()}`;
    await page.getByTestId('capture-reason').fill(reason);
    const createResponse = page.waitForResponse((response) => (
      response.url().endsWith('/api/v1/capture/sessions') && response.request().method() === 'POST'
    ));
    await page.getByTestId('capture-create').click();
    const created = await createResponse;
    expect(created.status()).toBe(201);
    const session = await created.json();
    const sessionId = String(session.id);

    await expect.poll(async () => {
      const response = await page.request.get(`/api/v1/capture/sessions/${sessionId}`);
      if (response.status() !== 200) return `http-${response.status()}`;
      return (await response.json()).state;
    }, { timeout: 35000, intervals: [1000, 1500, 2000] }).toBe('completed');

    await page.reload();
    await expect(page.locator('#nav-capture')).toBeVisible({ timeout: 15000 });
    await page.locator('#nav-capture').click();
    await expect(page.getByTestId('capture-page')).toBeVisible({ timeout: 15000 });
    const row = page.locator('[data-testid="capture-sessions"] tbody tr', { hasText: sessionId }).first();
    await expect(row).toBeVisible({ timeout: 15000 });
    await expect(row).toContainText('completed');
    await row.click();
    await expect(page.getByTestId('capture-detail')).toContainText(sessionId);

    const downloadEvent = page.waitForEvent('download');
    await page.getByTestId('capture-download').click();
    const download = await downloadEvent;
    expect(download.suggestedFilename()).toBe(`${sessionId}.pcap`);
    const downloadPath = await download.path();
    expect(downloadPath).toBeTruthy();
    const fs = await import('node:fs/promises');
    const pcap = await fs.readFile(downloadPath!);
    expect(pcap.length).toBeGreaterThan(24);
    expect([0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1]).toContain(pcap.readUInt32LE(0));
  });

  test('Users & Roles shows the documented permission matrix and audit limit', async ({ page }) => {
    await page.goto('/');
    await expect(page.locator('#nav-users')).toBeVisible();
    await page.locator('#nav-users').click();
    const matrix = page.getByTestId('role-matrix');
    await expect(matrix).toBeVisible({ timeout: 15000 });
    for (const role of ['viewer', 'user', 'auditor', 'responder', 'analyst', 'admin', 'manage', 'audit']) {
      await expect(matrix).toContainText(role);
    }
    await expect(page.getByText(/no route enforces it yet/i)).toBeVisible();
  });
});
