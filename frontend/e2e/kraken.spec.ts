import { test, expect, request as apiRequest } from '@playwright/test';
import { createHmac } from 'node:crypto';
import { openPage } from './nav';

// Opt-in compose smoke test:
//   E2E_KRAKEN=1 E2E_BASE_URL=http://localhost:13000 E2E_NO_SERVER=1 \
//   E2E_EMAIL=... E2E_PASSWORD=... npx playwright test e2e/kraken.spec.ts
//
// It verifies the whole vertical: Aegis page -> short-lived SSO assertion ->
// separate Kraken UI, while every cross-origin request is aborted. Only the
// configured E2E origin is allowed, so an SSO link to another host/port fails.
const enabled = process.env.E2E_KRAKEN === '1';
const baseHost = new URL(process.env.E2E_BASE_URL ?? 'http://localhost:5173').host;

async function seedKrakenIngest() {
  const baseURL = process.env.E2E_BASE_URL ?? 'http://localhost:5173';
  const key = process.env.E2E_KRAKEN_INGEST_KEY ?? '';
  const secret = process.env.E2E_KRAKEN_INGEST_SECRET ?? '';
  const internalKey = process.env.E2E_KRAKEN_INTERNAL_API_KEY ?? '';
  if (!key || !secret) throw new Error('E2E_KRAKEN_INGEST_KEY/E2E_KRAKEN_INGEST_SECRET non impostati: impossibile seminare un evento Kraken reale');
  if (!internalKey) throw new Error('E2E_KRAKEN_INTERNAL_API_KEY non impostato: impossibile seminare un evento sensore Kraken reale');
  const stamp = `${Date.now()}-${Math.floor(Math.random() * 10000)}`;
  const eventId = `kraken:e2e:${stamp}:ssh`;
  const body = JSON.stringify({
    events: [{
      event_id: eventId,
      occurred_at: new Date().toISOString(),
      host: { hostname: 'kraken-e2e-node', os: 'linux' },
      source: 'kraken',
      category: 'intrusion_attempt',
      action: 'login_attempt',
      outcome: 'failure',
      severity: 'high',
      user: { name: 'root' },
      network: { src_ip: '45.9.20.7', src_port: 51244, dst_ip: '203.0.113.10', dst_port: 22, protocol: 'ssh' },
      process: { command_line: 'uname -a' },
      raw: { sensor: 'ssh', session_id: eventId, threat_level: 'high', iocs: ['45.9.20.7'], context: 'sensor' },
      tags: ['deception', 'kraken'],
    }],
  });
  const signature = createHmac('sha256', secret).update(body).digest('hex');
  const ctx = await apiRequest.newContext({ baseURL, ignoreHTTPSErrors: true, storageState: { cookies: [], origins: [] } });
  try {
    const res = await ctx.post('/api/v1/ingest/kraken', {
      headers: { 'X-Api-Key': key, 'X-Kraken-Signature': `sha256=${signature}`, 'Content-Type': 'application/json' },
      data: body,
    });
    if (res.status() !== 200) throw new Error(`Kraken ingest failed: ${res.status()} ${await res.text()}`);
  } finally {
    await ctx.dispose();
  }
  // Real Kraken sensor ingest so the standalone events page has a synthetic row.
  const sensorCtx = await apiRequest.newContext({ ignoreHTTPSErrors: true, storageState: { cookies: [], origins: [] } });
  try {
    const sensorRes = await sensorCtx.post(`${baseURL}/kraken/api/v1/events/ingest`, {
      headers: { 'X-Internal-API-Key': internalKey, 'Content-Type': 'application/json' },
      data: {
        sensor_type: 'ssh',
        attacker_ip: '203.0.113.45',
        attacker_port: 51000,
        sensor_port: 22,
        session_id: `e2e-kraken-session-${stamp}`,
        username: 'e2e-probe',
        commands: ['uname -a'],
      },
    });
    if (sensorRes.status() !== 201) throw new Error(`Kraken sensor ingest failed: ${sensorRes.status()} ${await sensorRes.text()}`);
  } finally {
    await sensorCtx.dispose();
  }
}

test.describe('kraken vertical', () => {
  test.skip(!enabled, 'E2E_KRAKEN non impostato');
  test.use({ ignoreHTTPSErrors: true });
  test.beforeAll(async () => {
    await seedKrakenIngest();
  });

  test('Aegis reads Kraken and opens its UI without external assets', async ({ page, context }) => {
    const external: string[] = [];
    const consoleErrors: string[] = [];
    page.on('console', msg => {
      if (msg.type() === 'error') consoleErrors.push(msg.text());
    });
    await context.route('**/*', route => {
      const url = new URL(route.request().url());
      if (url.protocol === 'about:' || url.host === baseHost) {
        route.continue();
      } else {
        external.push(url.href);
        route.abort();
      }
    });

    await page.goto('/');
    await expect(page.locator('#nav-dashboard')).toBeVisible({ timeout: 20000 });
    const overviewResponse = page.waitForResponse(
      r => r.url().includes('/api/v1/deception/overview') && r.request().method() === 'GET',
    );
    await openPage(page, 'kraken');
    await expect(page.getByRole('heading', { name: 'Kraken Deception' })).toBeVisible({ timeout: 20000 });
    const overview = await (await overviewResponse).json();
    if (overview.events?.length) {
      await expect(page.getByText(overview.events[0].src_ip, { exact: true }).first()).toBeVisible({ timeout: 20000 });
    } else {
      await expect(page.getByText('No Kraken events ingested in the last 24 hours.')).toBeVisible();
    }
    await expect(page.getByText(/\[KRAKEN\]/).first()).toBeVisible({ timeout: 20000 });

    // Local Tailwind runtime must actually style the page (no CDN fallback).
    const cardBackground = await page.locator('.card').first().evaluate(
      el => getComputedStyle(el).backgroundColor,
    );
    expect(cardBackground).not.toBe('rgba(0, 0, 0, 0)');

    const ssoResponsePromise = page.waitForResponse(
      r => r.url().endsWith('/api/v1/deception/token') && r.request().method() === 'POST',
    );
    const [kraken, , ssoResponse] = await Promise.all([
      context.waitForEvent('page', { timeout: 20000 }),
      page.getByTestId('open-kraken').click(),
      ssoResponsePromise,
    ]);
    expect(ssoResponse.status()).toBe(200);
    const sso = await ssoResponse.json();
    const expectedBase = (process.env.E2E_BASE_URL ?? 'http://localhost:5173').replace(/\/$/, '');
    expect(sso.sso_url).toBe(`${expectedBase}/kraken/sso`);
    await kraken.waitForLoadState('domcontentloaded');
    await expect(kraken).toHaveURL(/\/kraken\/$/, { timeout: 20000 });
    await expect(kraken.getByText('Dashboard', { exact: true }).first()).toBeVisible({ timeout: 20000 });
    await expect(kraken.locator('#activation-panel')).toBeVisible({ timeout: 20000 });
    await expect(kraken.locator('#activation-status')).not.toContainText('Loading', { timeout: 20000 });
    await expect(kraken.locator('#activation-cost')).toContainText('MB RAM');

    // Secondary pages must boot from local scripts too (no inline JS).
    const eventsResponsePromise = kraken.waitForResponse(
      r => r.url().includes('/api/v1/events') && r.request().method() === 'GET',
    );
    await kraken.getByRole('link', { name: 'Attack Events' }).click();
    await expect(kraken).toHaveURL(/\/kraken\/events$/, { timeout: 20000 });
    expect((await eventsResponsePromise).status()).toBe(200);
    await expect(kraken.getByRole('heading', { name: 'Attack Events' })).toBeVisible({ timeout: 20000 });
    await expect(kraken.locator('main table tbody tr').first()).toBeVisible({ timeout: 20000 });
    await expect(kraken.locator('main table tbody tr').first().locator('td').nth(1))
      .not.toBeEmpty({ timeout: 20000 });
    await kraken.getByRole('link', { name: 'Plugins' }).click();
    await expect(kraken.getByRole('heading', { name: 'Plugin Manager' })).toBeVisible({ timeout: 20000 });
    await kraken.getByRole('link', { name: 'Reports' }).click();
    await expect(kraken.getByRole('heading', { name: 'Professional Reports' })).toBeVisible({ timeout: 20000 });

    const krakenBg = await kraken.locator('body').evaluate(el => getComputedStyle(el).backgroundColor);
    expect(krakenBg).not.toBe('rgba(0, 0, 0, 0)');
    expect(external, `external requests attempted: ${external.join('; ')}`).toEqual([]);
    expect(consoleErrors.filter(e => /Content Security Policy|Refused to load/i.test(e))).toEqual([]);
  });

  test('event drill-through returns to the Kraken events page', async ({ page, context }) => {
    await page.goto('/');
    await expect(page.locator('#nav-dashboard')).toBeVisible({ timeout: 20000 });
    await openPage(page, 'kraken');
    await expect(page.getByRole('heading', { name: 'Kraken Deception' })).toBeVisible({ timeout: 20000 });
    await expect(page.getByTestId('open-kraken')).toBeEnabled();

    // Select the first ingested event and open it in Kraken with context.
    await page.getByTestId('kraken-events-table').locator('tbody tr').first().click();
    await expect(page.getByTestId('kraken-event-open')).toBeVisible({ timeout: 10000 });
    const [kraken] = await Promise.all([
      context.waitForEvent('page', { timeout: 20000 }),
      page.getByTestId('kraken-event-open').click(),
    ]);
    await kraken.waitForLoadState('domcontentloaded');
    await expect(kraken).toHaveURL(/\/kraken\/events$/, { timeout: 20000 });
    await expect(kraken.getByRole('heading', { name: 'Attack Events' })).toBeVisible({ timeout: 20000 });
    await kraken.close();
  });
});
