import { test, expect } from '@playwright/test';
import { openPage } from './nav';

// Live test against the real Brain/Postgres/Redis stack. No route mocks.
// Run explicitly:
//   E2E_LIVE_SENTINELX=1 E2E_BASE_URL=http://localhost:13000 E2E_NO_SERVER=1 \
//   npx playwright test e2e/live-sentinelx.spec.ts
// Optional: E2E_LIVE_SENTINELX_INDICATOR=45.33.32.200 asserts the automatic
// verdict + draft proposal for that indicator are visible.

const EXPECTED_INDICATOR = process.env.E2E_LIVE_SENTINELX_INDICATOR ?? '';

test.describe('live SentinelX automatic engine', () => {
  test.skip(process.env.E2E_LIVE_SENTINELX !== '1', 'E2E_LIVE_SENTINELX non impostato');

  test('automatic status, rule toggle persistence and verdicts/proposals render live', async ({ page }) => {
    const rulesResponse = page.waitForResponse((response) => (
      response.url().endsWith('/api/v1/sentinelx/rules') && response.request().method() === 'GET'
    ));
    await page.goto('/');
    await expect(page.locator('#nav-dashboard')).toBeVisible({ timeout: 20000 });
    await openPage(page, 'sentinel');
    await expect(page.getByTestId('sentinel-automatic')).toBeVisible();
    await expect(page.getByTestId('sentinel-rules')).toBeVisible();
    await expect(page.getByTestId('sentinel-provider-status')).toBeVisible();
    await expect(page.getByTestId('sentinel-verdicts')).toBeVisible();
    await expect(page.getByTestId('sentinel-proposals')).toBeVisible();
    await expect(page.getByTestId('sentinel-provider-status')).toContainText(/virustotal/i);
    await expect(page.getByTestId('sentinel-provider-status')).toContainText(/abuseipdb/i);
    await expect(page.getByTestId('sentinel-provider-status')).toContainText(/shodan/i);

    const rules = await rulesResponse;
    expect(rules.status()).toBe(200);
    const body = await rules.json();
    expect(body.rules.map((rule: { id: string }) => rule.id)).toEqual(
      expect.arrayContaining([
        'SX-IP-MALICIOUS', 'SX-IP-SUSPICIOUS', 'SX-DOMAIN-MALICIOUS', 'SX-DOMAIN-SUSPICIOUS',
      ]),
    );

    // Toggle a rule off, reload to prove AppSetting persistence, then restore.
    const toggle = page.getByTestId('sentinel-rule-toggle-SX-IP-SUSPICIOUS');
    await expect(toggle).toHaveAttribute('aria-pressed', 'true');
    const offResp = page.waitForResponse((response) => (
      response.url().endsWith('/api/v1/sentinelx/rules/SX-IP-SUSPICIOUS')
      && response.request().method() === 'PATCH'
    ));
    await toggle.click();
    expect((await offResp).status()).toBe(200);
    await expect(toggle).toHaveAttribute('aria-pressed', 'false');
    await expect(toggle).toHaveText('DISABLED');
    await page.reload();
    await expect(page.locator('#nav-dashboard')).toBeVisible({ timeout: 20000 });
    await openPage(page, 'sentinel');
    await expect(page.getByTestId('sentinel-rules')).toBeVisible();
    await expect(page.getByTestId('sentinel-rule-toggle-SX-IP-SUSPICIOUS')).toHaveAttribute('aria-pressed', 'false');
    const onResp = page.waitForResponse((response) => (
      response.url().endsWith('/api/v1/sentinelx/rules/SX-IP-SUSPICIOUS')
      && response.request().method() === 'PATCH'
    ));
    await page.getByTestId('sentinel-rule-toggle-SX-IP-SUSPICIOUS').click();
    expect((await onResp).status()).toBe(200);
    await expect(page.getByTestId('sentinel-rule-toggle-SX-IP-SUSPICIOUS')).toHaveAttribute('aria-pressed', 'true');

    if (EXPECTED_INDICATOR) {
      const proposal = page.locator('[data-testid^="sentinel-proposal-"]', { hasText: EXPECTED_INDICATOR }).first();
      await expect(proposal).toBeVisible({ timeout: 10000 });
      await expect(proposal).toContainText(/proposed/i);
      const verdict = page.locator('[data-testid="sentinel-verdicts"] > div', { hasText: EXPECTED_INDICATOR }).first();
      await expect(verdict).toBeVisible();
      await proposal.getByRole('button', { name: /Open (Firewall|DNS)/ }).click();
      await expect(page.getByTestId('policy-rules-table')).toBeVisible({ timeout: 15000 });
    }
  });
});
