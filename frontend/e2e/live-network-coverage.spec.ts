import { test, expect } from '@playwright/test';
import { openPage } from './nav';

// Live test against the real Brain/Postgres/Redis stack. No route mocks.
// Run explicitly:
//   E2E_LIVE_NETWORK_COVERAGE=1 E2E_BASE_URL=http://localhost:13000 E2E_NO_SERVER=1 \
//   npx playwright test e2e/live-network-coverage.spec.ts --project=chromium

test.describe('live Firewall/DNS coverage cards', () => {
  test.skip(process.env.E2E_LIVE_NETWORK_COVERAGE !== '1', 'E2E_LIVE_NETWORK_COVERAGE non impostato');

  test('Firewall and DNS pages show live detection rules and capabilities', async ({ page }) => {
    await page.goto('/');
    await expect(page.locator('#nav-dashboard')).toBeVisible({ timeout: 20000 });

    const firewallApi = page.waitForResponse((response) => (
      response.url().endsWith('/api/v1/detections/network-coverage')
      && response.request().method() === 'GET'
    ));
    await openPage(page, 'firewall');
    const firewallResponse = await firewallApi;
    expect(firewallResponse.status()).toBe(200);
    await expect(page.getByTestId('firewall-coverage')).toBeVisible();
    await expect(page.getByTestId('firewall-coverage-rules')).toContainText(
      'Flow To Non-Standard Command And Control Port',
    );
    await expect(page.getByTestId('firewall-coverage-rules')).toContainText(
      'Firewall Denied Connection To Remote Administration Port',
    );
    await expect(page.getByTestId('firewall-coverage-rules')).toContainText('SX-IP-MALICIOUS');
    await expect(page.getByTestId('firewall-coverage-rules')).toContainText('T1571');
    await expect(page.getByTestId('firewall-coverage-capabilities')).toContainText(
      /SentinelX automatic draft firewall proposals/i,
    );
    await expect(page.getByTestId('firewall-coverage-capabilities')).toContainText(
      /Live NETWORK_FLOW Sigma and correlation detections/i,
    );

    await openPage(page, 'dns');
    await expect(page.getByTestId('dns-coverage')).toBeVisible();
    await expect(page.getByTestId('dns-coverage-rules')).toContainText(
      'Flow DNS Query With Suspiciously Long Label',
    );
    await expect(page.getByTestId('dns-coverage-rules')).toContainText(
      'DNS TXT Query With Long Encoded Label',
    );
    await expect(page.getByTestId('dns-coverage-rules')).toContainText('SX-DOMAIN-MALICIOUS');
    await expect(page.getByTestId('dns-coverage-rules')).toContainText('T1071.004');
    await expect(page.getByTestId('dns-coverage-capabilities')).toContainText(
      /SentinelX automatic draft DNS proposals/i,
    );
    await expect(page.getByTestId('dns-coverage-capabilities')).toContainText(
      /Zeek DNS parser/i,
    );
  });
});
