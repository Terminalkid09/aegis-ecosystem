import { test, expect, type Page } from '@playwright/test';
import { openPage } from './nav';

// Live Time Machine check: real UI and real Brain API, no route mocks.
const EMAIL = process.env.E2E_EMAIL ?? '';
const PASSWORD = process.env.E2E_PASSWORD ?? '';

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

test.describe('time machine', () => {
  test.skip(!EMAIL || !PASSWORD, 'E2E_EMAIL/E2E_PASSWORD non impostati');

  test('replays a closed window and hands it to AI Chat', async ({ page }) => {
    const failures: string[] = [];
    page.on('response', (res) => {
      if (res.status() >= 400 && !res.url().includes('favicon')) {
        failures.push(`${res.status()} ${new URL(res.url()).pathname}`);
      }
    });

    await login(page);
    await openPage(page, 'timemachine');
    await expect(page.getByRole('heading', { name: 'Time Machine' })).toBeVisible({ timeout: 15000 });
    await expect(page.getByLabel('Time machine point in time')).toBeVisible();
    await expect(page.getByLabel('Time machine window')).toBeVisible();
    await expect(page.getByTestId('time-machine-summary')).toBeVisible();
    await expect(page.getByTestId('time-machine-ask-ai')).toBeVisible();
    await expect(page.getByText('Time Machine could not load this window')).toHaveCount(0);

    await page.getByTestId('time-machine-ask-ai').click();
    await expect(page.getByRole('heading', { name: /AI Security Analyst/ })).toBeVisible({ timeout: 15000 });
    const chip = page.getByTestId('ai-time-context');
    await expect(chip).toBeVisible();
    await expect(chip).toContainText('Time window ending');
    await chip.getByRole('button', { name: 'Clear' }).click();
    await expect(page.getByTestId('ai-time-context')).toHaveCount(0);
    expect(failures, `richieste fallite: ${failures.join('; ')}`).toEqual([]);
  });
});
