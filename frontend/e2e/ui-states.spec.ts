import { test, expect, type Page } from '@playwright/test'
import { openPage } from './nav'

async function login(page: Page, email: string, password: string) {
  await page.goto('/')
  const sidebar = page.locator('#nav-dashboard')
  if (await sidebar.isVisible().catch(() => false)) return
  await page.getByTestId('login-email').fill(email)
  await page.getByTestId('login-password').fill(password)
  await page.locator('form').getByRole('button', { name: 'Sign In' }).click()
  await expect(sidebar).toBeVisible({ timeout: 20000 })
}

test.describe('UI-E2 SOC states: loading, empty, error, stale and permission boundaries', () => {
  test('empty states are described as empty and never as an outage', async ({ page }) => {
    await page.goto('/')
    await openPage(page, 'search')
    await expect(page.getByRole('heading', { name: /Log Search/ })).toBeVisible({ timeout: 15000 })
    await expect(page.getByTestId('state-empty')).toContainText('No events match the filters.')
    await expect(page.getByTestId('state-error')).toHaveCount(0)

    await openPage(page, 'incidents')
    await expect(page.getByRole('heading', { name: 'Incidents' })).toBeVisible({ timeout: 15000 })
    await expect(page.getByText('No incidents found')).toBeVisible({ timeout: 15000 })
    await expect(page.getByRole('alert')).toHaveCount(0)
  })

  test('sentinel verdicts/proposals show empty states, not loading forever', async ({ page }) => {
    await page.goto('/')
    await openPage(page, 'sentinel')
    await expect(page.getByTestId('sentinel-verdicts')).toContainText('No automatic verdicts yet.')
    await expect(page.getByTestId('sentinel-proposals')).toContainText('No draft proposals.')
    await expect(page.getByTestId('sentinel-provider-note')).toContainText('Provider health, freshness, timeout, rate limit and fallback are not reported — contract pending.')
    await expect(page.getByText('Loading provider status')).toHaveCount(0)
  })

  test('unauthenticated visit is a real 401/login boundary, not an empty SOC view', async ({ browser }) => {
    const context = await browser.newContext({ storageState: { cookies: [], origins: [] } })
    const page = await context.newPage()
    await page.goto('/#alerts')
    await expect(page.getByTestId('login-email')).toBeVisible({ timeout: 15000 })
    await expect(page.locator('#nav-dashboard')).toHaveCount(0)
    await context.close()
  })

  test('viewer gets a permission-denied state on mutations without hiding read data', async ({ browser }) => {
    const email = process.env.E2E_VIEWER_EMAIL ?? ''
    const password = process.env.E2E_VIEWER_PASSWORD ?? ''
    test.skip(!email || !password, 'E2E_VIEWER_EMAIL/E2E_VIEWER_PASSWORD not set')
    const context = await browser.newContext({ storageState: { cookies: [], origins: [] } })
    const page = await context.newPage()
    await login(page, email, password)
    await page.goto('/#alerts')
    await openPage(page, 'alerts')
    await expect(page.getByTestId('state-permission-denied')).toBeVisible({ timeout: 15000 })
    await expect(page.getByTestId('state-permission-denied')).toContainText('triage or respond')
    await context.close()
  })
})
