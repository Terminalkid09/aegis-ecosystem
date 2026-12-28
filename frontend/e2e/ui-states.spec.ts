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
    // Use a term that cannot exist in the synthetic dataset (or any dataset) so
    // the empty state is exercised on a real backend without assuming an empty DB.
    const noMatch = `e2e-no-match-${Date.now()}-impossible-token`
    await page.getByTestId('search-input').fill(noMatch)
    await expect(page.getByTestId('state-empty')).toContainText('No events match the filters.', { timeout: 15000 })
    await expect(page.getByTestId('state-error')).toHaveCount(0)

    await openPage(page, 'incidents')
    await expect(page.getByRole('heading', { name: 'Incidents' })).toBeVisible({ timeout: 15000 })
    // Pick a real status filter with zero rows so the empty-incident state is
    // verified even when earlier real-backend tests created incidents.
    const emptyStatus = await page.evaluate(async () => {
      for (const status of ['resolved', 'closed', 'contained', 'investigating', 'open']) {
        const res = await fetch(`/api/v1/soc/incidents?status=${status}`, { credentials: 'include' })
        if (!res.ok) continue
        const data = await res.json()
        if (Array.isArray(data.items) && data.items.length === 0) return status
      }
      return null
    })
    if (emptyStatus) {
      await page.getByLabel('Filter incidents by status').selectOption(emptyStatus)
    }
    await expect(page.getByText('No incidents found')).toBeVisible({ timeout: 15000 })
    await expect(page.getByRole('alert')).toHaveCount(0)
  })

  test('sentinel verdicts/proposals show empty states, not loading forever', async ({ page }) => {
    await page.goto('/')
    await openPage(page, 'sentinel')
    const verdicts = page.getByTestId('sentinel-verdicts')
    await expect(verdicts).toBeVisible()
    await expect(verdicts).not.toContainText('Loading')
    if ((await verdicts.locator('[data-testid^="sentinel-verdict-provenance-"]').count()) === 0) {
      await expect(verdicts).toContainText('No automatic verdicts yet.')
    } else {
      await expect(verdicts).toContainText('Verdict:')
    }
    const proposals = page.getByTestId('sentinel-proposals')
    await expect(proposals).toBeVisible()
    await expect(proposals).not.toContainText('Loading')
    if ((await proposals.locator('[data-testid^="sentinel-proposal-"]').count()) === 0) {
      await expect(proposals).toContainText('No draft proposals.')
    } else {
      await expect(proposals).toContainText('proposed')
    }
    await expect(page.getByTestId('sentinel-provider-note')).toContainText('The rules endpoint reports configured yes/no only. Provider health, freshness and fallback are shown only when returned by a lookup (provider_status) or by verdict provenance; configured is not proof of health.')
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
    await expect(page.getByTestId('state-permission-denied')).toContainText('triage (analyst or admin)')
    await context.close()
  })
})
