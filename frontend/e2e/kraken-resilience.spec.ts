import { test, expect } from '@playwright/test'
import { openPage, waitForAuthRecovery } from './nav'

// Opt-in real-backend test for the degraded state while the Kraken service is
// stopped but Aegis (Brain + frontend) is running:
//   docker compose ... stop aegis-kraken
//   E2E_KRAKEN_DOWN=1 E2E_NO_SERVER=1 E2E_BASE_URL=... npx playwright test e2e/kraken-resilience.spec.ts
// It checks that Aegis stays usable and that the Kraken cockpit does not offer
// an enabled-but-unreachable service as ready to open.
const enabled = process.env.E2E_KRAKEN_DOWN === '1'

test.describe('Kraken service down: Aegis remains usable', () => {
  test.skip(!enabled, 'E2E_KRAKEN_DOWN non impostato')

  test('Aegis pages load and Kraken reports unreachable instead of offering a dead SSO link', async ({ page }) => {
    const pageErrors: string[] = []
    page.on('pageerror', err => pageErrors.push(String(err)))

    await page.goto('/')
    await waitForAuthRecovery(page)
    await expect(page.locator('#nav-dashboard')).toBeVisible({ timeout: 20000 })
    await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible({ timeout: 20000 })

    const alertsResponse = page.waitForResponse(r => (
      r.url().includes('/api/v1/telemetry/alerts') && r.request().method() === 'GET'
    ))
    await openPage(page, 'alerts')
    expect((await alertsResponse).status()).toBe(200)
    await expect(page.getByRole('heading', { name: /Alerts/ })).toBeVisible({ timeout: 15000 })
    await expect(page.getByTestId('state-error')).toHaveCount(0)

    const overviewResponse = page.waitForResponse(r => (
      r.url().includes('/api/v1/deception/overview') && r.request().method() === 'GET'
    ))
    const healthResponse = page.waitForResponse(r => (
      r.url().includes('/kraken/api/v1/health')
    ))
    await openPage(page, 'kraken')
    expect((await overviewResponse).status()).toBe(200)
    expect((await healthResponse).status()).toBeGreaterThanOrEqual(500)
    await expect(page.getByRole('heading', { name: 'Kraken Deception' })).toBeVisible({ timeout: 15000 })
    await expect(page.getByTestId('kraken-unreachable')).toBeVisible({ timeout: 15000 })
    await expect(page.getByTestId('kraken-unreachable')).toContainText('Kraken service is unreachable')
    await expect(page.getByTestId('kraken-unreachable')).toContainText('Aegis console remains available')
    await expect(page.getByTestId('open-kraken')).toBeDisabled()
    await expect(page.getByTestId('open-kraken')).toHaveAttribute('aria-describedby', 'kraken-unreachable-note')
    await expect(page.getByTestId('kraken-unavailable')).toHaveCount(0)

    // The rest of the console still works after the degraded Kraken page.
    await openPage(page, 'rules')
    await expect(page.getByRole('heading', { name: /Rules/ })).toBeVisible({ timeout: 15000 })
    await expect(page.getByText('This view hit an error')).toHaveCount(0)
    expect(pageErrors).toEqual([])
  })
})
