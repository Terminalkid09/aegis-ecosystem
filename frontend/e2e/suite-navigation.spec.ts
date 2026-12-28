import { test, expect } from '@playwright/test'
import { openPage, waitForAuthRecovery } from './nav'

test.describe('UI-E7 Aegis standalone shell, Kraken boundary and deep links', () => {
  test('Aegis works without Kraken and shows the standalone Kraken state', async ({ page }) => {
    test.skip(process.env.E2E_KRAKEN === '1', 'E2E_KRAKEN=1: stack Kraken attivo, stato standalone non applicabile')
    await page.goto('/')
    await waitForAuthRecovery(page)
    await expect(page.getByTestId('service-identity-aegis')).toBeVisible({ timeout: 15000 })
    await expect(page.getByRole('button', { name: 'Refresh alerts' })).toHaveCount(0)

    await page.getByTestId('service-link-kraken').click()
    await expect(page.getByRole('heading', { name: 'Kraken Deception' })).toBeVisible({ timeout: 15000 })
    await expect(page.getByTestId('kraken-not-enabled')).toBeVisible({ timeout: 15000 })
    await expect(page.locator('[data-testid="open-kraken"]')).toBeDisabled()
    await expect(page.locator('[data-testid="open-kraken"]')).toHaveAttribute('aria-describedby', 'kraken-disabled-note')

    // Aegis navigation must still work while Kraken is not enabled.
    await openPage(page, 'alerts')
    await expect(page.getByRole('heading', { name: /Alerts/ })).toBeVisible({ timeout: 15000 })
  })

  test('deep links, reload and browser history preserve the Aegis page', async ({ page }) => {
    await page.goto('/#alerts')
    await waitForAuthRecovery(page)
    await expect(page.getByRole('heading', { name: /Alerts/ })).toBeVisible({ timeout: 15000 })
    await page.goto('/#timeline')
    await expect(page.getByRole('heading', { name: 'Unified Timeline' })).toBeVisible({ timeout: 15000 })
    await page.reload()
    await expect(page.getByRole('heading', { name: 'Unified Timeline' })).toBeVisible({ timeout: 15000 })
    await openPage(page, 'agents')
    await expect(page.getByRole('heading', { name: 'Fleet' })).toBeVisible({ timeout: 15000 })
    await page.goBack()
    await expect(page.getByRole('heading', { name: 'Unified Timeline' })).toBeVisible({ timeout: 15000 })
    await page.goForward()
    await expect(page.getByRole('heading', { name: 'Fleet' })).toBeVisible({ timeout: 15000 })
  })
})
