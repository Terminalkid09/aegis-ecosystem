import { test, expect } from '@playwright/test'
import { waitForAuthRecovery } from './nav'

test.describe('UI-E3 graphs, timeline and timestamps', () => {
  test('dashboard chart exposes an accessible table and explicit timezone', async ({ page }) => {
    await page.goto('/')
    await waitForAuthRecovery(page)
    const chart = page.getByRole('heading', { name: 'Host telemetry' })
    await expect(chart).toBeVisible({ timeout: 20000 })
    const details = page.locator('details').filter({ hasText: 'Accessible data table' })
    await expect(details).toBeVisible({ timeout: 20000 })
    await details.locator('summary').click()
    const table = details.locator('table')
    await expect(table).toBeVisible()
    await expect(table.locator('caption')).toContainText('Host telemetry chart data')
    await expect(table.locator('tbody tr').first()).toContainText(/%|not collected/)
    await expect(page.getByText('No telemetry data yet', { exact: false })).toHaveCount(0)
  })

  test('timeline keeps detail inline and shows local time plus ISO offset', async ({ page }) => {
    await page.goto('/#timeline')
    await waitForAuthRecovery(page)
    await expect(page.getByRole('heading', { name: 'Unified Timeline' })).toBeVisible({ timeout: 15000 })
    const viewport = page.getByTestId('timeline-viewport')
    await expect(viewport).toBeVisible({ timeout: 15000 })
    await viewport.focus()
    await page.keyboard.press('Enter')
    const detail = page.getByTestId('timeline-detail')
    await expect(detail).toContainText('Event details')
    await expect(detail).toContainText('UTC')
    await expect(detail).toContainText('ISO')
    await page.keyboard.press('Escape')
    await expect(detail).not.toContainText('Open ')
  })

  test('timeline distinguishes empty from error and keeps filters usable', async ({ page }) => {
    await page.goto('/#timeline')
    await waitForAuthRecovery(page)
    await expect(page.getByRole('heading', { name: 'Unified Timeline' })).toBeVisible({ timeout: 15000 })
    await expect(page.getByTestId('timeline-error')).toHaveCount(0)
    await page.getByRole('button', { name: /Telemetry/ }).click()
    await page.getByRole('button', { name: /Telemetry/ }).click()
    await expect(page.getByTestId('timeline-viewport').or(page.getByTestId('timeline-empty'))).toBeVisible()
  })
})
