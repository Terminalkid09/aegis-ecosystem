import { test, expect } from '@playwright/test'
import { openPage, waitForAuthRecovery } from './nav'

test.describe('UI-E6 accessibility smoke on SOC views', () => {
  test('skip link, landmarks, keyboard focus and accessible names on Alerts and Fleet', async ({ page }) => {
    await page.goto('/')
    await waitForAuthRecovery(page)
    const skip = page.getByRole('link', { name: 'Skip to main content' })
    await expect(skip).toBeVisible()
    await skip.focus()
    await expect(skip).toBeFocused()
    await expect(page.locator('main#main-content')).toBeVisible()
    await expect(page.getByRole('navigation', { name: 'Primary' })).toBeVisible()

    await openPage(page, 'alerts', { keyboard: true })
    await expect(page.getByRole('heading', { name: /Alerts/ })).toBeVisible()
    await expect(page.getByRole('button', { name: 'Refresh alerts' })).toBeVisible()
    const unnamedButtons = await page.locator('main button').evaluateAll((buttons) =>
      buttons.filter((b) => !(b.getAttribute('aria-label') || b.textContent || '').trim()).length,
    )
    expect(unnamedButtons).toBe(0)

    await openPage(page, 'agents', { keyboard: true })
    await expect(page.getByRole('heading', { name: 'Fleet' })).toBeVisible()
    await expect(page.getByRole('button', { name: 'Refresh' })).toBeVisible()
  })

  test('390x844 mobile drawer opens with the keyboard, closes and exposes the same SOC navigation', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 })
    await page.goto('/')
    await waitForAuthRecovery(page)
    const openNav = page.getByRole('button', { name: 'Open navigation' })
    await expect(openNav).toBeVisible()
    await openNav.focus()
    await page.keyboard.press('Enter')
    const sidebar = page.locator('#app-sidebar')
    await expect(sidebar).toHaveClass(/translate-x-0/)
    await expect(page.getByRole('button', { name: 'Close navigation' })).toBeVisible()
    await page.getByRole('button', { name: 'Close navigation' }).click()
    await expect(sidebar).toHaveClass(/(^|\s)-translate-x-full(\s|$)/)
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
    expect(overflow).toBeLessThanOrEqual(1)
  })
})
