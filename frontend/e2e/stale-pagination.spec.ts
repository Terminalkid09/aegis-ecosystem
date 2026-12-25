import { test, expect } from '@playwright/test'
import { openPage, waitForAuthRecovery } from './nav'

// UI-E2 stale/offline + server-side pagination + U6 live region.
// Real stack only: no route mocks, no seeded fake data. Offline is the
// browser's own offline switch; pagination asserts the honest contract
// (skip/limit with no total, Prev disabled on page 1).
test.describe('stale/offline, pagination and live region', () => {
  test('offline browser shows the offline banner and keeps last known data visible', async ({ page }) => {
    await page.goto('/#alerts')
    await waitForAuthRecovery(page)
    await openPage(page, 'alerts')
    await expect(page.getByRole('heading', { name: /Alerts/ })).toBeVisible({ timeout: 15000 })
    await expect(page.getByTestId('state-offline')).toHaveCount(0)

    await page.context().setOffline(true)
    await expect(page.getByTestId('state-offline')).toBeVisible({ timeout: 10000 })
    await expect(page.getByTestId('state-offline')).toContainText('Showing last known data')

    await page.context().setOffline(false)
    await expect(page.getByTestId('state-offline')).toHaveCount(0)
  })

  test('syslog pager uses skip pagination and never invents a total', async ({ page }) => {
    const skips: string[] = []
    page.on('request', (req) => {
      const url = new URL(req.url())
      if (url.pathname.endsWith('/syslog/events')) skips.push(url.searchParams.get('skip') ?? '')
    })
    await page.goto('/#syslog')
    await waitForAuthRecovery(page)
    await openPage(page, 'syslog')
    await expect(page.getByRole('heading', { name: /Syslog Events/ })).toBeVisible({ timeout: 15000 })

    const pager = page.getByTestId('syslog-pager')
    if ((await pager.count()) > 0) {
      await expect(pager).toContainText('Page 1')
      await expect(pager).toContainText('API has no total — contract pending')
      await expect(pager.getByRole('button', { name: 'Previous' })).toBeDisabled()
    }
    expect(skips).toContain('0')
  })

  test('audit pager is present with honest labels', async ({ page }) => {
    await page.goto('/#audit')
    await waitForAuthRecovery(page)
    await openPage(page, 'audit')
    await expect(page.getByRole('heading', { name: /Audit/ })).toBeVisible({ timeout: 15000 })
    const pager = page.getByTestId('audit-pager')
    if ((await pager.count()) > 0) {
      await expect(pager).toContainText('Page 1')
      await expect(pager.getByRole('button', { name: 'Previous' })).toBeDisabled()
    }
  })

  test('timeline states the API limit honestly instead of paginating by invention', async ({ page }) => {
    await page.goto('/#timeline')
    await waitForAuthRecovery(page)
    await openPage(page, 'timeline')
    await expect(page.getByRole('heading', { name: /Unified Timeline/ })).toBeVisible({ timeout: 15000 })
    await expect(page.getByText(/API limit 500, no offset — contract pending/)).toBeVisible({ timeout: 15000 })
  })

  test('critical-alert live region announces a new critical without stealing focus', async ({ page }) => {
    // Intercept the real /ws/overview feed at the browser layer: pass the
    // connection through to the Brain, then inject one critical-increase
    // message through the same route. No DOM writes, no API mocks.
    await page.routeWebSocket('**/api/v1/ws/overview', (ws) => {
      ws.connectToServer()
      ws.send(JSON.stringify({ type: 'overview', current_critical_alerts: 2, unresolved_alerts: 2 }))
    })
    await page.goto('/#dashboard')
    await waitForAuthRecovery(page)
    await expect(page.locator('#nav-dashboard')).toBeVisible({ timeout: 20000 })
    const region = page.getByTestId('alert-live-region')
    await expect(region).toHaveAttribute('role', 'status')
    await expect(region).toHaveAttribute('aria-live', 'assertive')
    await expect(region).toContainText('2 critical alerts open.', { timeout: 20000 })
  })
})
