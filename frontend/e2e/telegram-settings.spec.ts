import { test, expect, type Page } from '@playwright/test'
import { openPage, waitForAuthRecovery } from './nav'

async function openTelegram(page: Page) {
  await openPage(page, 'settings')
  await page.getByTestId('settings-nav').getByRole('tab', { name: 'Notifications' }).click()
  await expect(page.getByRole('heading', { name: 'Notifications', exact: true })).toBeVisible({ timeout: 15000 })
}

async function login(page: Page, email: string, password: string) {
  await page.goto('/')
  await waitForAuthRecovery(page)
  const sidebar = page.locator('#nav-dashboard')
  if (await sidebar.isVisible().catch(() => false)) return
  await page.getByTestId('login-email').fill(email)
  await page.getByTestId('login-password').fill(password)
  await page.locator('form').getByRole('button', { name: 'Sign In' }).click()
  await expect(sidebar).toBeVisible({ timeout: 20000 })
}

test.describe('UI-E5 Telegram settings', () => {
  test('admin saves, reloads and sees test-send failure; token value is never shown', async ({ page }) => {
    await page.goto('/')
    await waitForAuthRecovery(page)
    await openTelegram(page)
    await expect(page.getByTestId('telegram-token-status')).toContainText(/configured|not configured/)
    // Token must never be rendered as a value, configured or not.
    const body = await page.locator('main').innerText()
    expect(body).not.toMatch(/bot_token\s*[:=]\s*\S+/i)
    expect(body).not.toMatch(/\d{8,}:[A-Za-z0-9_-]{20,}/)

    const original = await page.evaluate(async () => (await (await fetch('/api/v1/telegram/settings')).json()))
    const toggle = page.getByRole('switch', { name: /Enable Telegram notifications/i }).or(
      page.getByRole('checkbox', { name: /Enable Telegram notifications/i }),
    ).first()
    await toggle.click()
    await page.getByRole('button', { name: /^Save$/ }).click()
    await expect(page.getByRole('status').filter({ hasText: 'Telegram settings saved.' })).toBeVisible({ timeout: 10000 })
    await page.reload()
    await openTelegram(page)
    const enabled = await page.evaluate(async () => (await (await fetch('/api/v1/telegram/settings')).json()).enabled)
    expect(enabled).toBe(!original.enabled)

    await page.getByRole('button', { name: 'Send test message' }).click()
    await expect(page.getByRole('status').filter({ hasText: /token|not configured|Test failed|Failed/i })).toBeVisible({ timeout: 15000 })

    await page.evaluate(async (orig) => {
      await fetch('/api/v1/telegram/settings', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          enabled: orig.enabled,
          chat_id: orig.chat_id,
          min_severity: orig.min_severity,
          heartbeat_minutes: orig.heartbeat_minutes,
        }),
      })
    }, original)
  })
})

test.describe('UI-E5 Telegram viewer', () => {
  test.use({ storageState: { cookies: [], origins: [] } })

  test('viewer sees permission denied and cannot send Telegram mutations', async ({ page }) => {
    const email = process.env.E2E_VIEWER_EMAIL ?? ''
    const password = process.env.E2E_VIEWER_PASSWORD ?? ''
    test.skip(!email || !password, 'E2E_VIEWER_EMAIL/E2E_VIEWER_PASSWORD not set')
    await login(page, email, password)
    let mutations = 0
    page.on('request', (req) => {
      if (req.url().includes('/telegram/') && ['POST', 'PUT', 'DELETE'].includes(req.method())) mutations += 1
    })
    await openTelegram(page)
    await expect(page.getByTestId('telegram-permission-denied')).toBeVisible({ timeout: 15000 })
    await expect(page.getByRole('button', { name: 'Send test message' })).toBeDisabled()
    await expect(page.getByRole('button', { name: 'Save' })).toBeDisabled()
    expect(mutations).toBe(0)
  })
})
