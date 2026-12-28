import { expect, type Page } from '@playwright/test'

export type AreaId = 'dashboard' | 'triage' | 'investigate' | 'fleet' | 'system'

/** Same mapping as frontend/src/lib/areas.ts. */
export const PAGE_AREA: Record<string, AreaId> = {
  dashboard: 'dashboard',
  alerts: 'triage',
  incidents: 'triage',
  kraken: 'triage',
  honeytoken: 'triage',
  sentinel: 'investigate',
  search: 'investigate',
  timeline: 'investigate',
  timemachine: 'investigate',
  ai: 'investigate',
  discovery: 'investigate',
  coverage: 'investigate',
  agents: 'fleet',
  deploy: 'fleet',
  playbooks: 'fleet',
  rules: 'fleet',
  suppressions: 'fleet',
  firewall: 'fleet',
  dns: 'fleet',
  capture: 'fleet',
  yara: 'fleet',
  logsources: 'system',
  syslog: 'system',
  audit: 'system',
  ocsf: 'system',
  settings: 'system',
  users: 'system',
}

/**
 * Wait for the authenticated shell, riding through a real /auth/me 429.
 * The app keeps the limit visible (session-probe-error with an automatic
 * retry countdown) instead of logging out; this helper waits through it
 * instead of failing the test on the backend limit.
 */
export async function waitForAuthRecovery(page: Page, timeout = 90000) {
  const sidebar = page.locator('#nav-dashboard')
  const loginForm = page.getByTestId('login-email')
  const deadline = Date.now() + timeout
  while (Date.now() < deadline) {
    if ((await sidebar.count()) > 0) {
      await sidebar.waitFor({ state: 'visible', timeout: 3000 }).catch(() => {})
      if (await sidebar.isVisible().catch(() => false)) return 'sidebar'
    }
    if ((await loginForm.count()) > 0 && (await loginForm.isVisible().catch(() => false))) return 'login'
    await page.waitForTimeout(500)
  }
  await expect(sidebar.or(loginForm).first()).toBeVisible({ timeout: 5000 })
  return 'sidebar'
}

async function activate(page: Page, selector: string, keyboard: boolean) {
  const locator = page.locator(selector).first()
  await expect(locator).toBeVisible({ timeout: 20000 })
  if (keyboard) {
    await locator.focus()
    await page.keyboard.press('Enter')
  } else {
    await locator.click()
  }
}

/**
 * Navigate the two-level shell: open the sidebar area, then the context tab.
 * `keyboard: true` focuses each button and presses Enter instead of clicking.
 */
export async function openPage(
  page: Page,
  id: string,
  options: { keyboard?: boolean; waitNetworkIdle?: boolean } = {},
) {
  const area = PAGE_AREA[id] ?? 'dashboard'
  const keyboard = options.keyboard ?? false

  // Ride through a 429 session probe instead of timing out on it.
  await waitForAuthRecovery(page)

  if (area === 'dashboard') {
    await activate(page, '#nav-dashboard', keyboard)
  } else {
    const areaButton = page.locator(`#area-${area}`)
    await expect(areaButton).toBeVisible({ timeout: 20000 })
    const alreadyActive = await areaButton.evaluate(el => el.classList.contains('active')).catch(() => false)
    if (!alreadyActive) {
      await activate(page, `#area-${area}`, keyboard)
    }
    await activate(page, `#nav-${id}`, keyboard)
  }

  if (options.waitNetworkIdle) {
    // Dev StrictMode mounts each lazy route twice; settle so late data cannot
    // steal keyboard focus or overwrite a just-opened panel.
    await page.waitForLoadState('networkidle', { timeout: 4000 }).catch(() => {})
  }
}
