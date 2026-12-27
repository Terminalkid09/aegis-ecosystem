import { test, expect } from '@playwright/test'
import { waitForAuthRecovery } from './nav'

test.describe('UI-E3 graphs, timeline and timestamps', () => {
  test('dashboard chart exposes an accessible table and explicit timezone', async ({ page }) => {
    const enrollKey = process.env.E2E_ENROLL_KEY ?? ''
    if (!enrollKey) throw new Error('E2E_ENROLL_KEY is not set; cannot seed real telemetry for the chart test')
    await page.goto('/')
    await waitForAuthRecovery(page)
    // Seed real telemetry so the chart and its accessible table exist on a cold stack.
    const host = `e2e-chart-${Date.now()}`
    const reported = await page.evaluate(async ({ key, hostname }) => {
      const enres = await fetch('/api/v1/enroll/enroll', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ hostname, os: 'linux', enroll_key: key, agent_type: 'unified', machine_id: hostname }),
      })
      if (!enres.ok) throw new Error(`enroll failed: ${enres.status}`)
      const enrolled = await enres.json()
      let ok = 0
      for (let i = 0; i < 5; i += 1) {
        const res = await fetch('/api/v1/telemetry/report', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Agent-Id': enrolled.agent_id,
            Authorization: `Bearer ${enrolled.agent_secret}`,
          },
          body: JSON.stringify({
            agentId: enrolled.agent_id,
            timestamp: new Date(Date.now() - (5 - i) * 5000).toISOString(),
            eventType: 'METRICS_REPORT',
            hostname,
            os: 'linux',
            cpu_usage: 10 + i,
            ram_usage: 20 + i,
          }),
        })
        if (res.ok) ok += 1
      }
      return ok
    }, { key: enrollKey, hostname: host })
    expect(reported).toBe(5)
    await page.reload()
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

  test('dashboard handles a larger real telemetry dataset and keeps the table capped at 50', async ({ page }) => {
    const enrollKey = process.env.E2E_ENROLL_KEY ?? ''
    test.skip(!enrollKey, 'E2E_ENROLL_KEY not set')
    await page.goto('/')
    await waitForAuthRecovery(page)
    const host = `e2e-large-${Date.now()}`
    const reported = await page.evaluate(async ({ key, hostname }) => {
      const enres = await fetch('/api/v1/enroll/enroll', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ hostname, os: 'linux', enroll_key: key, agent_type: 'unified', machine_id: hostname }),
      })
      if (!enres.ok) throw new Error(`enroll failed: ${enres.status}`)
      const enrolled = await enres.json()
      let ok = 0
      for (let i = 0; i < 60; i += 1) {
        const res = await fetch('/api/v1/telemetry/report', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Agent-Id': enrolled.agent_id,
            Authorization: `Bearer ${enrolled.agent_secret}`,
          },
          body: JSON.stringify({
            agentId: enrolled.agent_id,
            timestamp: new Date(Date.now() - (60 - i) * 12000).toISOString(),
            eventType: 'METRICS_REPORT',
            hostname,
            os: 'linux',
            cpu_usage: 10 + i * 0.5,
            ram_usage: 20 + i * 0.25,
          }),
        })
        if (res.ok) ok += 1
      }
      return ok
    }, { key: enrollKey, hostname: host })
    expect(reported).toBe(60)
    await page.reload()
    await waitForAuthRecovery(page)
    const details = page.locator('details').filter({ hasText: 'Accessible data table' })
    await expect(details).toBeVisible({ timeout: 20000 })
    await expect(details.locator('summary')).toContainText(/samples/)
    await details.locator('summary').click()
    await expect(details.locator('table tbody tr')).toHaveCount(50)
    await expect(details).toContainText(/Showing the last 50 of \d+ samples/)
    // Filters stay focused while the chart recomputes and are keyboard operable.
    const allButton = page.getByRole('group', { name: 'Telemetry time range' }).getByRole('button', { name: 'All' })
    await allButton.focus()
    await page.keyboard.press('Enter')
    await expect(allButton).toBeFocused()
    const hostSelect = page.getByLabel('Telemetry host')
    if ((await hostSelect.count()) > 0) {
      await hostSelect.focus()
      await hostSelect.selectOption(host)
      await expect(hostSelect).toBeFocused()
      await expect(details.locator('summary')).toContainText(/\d+ samples/)
    }
  })
})
