import { test, expect } from '@playwright/test'
import { openPage, waitForAuthRecovery } from './nav'

const ENROLL_KEY = process.env.E2E_ENROLL_KEY ?? ''

async function ensureUnresolvedAlert(page: import('@playwright/test').Page) {
  const alerts = await page.evaluate(async () => {
    const res = await fetch('/api/v1/telemetry/alerts?limit=50')
    return res.ok ? res.json() : []
  })
  const list = Array.isArray(alerts) ? alerts : []
  let alert = list.find((a: any) => a.process_name === 'powershell.exe') ?? list[0]
  if (!alert) {
    if (!ENROLL_KEY) {
      throw new Error('No alert in isolated Brain and E2E_ENROLL_KEY is not set')
    }
    const enrolled = await page.evaluate(async (enrollKey) => {
      const enroll = await fetch('/api/v1/enroll/enroll', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          hostname: `e2e-alert-${Date.now()}`,
          os: 'linux',
          enroll_key: enrollKey,
          agent_type: 'unified',
          machine_id: `e2e-alert-${Date.now()}`,
        }),
      })
      if (!enroll.ok) throw new Error(`enroll failed: ${enroll.status}`)
      return enroll.json()
    }, ENROLL_KEY)
    await page.evaluate(async ({ agentId, secret }) => {
      await fetch('/api/v1/telemetry/report', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Agent-Id': agentId,
          Authorization: `Bearer ${secret}`,
        },
        body: JSON.stringify({
          agentId,
          timestamp: new Date().toISOString(),
          eventType: 'PROCESS_CREATED',
          hostname: 'e2e-alert-host',
          os: 'linux',
          pid: 4242,
          parentPid: 1000,
          parentProcessName: 'bash',
          processName: 'powershell.exe',
          processPath: 'C:/Users/Public/powershell.exe',
          commandLine: 'powershell.exe -NoProfile -EncodedCommand SQBFAFgA',
          provenance: 'polling',
          quality: 'degraded',
        }),
      })
    }, { agentId: enrolled.agent_id, secret: enrolled.agent_secret })
    await expect.poll(async () => {
      return page.evaluate(async () => {
        const res = await fetch('/api/v1/telemetry/alerts?limit=50')
        return (await res.json()).length
      })
    }, { timeout: 15000 }).toBeGreaterThan(0)
    const fresh = await page.evaluate(async () => {
      const res = await fetch('/api/v1/telemetry/alerts?limit=50')
      return res.json()
    })
    alert = fresh.find((a: any) => a.process_name === 'powershell.exe') ?? fresh[0]
  }
  if (alert.is_resolved) {
    await page.evaluate(async (id) => {
      await fetch(`/api/v1/telemetry/alerts/${id}/resolve`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ resolved: false }),
      })
    }, alert.id)
  }
  return alert as { id: number }
}

test.describe('UI-E1 alert triage and evidence quality', () => {
  test('alert detail separates severity, confidence, provenance, timestamp and honest unknowns', async ({ page }) => {
    await page.goto('/#alerts')
    await waitForAuthRecovery(page)
    await ensureUnresolvedAlert(page)
    await openPage(page, 'alerts')
    await page.getByRole('button', { name: 'Unresolved' }).click()

    const row = page.locator('[aria-controls^="alert-detail-"]').first()
    await expect(row).toBeVisible({ timeout: 15000 })
    await row.focus()
    await page.keyboard.press('Enter')

    const detail = page.getByRole('region', { name: /Alert \d+ details/ }).first()
    await expect(detail).toBeVisible()
    await expect(detail).toContainText('Severity (impact)')
    await expect(detail).toContainText('Confidence (certainty)')
    await expect(detail).toContainText('Analyst disposition')
    await expect(detail).toContainText('Not classified — contract pending (no disposition field in API)')
    await expect(detail).toContainText('Recommendation (API)')
    await expect(detail).toContainText('Not provided — contract pending (no recommendation field in API)')
    await expect(detail).toContainText('Remediation (verified)')
    await expect(detail).toContainText('Not verified — no remediation outcome in API')
    await expect(detail).toContainText('Correlation / dedup')
    await expect(detail).toContainText('No correlation/dedup link in API')
    await expect(detail).toContainText('Timestamp (local + ISO)')
    await expect(detail).toContainText('UTC')
    await expect(detail).toContainText('ISO')
    await expect(detail).toContainText('Event / received timestamp')
    await expect(detail).toContainText('Not separated in API (one timestamp only) — contract pending')
    await expect(detail).toContainText('Raw evidence link / hash')
    await expect(detail).toContainText('Not linked — contract pending (no raw event link/hash in AlertResponse)')
    await expect(detail).toContainText('Triage status')
    await expect(detail).toContainText('Resolved is a triage state, not proof that remediation succeeded.')
    await expect(detail).toContainText('Evidence (observations)')
    await expect(detail).toContainText('Rule inference (description)')
    await expect(detail).toContainText('Collection')
    await expect(detail).toContainText('quality=degraded')
    // The seeded alert is missing user/network evidence on purpose: the UI must say so.
    await expect(detail.getByTestId('alert-incomplete-evidence')).toContainText('Do not treat this alert as confirmed')
    await expect(detail).not.toContainText('[object Object]')
    await expect(detail).not.toContainText('undefined')
  })

  test('resolve is reversible with Undo and the sensor quality badge stays visible', async ({ page }) => {
    await page.goto('/#alerts')
    await waitForAuthRecovery(page)
    const alert = await ensureUnresolvedAlert(page)
    await page.getByRole('button', { name: 'Unresolved' }).click()
    const sensorBadge = page.getByTestId(`alert-sensor-${alert.id}`)
    await expect(sensorBadge).toBeVisible({ timeout: 15000 })
    await expect(sensorBadge).toContainText(/degraded|unknown|not collecting/)

    const resolveButton = page.getByRole('button', { name: `Resolve alert ${alert.id}` })
    await resolveButton.click()
    const resolvedNotice = page.getByRole('status').filter({ hasText: 'Marked resolved' })
    await expect(resolvedNotice).toBeVisible({ timeout: 10000 })
    await expect(resolvedNotice).toContainText('Triage state only — remediation is not verified.')
    await page.getByRole('button', { name: 'Undo' }).click()
    await page.getByRole('button', { name: 'Unresolved' }).click()
    await expect(page.getByRole('button', { name: `Resolve alert ${alert.id}` })).toBeVisible({ timeout: 10000 })
  })
})
