import { test, expect } from '@playwright/test'
import { openPage, waitForAuthRecovery } from './nav'

const ENROLL_KEY = process.env.E2E_ENROLL_KEY ?? ''

test.describe('UI-E4 fleet sensor state', () => {
  test('fallback mode is degraded, not healthy; recovery to ebpf updates the row', async ({ page }) => {
    test.skip(!ENROLL_KEY, 'E2E_ENROLL_KEY not set')
    await page.goto('/')
    await waitForAuthRecovery(page)
    const host = `e2e-fleet-${Date.now()}`
    const enrolled = await page.evaluate(async ({ enrollKey, hostname }) => {
      const res = await fetch('/api/v1/enroll/enroll', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          hostname,
          os: 'linux',
          enroll_key: enrollKey,
          agent_type: 'unified',
          machine_id: hostname,
        }),
      })
      if (!res.ok) throw new Error(`enroll failed: ${res.status}`)
      return res.json()
    }, { enrollKey: ENROLL_KEY, hostname: host })

    const beat = async (mode: string) => {
      const res = await page.evaluate(async ({ agentId, secret, hostname, sensorMode }) => {
        const r = await fetch('/api/v1/telemetry/heartbeat', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Agent-Id': agentId,
            Authorization: `Bearer ${secret}`,
          },
          body: JSON.stringify({
            hostname,
            os: 'linux',
            sensor_mode: sensorMode,
            capabilities: { sensor_mode: sensorMode },
          }),
        })
        return r.status
      }, { agentId: enrolled.agent_id, secret: enrolled.agent_secret, hostname: host, sensorMode: mode })
      expect(res).toBe(200)
    }

    await beat('fallback')
    await page.reload()
    await openPage(page, 'agents')
    await page.getByRole('textbox', { name: 'Search fleet' }).fill(host)
    const row = page.locator('ul[aria-label="Fleet nodes"] li').first()
    await expect(row).toContainText(host, { timeout: 15000 })
    const sensor = page.getByTestId(`agent-sensor-${enrolled.agent_id}`)
    await expect(sensor).toContainText('degraded — polling fallback')
    await expect(row).toContainText('sensor_mode: fallback')
    await expect(row).toContainText('last seen:')
    await expect(row).toContainText('last event: not reported by API')
    await expect(row).not.toContainText('sensor: collecting (fallback)')

    await beat('none')
    await page.reload()
    await openPage(page, 'agents')
    await page.getByRole('textbox', { name: 'Search fleet' }).fill(host)
    await expect(page.getByTestId(`agent-sensor-${enrolled.agent_id}`)).toContainText('not collecting', { timeout: 15000 })
    await expect(page.locator('ul[aria-label="Fleet nodes"] li').first()).toContainText('sensor_mode: none')

    await beat('etw')
    await page.reload()
    await openPage(page, 'agents')
    await page.getByRole('textbox', { name: 'Search fleet' }).fill(host)
    await expect(page.getByTestId(`agent-sensor-${enrolled.agent_id}`)).toContainText('collecting (etw)', { timeout: 15000 })
    await expect(page.locator('ul[aria-label="Fleet nodes"] li').first()).toContainText('sensor_mode: etw')

    await beat('ebpf')
    await page.reload()
    await openPage(page, 'agents')
    await page.getByRole('textbox', { name: 'Search fleet' }).fill(host)
    await expect(page.getByTestId(`agent-sensor-${enrolled.agent_id}`)).toContainText('collecting (ebpf)', { timeout: 15000 })
  })
})
