import { test, expect } from '@playwright/test'
import { openPage, waitForAuthRecovery } from './nav'

const ENROLL_KEY = process.env.E2E_ENROLL_KEY ?? ''

async function createFreshAlert(page: import('@playwright/test').Page) {
  if (!ENROLL_KEY) throw new Error('E2E_ENROLL_KEY is not set; cannot create a fresh isolated alert')
  const stamp = `${Date.now()}-${Math.floor(Math.random() * 10000)}`
  const hostname = `e2e-resolve-${stamp}`
  const enrolled = await page.evaluate(async ({ enrollKey, hostname, stamp }) => {
    const enroll = await fetch('/api/v1/enroll/enroll', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        hostname,
        os: 'linux',
        enroll_key: enrollKey,
        agent_type: 'unified',
        machine_id: `e2e-resolve-${stamp}`,
      }),
    })
    if (!enroll.ok) throw new Error(`enroll failed: ${enroll.status} ${await enroll.text()}`)
    return enroll.json()
  }, { enrollKey: ENROLL_KEY, hostname, stamp })
  await page.evaluate(async ({ agentId, secret, hostname }) => {
    const res = await fetch('/api/v1/telemetry/report', {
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
        hostname,
        os: 'linux',
        pid: 4343,
        parentPid: 1000,
        parentProcessName: 'bash',
        processName: 'powershell.exe',
        processPath: 'C:/Users/Public/powershell.exe',
        commandLine: 'powershell.exe -NoProfile -EncodedCommand SQBFAFgA',
        provenance: 'polling',
        quality: 'degraded',
      }),
    })
    if (!res.ok) throw new Error(`telemetry report failed: ${res.status} ${await res.text()}`)
  }, { agentId: enrolled.agent_id, secret: enrolled.agent_secret, hostname })
  let alertId = 0
  await expect.poll(async () => {
    const list = await page.evaluate(async (host) => {
      const res = await fetch('/api/v1/telemetry/alerts?limit=100')
      const body = res.ok ? await res.json() : []
      return Array.isArray(body) ? body.filter((a: any) => a.agent_hostname === host) : []
    }, hostname)
    alertId = list[0]?.id ?? 0
    return alertId
  }, { timeout: 20000 }).toBeGreaterThan(0)
  return { id: alertId, hostname }
}

test.describe('Alert resolution diagnosis and evidence-based workflow', () => {
  test('detail shows read-only diagnosis; workflow preview changes nothing; unauthenticated preview is rejected', async ({ page, playwright }) => {
    await page.goto('/#alerts')
    await waitForAuthRecovery(page)
    const alert = await createFreshAlert(page)

    await openPage(page, 'alerts')
    await page.getByRole('button', { name: 'Unresolved' }).click()
    await page.getByRole('button', { name: 'Refresh alerts' }).click()

    const row = page.getByRole('button', { name: `powershell.exe alert ${alert.id}` })
    await expect(row).toBeVisible({ timeout: 15000 })
    await row.click()

    const detail = page.getByRole('region', { name: `Alert ${alert.id} details` })
    await expect(detail).toBeVisible()
    const plan = detail.getByTestId('alert-resolution-plan')
    await expect(plan).toBeVisible()
    await expect(plan).toContainText('Recommendation:')
    await expect(plan).toContainText('Automatic remediation attempted: no')
    await expect(plan).toContainText('No suppression or rule change is applied by this diagnosis')

    await page.getByRole('button', { name: 'Resolve workflow' }).click()
    const panel = page.getByTestId('resolve-workflow-panel')
    await expect(panel).toBeVisible()
    const previewResponse = page.waitForResponse(resp =>
      resp.url().includes('/api/v1/telemetry/alerts/resolve-workflow') && resp.request().method() === 'POST')
    await panel.getByRole('button', { name: 'Preview workflow' }).click()
    const preview = await previewResponse
    expect(preview.status()).toBe(200)
    expect(preview.request().postDataJSON()).toMatchObject({ dry_run: true, scope: 'safe' })
    const previewBody = await preview.json()
    expect(previewBody.dry_run).toBe(true)
    expect(previewBody.resolved).toBe(0)
    await expect(page.getByTestId('resolve-workflow-preview')).toBeVisible()
    await expect(page.getByTestId('resolve-workflow-preview')).toContainText('Preview only: no state changed')

    const stillOpen = await page.evaluate(async (id) => {
      const res = await fetch(`/api/v1/telemetry/alerts/${id}`)
      return res.ok ? (await res.json()).is_resolved : null
    }, alert.id)
    expect(stillOpen).toBe(false)

    // `page.request` shares the browser session cookie, so a mutating call
    // without Origin is correctly rejected by CSRF with 403 before
    // authentication is even evaluated. Use a truly cookie-less context to
    // verify the unauthenticated boundary itself.
    const anonContext = await playwright.request.newContext({
      baseURL: new URL(page.url()).origin,
      storageState: { cookies: [], origins: [] },
    })
    try {
      const anon = await anonContext.post('/api/v1/telemetry/alerts/resolve-workflow', {
        data: { dry_run: true, scope: 'safe' },
      })
      const anonBody = await anon.text()
      expect(anon.status(), anonBody).toBe(401)
    } finally {
      await anonContext.dispose()
    }
  })
})
