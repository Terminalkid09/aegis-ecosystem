import { test, expect, type Browser, type Page } from '@playwright/test'
import { execFileSync } from 'node:child_process'
import { openPage, waitForAuthRecovery } from './nav'
import { detectionProfileInfo } from '../src/lib/detectionProfile'

const ENROLL_KEY = process.env.E2E_ENROLL_KEY ?? ''
const VIEWER_EMAIL = process.env.E2E_VIEWER_EMAIL ?? ''
const VIEWER_PASSWORD = process.env.E2E_VIEWER_PASSWORD ?? ''
const PG_CONTAINER = process.env.E2E_PG_CONTAINER ?? ''
const PG_PASSWORD = process.env.E2E_PG_PASSWORD ?? ''
const PG_USER = process.env.E2E_PG_USER ?? 'postgres'
const PG_DB = process.env.E2E_PG_DB ?? 'aegis'

type ApiResult = { status: number; body: any }

async function apiCall(page: Page, path: string, init: { method?: string; body?: unknown } = {}): Promise<ApiResult> {
  return page.evaluate(async ({ path, method, body }) => {
    const res = await fetch(`/api/v1${path}`, {
      method,
      headers: body !== undefined ? { 'Content-Type': 'application/json' } : undefined,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    })
    const text = await res.text()
    let parsed: unknown = null
    try { parsed = text ? JSON.parse(text) : null } catch { parsed = text }
    return { status: res.status, body: parsed }
  }, { path, method: init.method ?? 'GET', body: init.body })
}

function runSql(sql: string): string {
  if (!PG_CONTAINER || !PG_PASSWORD) {
    throw new Error('E2E_PG_CONTAINER/E2E_PG_PASSWORD are required for malformed metadata seeding')
  }
  return execFileSync('docker', [
    'exec', '-e', `PGPASSWORD=${PG_PASSWORD}`, PG_CONTAINER,
    'psql', '-U', PG_USER, '-d', PG_DB, '-v', 'ON_ERROR_STOP=1', '-tAc', sql,
  ], { encoding: 'utf8' }).trim()
}

function setAgentMetaRaw(agentId: string, sqlExpression: string) {
  if (!/^[0-9a-f-]{36}$/i.test(agentId)) throw new Error('Unexpected agent_id format')
  runSql(`UPDATE agents SET meta = (${sqlExpression})::json WHERE agent_id = '${agentId}';`)
}

async function loginAs(browser: Browser, email: string, password: string) {
  const context = await browser.newContext({ storageState: { cookies: [], origins: [] } })
  const page = await context.newPage()
  await page.goto('/')
  await page.getByTestId('login-email').fill(email)
  await page.getByTestId('login-password').fill(password)
  await page.locator('form').getByRole('button', { name: 'Sign In' }).click()
  await expect(page.locator('#nav-dashboard')).toBeVisible({ timeout: 20000 })
  return { context, page }
}

async function openFleetSearch(page: Page, host: string) {
  await openPage(page, 'agents')
  await page.getByRole('textbox', { name: 'Search fleet' }).fill(host)
  const row = page.locator('ul[aria-label="Fleet nodes"] li').first()
  await expect(row).toContainText(host, { timeout: 15000 })
  return row
}

test.describe('Brain server-authorized detection profile UI', () => {
  test('detectionProfileInfo fails closed on missing or malformed payloads and sanitizes display fields', () => {
    const missing = detectionProfileInfo({ agent_id: 'x' })
    expect(missing).toMatchObject({ profile: 'unknown', isDev: false, missing: true, malformed: false })
    for (const bad of [null, 'dev', 42, [], { profile: 'dev' }, { profile: 'dev', authorized_by: '   ' }, { profile: 'bogus', authorized_by: 'admin' }]) {
      const info = detectionProfileInfo({ detection_profile: bad })
      expect(info.profile).toBe('unknown')
      expect(info.isDev).toBe(false)
      expect(info.malformed).toBe(true)
    }
    const dev = detectionProfileInfo({
      detection_profile: { profile: 'dev', authorized_by: 'admin', user_id: true, reason: 123, updated_at: 'not-a-date' },
    })
    expect(dev).toMatchObject({
      profile: 'dev',
      isDev: true,
      malformed: false,
      authorizedBy: 'admin',
      userId: null,
      reason: '',
      updatedAt: null,
    })
    expect(dev.detail).toContain('Authorized by admin')
    expect(dev.detail).toContain('updated time not reported')
    const standard = detectionProfileInfo({
      detection_profile: { profile: 'standard', authorized_by: 'admin', user_id: 1, reason: 'ignored', updated_at: '2026-01-01T00:00:00Z' },
    })
    expect(standard).toMatchObject({ profile: 'standard', isDev: false, authorizedBy: null, userId: null, reason: '' })
  })

  test('client marker ignored, viewer read-only/RBAC, admin UI PUT/reset persistence, dev alert adjustment and malformed DB seeds', async ({ page, browser }) => {
    test.skip(!ENROLL_KEY, 'E2E_ENROLL_KEY is not set')
    test.skip(!VIEWER_EMAIL || !VIEWER_PASSWORD, 'E2E_VIEWER_EMAIL/E2E_VIEWER_PASSWORD are not set')
    test.skip(!PG_CONTAINER || !PG_PASSWORD, 'E2E_PG_CONTAINER/E2E_PG_PASSWORD are not set')
    test.setTimeout(180000)
    await page.goto('/')
    await waitForAuthRecovery(page)

    const stamp = `${Date.now()}-${Math.floor(Math.random() * 10000)}`
    const host = `e2e-profile-${stamp}`
    let agentId = ''
    let viewerContext: Awaited<ReturnType<Browser['newContext']>> | null = null
    try {
      const enrolled = await page.evaluate(async ({ enrollKey, hostname, stamp }) => {
        const res = await fetch('/api/v1/enroll/enroll', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            hostname,
            os: 'linux',
            enroll_key: enrollKey,
            agent_type: 'unified',
            machine_id: `e2e-profile-${stamp}`,
          }),
        })
        if (!res.ok) throw new Error(`enroll failed: ${res.status} ${await res.text()}`)
        return res.json()
      }, { enrollKey: ENROLL_KEY, hostname: host, stamp })
      agentId = String(enrolled.agent_id)
      expect(agentId).toBeTruthy()

      // Client-declared capabilities.detection_profile=dev must not authorize dev and is stripped.
      const heartbeat = await page.evaluate(async ({ id, secret, hostname }) => {
        const res = await fetch('/api/v1/telemetry/heartbeat', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Agent-Id': id,
            Authorization: `Bearer ${secret}`,
          },
          body: JSON.stringify({
            hostname,
            os: 'linux',
            sensor_mode: 'ebpf',
            capabilities: { sensor_mode: 'ebpf', detection_profile: 'dev', client_marker: 'kept' },
          }),
        })
        return { status: res.status, body: await res.text() }
      }, { id: agentId, secret: enrolled.agent_secret, hostname: host })
      expect(heartbeat.status).toBe(200)

      const fetchAgent = async (p: Page) => p.evaluate(async (id) => {
        const res = await fetch('/api/v1/telemetry/agents')
        const rows = res.ok ? await res.json() : []
        return Array.isArray(rows) ? rows.find((a: any) => a.agent_id === id) ?? null : null
      }, agentId)

      const initialAgent = await fetchAgent(page)
      expect(initialAgent.detection_profile).toEqual({
        profile: 'standard', authorized_by: null, user_id: null, reason: '', updated_at: null,
      })
      expect(initialAgent.capabilities?.detection_profile).toBeUndefined()
      expect(initialAgent.capabilities?.client_marker).toBe('kept')

      let row = await openFleetSearch(page, host)
      await expect(page.getByTestId(`agent-detection-profile-${agentId}`)).toContainText('detection: standard')
      await expect(row).toContainText('Server-authorized default profile')

      // Viewer reads the server state but has no controls; real API PUT/DELETE are 403 and audited.
      const viewerLogin = await loginAs(browser, VIEWER_EMAIL, VIEWER_PASSWORD)
      viewerContext = viewerLogin.context
      const viewerPage = viewerLogin.page
      await waitForAuthRecovery(viewerPage)
      const viewerRow = await openFleetSearch(viewerPage, host)
      await expect(viewerPage.getByTestId(`agent-detection-profile-${agentId}`)).toContainText('detection: standard')
      await expect(viewerPage.getByTestId(`detection-profile-controls-${agentId}`)).toHaveCount(0)
      await expect(viewerRow.getByRole('combobox', { name: `Detection profile for ${host}` })).toHaveCount(0)
      const viewerPut = await apiCall(viewerPage, `/telemetry/agents/${agentId}/detection-profile`, {
        method: 'PUT', body: { profile: 'dev', reason: 'viewer should not authorize' },
      })
      expect(viewerPut.status).toBe(403)
      expect(viewerPut.body.detail).toBe('Insufficient permissions')
      const viewerDelete = await apiCall(viewerPage, `/telemetry/agents/${agentId}/detection-profile`, {
        method: 'DELETE',
      })
      expect(viewerDelete.status).toBe(403)
      expect(viewerDelete.body.detail).toBe('Insufficient permissions')
      expect((await fetchAgent(viewerPage)).detection_profile.profile).toBe('standard')
      const deniedAudit = await apiCall(page, '/audit/logs?action=detection_profile_change_denied&limit=100')
      const deniedRows = Array.isArray(deniedAudit.body) ? deniedAudit.body : []
      const forAgent = deniedRows.filter((l: any) => String(l.resource_id) === agentId)
      expect(forAgent.length).toBeGreaterThanOrEqual(1)
      expect(forAgent[0].details).toMatchObject({ reason: 'insufficient_permissions' })

      // Admin UI PUT standard -> dev with reason.
      const controls = page.getByTestId(`detection-profile-controls-${agentId}`)
      await controls.locator('summary').click()
      await controls.getByRole('combobox', { name: `Detection profile for ${host}`, exact: true }).selectOption('dev')
      await controls.getByLabel(`Detection profile reason for ${host}`).fill('E2E authorized development workstation')
        const me = await apiCall(page, '/auth/me')
      const adminUsername = String(me.body?.username ?? '')
      expect(adminUsername).toBeTruthy()
      const putPromise = page.waitForResponse(r => (
        r.url().includes(`/api/v1/telemetry/agents/${agentId}/detection-profile`) && r.request().method() === 'PUT'
      ))
      await controls.getByTestId(`detection-profile-save-${agentId}`).click()
      const putRes = await putPromise
      expect(putRes.status()).toBe(200)
      const putBody = await putRes.json()
      expect(putBody).toMatchObject({
        agent_id: agentId,
        profile: 'dev',
        previous_profile: 'standard',
        reason: 'E2E authorized development workstation',
        authorized_by: adminUsername,
      })
      expect(typeof putBody.user_id).toBe('number')
      await expect(page.getByTestId('detection-profile-notice')).toContainText('profile=dev')
      await expect(page.getByTestId(`agent-detection-profile-${agentId}`)).toContainText('detection: dev', { timeout: 15000 })
      await expect(page.getByTestId(`agent-detection-profile-${agentId}`)).toContainText(`Authorized by ${adminUsername}`)
      await expect(page.getByTestId(`agent-detection-profile-${agentId}`)).toContainText('E2E authorized development workstation')
      const devAgent = await fetchAgent(page)
      expect(devAgent.detection_profile.profile).toBe('dev')
      expect(devAgent.detection_profile.authorized_by).toBe(adminUsername)
      expect(devAgent.detection_profile.reason).toBe('E2E authorized development workstation')

      // Persistence across full reload and manual refresh.
      await page.reload()
      await waitForAuthRecovery(page)
      row = await openFleetSearch(page, host)
      await expect(page.getByTestId(`agent-detection-profile-${agentId}`)).toContainText('detection: dev', { timeout: 15000 })
      await expect(row).toContainText('Authorized by')
      const refreshPromise = page.waitForResponse(r => r.url().includes('/api/v1/telemetry/agents') && r.request().method() === 'GET')
      await page.getByRole('button', { name: 'Refresh' }).click()
      expect((await refreshPromise).status()).toBe(200)
      await expect(page.getByTestId(`agent-detection-profile-${agentId}`)).toContainText('detection: dev')

      // Alert generated on the dev agent carries profile_adjustment/original_severity and the UI shows it.
      const reported = await page.evaluate(async ({ id, secret, hostname }) => {
        const res = await fetch('/api/v1/telemetry/report', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Agent-Id': id,
            Authorization: `Bearer ${secret}`,
          },
          body: JSON.stringify({
            agentId: id,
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
        return res.status
      }, { id: agentId, secret: enrolled.agent_secret, hostname: host })
      expect(reported).toBe(200)

      let alertDetail: any = null
      await expect.poll(async () => {
        const list = await apiCall(page, '/telemetry/alerts?limit=100')
        const rows = Array.isArray(list.body) ? list.body : []
        const hit = rows.find((a: any) => a.agent_hostname === host && a.process_name === 'powershell.exe')
        if (!hit) return 0
        const detail = await apiCall(page, `/telemetry/alerts/${hit.id}`)
        alertDetail = detail.status === 200 ? detail.body : null
        return alertDetail ? alertDetail.id : 0
      }, { timeout: 20000 }).toBeGreaterThan(0)
      const adjustment = alertDetail.evidence?.profile_adjustment ?? alertDetail.profile_adjustment
      expect(alertDetail.evidence?.detection_profile).toBe('dev')
      expect(adjustment).toBeTruthy()
      expect(adjustment.detection_profile).toBe('dev')
      expect(String(adjustment.original_severity ?? '')).not.toBe('')
      expect(String(adjustment.profile_reason ?? '')).not.toBe('')

      await openPage(page, 'alerts')
      await page.getByRole('button', { name: 'Unresolved' }).click()
      const alertRow = page.getByRole('button', { name: `powershell.exe alert ${alertDetail.id}` })
      await expect(alertRow).toBeVisible({ timeout: 15000 })
      await alertRow.click()
      const detail = page.getByRole('region', { name: `Alert ${alertDetail.id} details` })
      await expect(detail).toContainText('Detection profile (server-reported)', { timeout: 15000 })
      await expect(detail).toContainText(adjustment.profile_reason)
      await expect(detail).toContainText(String(adjustment.original_severity))
      await expect(detail).toContainText(`Profile adjustment applied`)
      await expect(detail).not.toContainText('[object Object]')

      // Admin UI reset dev -> standard.
      row = await openFleetSearch(page, host)
      const resetControls = page.getByTestId(`detection-profile-controls-${agentId}`)
      if (!(await resetControls.evaluate(el => (el as HTMLDetailsElement).open))) {
        await resetControls.locator('summary').click()
      }
      await resetControls.getByLabel(`Detection profile reason for ${host}`).fill('E2E reset to standard')
      const deletePromise = page.waitForResponse(r => (
        r.url().includes(`/api/v1/telemetry/agents/${agentId}/detection-profile`) && r.request().method() === 'DELETE'
      ))
      await resetControls.getByTestId(`detection-profile-reset-${agentId}`).click()
      const deleteRes = await deletePromise
      expect(deleteRes.status()).toBe(200)
      expect(await deleteRes.json()).toMatchObject({ agent_id: agentId, profile: 'standard', previous_profile: 'dev' })
      await expect(page.getByTestId(`agent-detection-profile-${agentId}`)).toContainText('detection: standard', { timeout: 15000 })
      expect((await fetchAgent(page)).detection_profile.profile).toBe('standard')

      // Malformed DB metadata is fail-closed to standard at the server and in the UI.
      for (const badMeta of [
        `'{"detection_profile": "dev"}'::jsonb`,
        `'{"detection_profile": {"profile": "dev"}}'::jsonb`,
        `'["corrupt"]'::jsonb`,
        `NULL`,
      ]) {
        setAgentMetaRaw(agentId, badMeta)
        const failClosed = await fetchAgent(page)
        expect(failClosed.detection_profile).toEqual({
          profile: 'standard', authorized_by: null, user_id: null, reason: '', updated_at: null,
        })
      }
      await page.reload()
      await waitForAuthRecovery(page)
      await openFleetSearch(page, host)
      await expect(page.getByTestId(`agent-detection-profile-${agentId}`)).toContainText('detection: standard', { timeout: 15000 })

      // Valid authorized marker with malformed optional fields stays dev, sanitized, without a UI crash.
      setAgentMetaRaw(agentId, `'{"detection_profile": {"profile": "dev", "authorized_by": "admin", "user_id": true, "reason": 123, "updated_at": "not-a-date"}}'::jsonb`)
      const sanitized = await fetchAgent(page)
      expect(sanitized.detection_profile).toEqual({
        profile: 'dev', authorized_by: 'admin', user_id: null, reason: '', updated_at: null,
      })
      await page.reload()
      await waitForAuthRecovery(page)
      row = await openFleetSearch(page, host)
      await expect(page.getByTestId(`agent-detection-profile-${agentId}`)).toContainText('detection: dev', { timeout: 15000 })
      await expect(row).toContainText('Authorized by admin')
      await expect(row).toContainText('updated time not reported')
      await expect(row).not.toContainText('undefined')
      await expect(row).not.toContainText('[object Object]')
    } finally {
      if (viewerContext) await viewerContext.close()
      if (agentId && PG_CONTAINER && PG_PASSWORD) {
        try { runSql(`UPDATE agents SET meta = (COALESCE(meta::jsonb, '{}'::jsonb) - 'detection_profile')::json WHERE agent_id = '${agentId}';`) } catch { /* best-effort cleanup */ }
      }
    }
  })
})
