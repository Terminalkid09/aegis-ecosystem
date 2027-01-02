import { test, expect, type Page } from '@playwright/test'
import { openPage, waitForAuthRecovery } from './nav'

const ENROLL_KEY = process.env.E2E_ENROLL_KEY ?? ''
const RATE_LIMIT_IP = `198.51.100.${10 + Math.floor(Math.random() * 200)}`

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

async function createFreshAlert(page: Page, processName = 'powershell.exe'): Promise<{ id: number; process_name: string }> {
  if (!ENROLL_KEY) throw new Error('E2E_ENROLL_KEY is not set; cannot create a fresh isolated alert')
  const stamp = `${Date.now()}-${Math.floor(Math.random() * 10000)}`
  const hostname = `e2e-contract-${stamp}`
  const enrolled = await page.evaluate(async ({ enrollKey, hostname, stamp }) => {
    const res = await fetch('/api/v1/enroll/enroll', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        hostname,
        os: 'linux',
        enroll_key: enrollKey,
        agent_type: 'unified',
        machine_id: `e2e-contract-${stamp}`,
      }),
    })
    if (!res.ok) throw new Error(`enroll failed: ${res.status} ${await res.text()}`)
    return res.json()
  }, { enrollKey: ENROLL_KEY, hostname, stamp })
  await page.evaluate(async ({ agentId, secret, hostname, processName }) => {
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
        pid: 4242,
        parentPid: 1000,
        parentProcessName: 'bash',
        processName,
        processPath: `C:/Users/Public/${processName}`,
        commandLine: `${processName} -NoProfile -EncodedCommand SQBFAFgA`,
        provenance: 'polling',
        quality: 'degraded',
      }),
    })
    if (!res.ok) throw new Error(`telemetry report failed: ${res.status} ${await res.text()}`)
  }, { agentId: enrolled.agent_id, secret: enrolled.agent_secret, hostname, processName })
  let alert: { id: number; process_name: string } | null = null
  await expect.poll(async () => {
    const found = await page.evaluate(async (host) => {
      const res = await fetch('/api/v1/telemetry/alerts?limit=100')
      const list = res.ok ? await res.json() : []
      const matches = Array.isArray(list) ? list.filter((a: any) => a.agent_hostname === host) : []
      const first = matches[0]
      return first ? { id: first.id, process_name: first.process_name } : null
    }, hostname)
    alert = found as { id: number; process_name: string } | null
    return alert?.id ?? 0
  }, { timeout: 20000 }).toBeGreaterThan(0)
  return alert as unknown as { id: number; process_name: string }
}

async function cleanupContractPlaybooks(page: Page) {
  const listed = await apiCall(page, '/soar/playbooks')
  const rows = Array.isArray(listed.body) ? listed.body : []
  for (const row of rows) {
    if (typeof row?.name === 'string' && row.name.startsWith('e2e-contract-')) {
      await apiCall(page, `/soar/playbooks/${row.id}`, { method: 'DELETE' })
    }
  }
}

test.describe('Brain 5.0 alert contracts', () => {
  test('disposition is triage classification only, audited, and does not resolve the alert', async ({ page }) => {
    await page.goto('/')
    await waitForAuthRecovery(page)
    const alert = await createFreshAlert(page)

    await openPage(page, 'alerts')
    await page.getByRole('button', { name: 'Unresolved' }).click()
    const row = page.getByRole('button', { name: `powershell.exe alert ${alert.id}` })
    await expect(row).toBeVisible({ timeout: 15000 })
    await row.click()

    const detail = page.getByRole('region', { name: `Alert ${alert.id} details` })
    await expect(detail).toBeVisible()
    const panel = detail.getByTestId('alert-triage-disposition')
    await expect(panel).toBeVisible({ timeout: 15000 })
    await expect(panel).toContainText('Triage only: this does not resolve the alert, creates no suppression and changes no rule or policy.')
    await expect(panel.getByTestId('alert-disposition-current')).toContainText('Not classified — no disposition recorded', { timeout: 15000 })

    // A second tab opened before the saves keeps revision 0 and must surface the real 409.
    const stalePage = await page.context().newPage()
    await stalePage.goto('/')
    await waitForAuthRecovery(stalePage)
    await openPage(stalePage, 'alerts')
    await stalePage.getByRole('button', { name: 'Unresolved' }).click()
    const staleRow = stalePage.getByRole('button', { name: `powershell.exe alert ${alert.id}` })
    await expect(staleRow).toBeVisible({ timeout: 15000 })
    await staleRow.click()
    const stalePanel = stalePage.getByRole('region', { name: `Alert ${alert.id} details` }).getByTestId('alert-triage-disposition')
    await expect(stalePanel.getByTestId('alert-disposition-current')).toContainText('Not classified — no disposition recorded', { timeout: 15000 })

    // Client-side validation keeps invalid input from reaching Brain.
    await panel.getByRole('button', { name: 'Save triage classification' }).click()
    await expect(panel.getByTestId('disposition-error')).toContainText('Reason is required')

    await panel.getByLabel('Disposition classification').selectOption('false_positive')
    await panel.getByLabel('Disposition reason').fill('Pianificata con IT, ticket CHG-1234')
    await panel.getByLabel('Disposition evidence JSON').fill('{"ticket":"CHG-1234"}')
    const firstPatch = page.waitForResponse(r => (
      r.url().endsWith(`/api/v1/telemetry/alerts/${alert.id}/disposition`) && r.request().method() === 'PATCH'
    ))
    await panel.getByRole('button', { name: 'Save triage classification' }).click()
    const firstResponse = await firstPatch
    expect(firstResponse.status()).toBe(200)
    expect(await firstResponse.json()).toMatchObject({
      alert_id: alert.id,
      disposition: 'false_positive',
      previous_disposition: null,
      revision: 1,
      evidence: { ticket: 'CHG-1234' },
      correction: false,
      idempotent: false,
    })

    const notice = panel.getByTestId('disposition-notice')
    await expect(notice).toContainText('Triage classification saved: False positive (revision 1)')
    await expect(notice).toContainText('does not resolve the alert')
    await expect(notice).toContainText('Audit action: alert_disposition')
    await expect(panel.getByTestId('alert-disposition-current')).toContainText('False positive')
    await expect(panel.getByTestId('alert-disposition-current')).toContainText('revision 1')
    await expect(detail).toContainText('Unresolved')

    // Correction uses the latest revision returned by the refetched detail.
    const me = await apiCall(page, '/auth/me')
    const actorUsername = String(me.body?.username ?? '')
    expect(actorUsername).toBeTruthy()
    await expect(panel.getByTestId('alert-disposition-current')).toContainText(`by ${actorUsername}`)
    await panel.getByLabel('Disposition classification').selectOption('true_positive')
    await panel.getByLabel('Disposition reason').fill('Confermata attivita sospetta dopo verifica')
    const secondPatch = page.waitForResponse(r => (
      r.url().endsWith(`/api/v1/telemetry/alerts/${alert.id}/disposition`) && r.request().method() === 'PATCH'
    ))
    await panel.getByRole('button', { name: 'Save triage classification' }).click()
    const secondResponse = await secondPatch
    expect(secondResponse.status()).toBe(200)
    expect(await secondResponse.json()).toMatchObject({
      alert_id: alert.id,
      disposition: 'true_positive',
      previous_disposition: 'false_positive',
      revision: 2,
      correction: true,
      idempotent: false,
    })
    await expect(panel.getByTestId('disposition-notice')).toContainText('Triage classification saved: True positive (revision 2, correction)')
    await expect(panel.getByTestId('alert-disposition-current')).toContainText('revision 2')

    const stalePatch = stalePage.waitForResponse(r => (
      r.url().endsWith(`/api/v1/telemetry/alerts/${alert.id}/disposition`) && r.request().method() === 'PATCH'
    ))
    await stalePanel.getByLabel('Disposition classification').selectOption('inconclusive')
    await stalePanel.getByLabel('Disposition reason').fill('Stale form should conflict')
    await stalePanel.getByRole('button', { name: 'Save triage classification' }).click()
    const conflict = await stalePatch
    expect(conflict.status()).toBe(409)
    expect((await conflict.json()).detail).toMatchObject({
      message: 'disposition revision conflict: reload alert and retry',
      current_revision: 2,
    })
    await expect(stalePanel.getByTestId('disposition-error')).toContainText('Disposition not saved: disposition revision conflict: reload alert and retry (current revision 2)')
    await stalePage.close()

    const detailApi = await apiCall(page, `/telemetry/alerts/${alert.id}`)
    expect(detailApi.status).toBe(200)
    expect(detailApi.body.is_resolved).toBe(false)
    expect(detailApi.body.disposition?.disposition).toBe('true_positive')
    expect(detailApi.body.disposition?.revision).toBe(2)
    expect(detailApi.body.disposition?.evidence).toBeNull()

    const auditApi = await apiCall(page, '/audit/logs?action=alert_disposition&limit=100')
    const audit = Array.isArray(auditApi.body) ? auditApi.body : []
    const forAlert = audit.filter((l: any) => String(l.resource_id) === String(alert.id))
    expect(forAlert.length).toBeGreaterThanOrEqual(2)
    expect(forAlert[0].details).toMatchObject({
      alert_id: alert.id,
      disposition: 'true_positive',
      previous_disposition: 'false_positive',
      revision: 2,
      correction: true,
      effect: 'none',
      suppression_created: false,
      rule_changed: false,
      resolved_changed: false,
    })
    const firstAudit = forAlert.find((l: any) => l.details?.revision === 1)
    expect(firstAudit?.details).toMatchObject({
      disposition: 'false_positive',
      revision: 1,
      effect: 'none',
      suppression_created: false,
      rule_changed: false,
      resolved_changed: false,
    })

    // Audit UI exposes the same entry and labels it as triage, not remediation/resolve.
    await openPage(page, 'audit')
    const auditTable = page.getByTestId('audit-table')
    await expect(auditTable).toBeVisible({ timeout: 15000 })
    const auditRow = auditTable.locator('tbody tr', { hasText: 'alert_disposition' }).filter({ hasText: `#${alert.id}` }).first()
    await expect(auditRow).toBeVisible({ timeout: 15000 })
    await auditRow.click()
    const auditDetail = page.getByTestId('audit-detail')
    await expect(auditDetail).toContainText('alert_disposition')
    await expect(auditDetail.getByTestId('audit-disposition-note')).toContainText('Triage classification only — not remediation and not alert resolution.')
    await expect(auditDetail).toContainText('"effect": "none"')
    await expect(auditDetail).toContainText('"resolved_changed": false')
  })

  test('execution ACK requires operator attestation before resolve; operator_attested (not verified) allows resolve', async ({ page }) => {
    await page.goto('/')
    await waitForAuthRecovery(page)
    await cleanupContractPlaybooks(page)
    const name = `e2e-contract-verify-${Date.now()}`
    const triggerProcess = `e2e-contract-ack-${Date.now()}.exe`
    let playbookId: number | null = null
    let alert: { id: number; process_name: string }
    try {
      const created = await apiCall(page, '/soar/playbooks', {
        method: 'POST',
        body: {
          name,
          description: 'temporary isolated playbook: webhook execution ACK then operator attestation',
          is_active: true,
          trigger_event_type: 'PROCESS_CREATED',
          trigger_process_name: triggerProcess,
          actions: [{ action_type: 'webhook', target: 'http://127.0.0.1:8000/api/v1/auth/logout', params: {}, order: 0, autonomy: 'auto' }],
        },
      })
      expect(created.status).toBe(200)
      playbookId = created.body.id
      alert = await createFreshAlert(page, triggerProcess)
      await expect.poll(async () => {
        const detail = await apiCall(page, `/telemetry/alerts/${alert.id}`)
        return Array.isArray(detail.body?.remediations) ? detail.body.remediations.length : 0
      }, { timeout: 15000 }).toBeGreaterThan(0)
    } finally {
      if (playbookId !== null) await apiCall(page, `/soar/playbooks/${playbookId}`, { method: 'DELETE' })
    }

    const detailApi = await apiCall(page, `/telemetry/alerts/${alert!.id}`)
    const remediation = detailApi.body.remediations[0]
    expect(remediation.action).toBe('webhook')
    expect(remediation.status).toBe('ack_ok')

    await openPage(page, 'alerts')
    await page.getByRole('button', { name: 'Unresolved' }).click()
    const row = page.getByRole('button', { name: `${alert!.process_name} alert ${alert!.id}` })
    await expect(row).toBeVisible({ timeout: 15000 })
    await row.click()
    const detail = page.getByRole('region', { name: `Alert ${alert!.id} details` })
    const remPanel = detail.getByTestId('alert-remediation')
    await expect(remPanel).toContainText('webhook', { timeout: 15000 })
    await expect(remPanel).toContainText('Not verified')
    await expect(remPanel).toContainText('status=ack_ok')
    await expect(remPanel).toContainText('Execution ACK received — outcome not yet verified (requires operator attestation)')
    await expect(remPanel).toContainText('verified=false · attested=false · resolution_satisfied=false · verification_basis=none')

    // Execution ACK alone must not allow resolve (real 409).
    const ackBlocked = page.waitForResponse(r => (
      r.url().includes(`/api/v1/telemetry/alerts/${alert!.id}/resolve`) && r.request().method() === 'PATCH'
    ))
    await page.getByRole('button', { name: `Resolve alert ${alert!.id}` }).click()
    const ackBlockedRes = await ackBlocked
    expect(ackBlockedRes.status()).toBe(409)
    const ackBlockedBody = await ackBlockedRes.json()
    expect(ackBlockedBody.detail).toContain(`Cannot resolve alert with unverified remediation: alert=${alert!.id} action=webhook id=${remediation.id} status=ack_ok`)
    await expect(page.getByText(ackBlockedBody.detail)).toBeVisible({ timeout: 10000 })
    expect((await apiCall(page, `/telemetry/alerts/${alert!.id}`)).body.is_resolved).toBe(false)

    // Real 400 errors: positive attestation requires target-bound, fresh evidence.
    const target = String(remediation.target ?? '')
    expect(target).not.toBe('')
    const missingEvidence = await apiCall(page, `/telemetry/remediations/${remediation.id}/verify`, {
      method: 'POST', body: { outcome: 'attested', reason: 'missing evidence check' },
    })
    expect(missingEvidence.status).toBe(400)
    expect(String(missingEvidence.body?.detail)).toContain('evidence is required for operator attestation')
    const wrongTarget = await apiCall(page, `/telemetry/remediations/${remediation.id}/verify`, {
      method: 'POST', body: { outcome: 'attested', reason: 'wrong target check', evidence: { target: 'wrong-target', observed_state: 'process_absent', method: 'E2E check', observed_at: new Date().toISOString() } },
    })
    expect(wrongTarget.status).toBe(400)
    expect(String(wrongTarget.body?.detail)).toContain('evidence.target does not match remediation target')
    const staleEvidence = await apiCall(page, `/telemetry/remediations/${remediation.id}/verify`, {
      method: 'POST', body: { outcome: 'attested', reason: 'stale evidence check', evidence: { target, observed_state: 'process_absent', method: 'E2E check', observed_at: '2020-01-01T00:00:00+00:00' } },
    })
    expect(staleEvidence.status).toBe(400)
    expect(String(staleEvidence.body?.detail)).toContain('stale')

    // The operator attestation is explicit UI/API, not a device-side check.
    const controls = detail.getByTestId(`remediation-verify-controls-${remediation.id}`)
    await expect(controls).toContainText('Operator attestation — human-recorded outcome, not a device-side verification')
    await expect(controls.getByTestId(`remediation-target-${remediation.id}`)).toHaveText(target)
    const observedAt = new Date().toISOString()
    await detail.getByLabel(`Verification reason for remediation ${remediation.id}`).fill('Webhook response observed in E2E log; outcome confirmed')
    await detail.getByLabel(`Observed state for remediation ${remediation.id}`).fill('process_absent')
    await detail.getByLabel(`Verification method for remediation ${remediation.id}`).fill('E2E operator log check')
    await detail.getByLabel(`Observed at timestamp for remediation ${remediation.id}`).fill(observedAt)
    await detail.getByLabel(`Additional verification evidence JSON for remediation ${remediation.id}`).fill('{"ticket":"CHG-E2E"}')
    const verifyResponse = page.waitForResponse(r => (
      r.url().includes(`/api/v1/telemetry/remediations/${remediation.id}/verify`) && r.request().method() === 'POST'
    ))
    await detail.getByTestId(`remediation-verify-${remediation.id}`).click()
    const verifyRes = await verifyResponse
    expect(verifyRes.status()).toBe(200)
    const verifyBody = await verifyRes.json()
    expect(verifyBody).toMatchObject({
      status: 'operator_attested',
      verified: false,
      attested: true,
      resolution_satisfied: true,
      verification_basis: 'operator_attestation',
    })
    expect(verifyBody.verification).toMatchObject({
      outcome: 'operator_attested',
      status: 'operator_attested',
      verification_basis: 'operator_attestation',
    })
    await expect(remPanel).toContainText('status=operator_attested', { timeout: 15000 })
    await expect(remPanel.getByTestId(`remediation-outcome-badge-${remediation.id}`)).toHaveText('Operator-attested')
    await expect(remPanel.getByTestId(`remediation-verification-fields-${remediation.id}`)).toContainText('verified=false · attested=true · resolution_satisfied=true · verification_basis=operator_attestation')
    await expect(remPanel).toContainText('Operator-attested: resolution_satisfied=true, basis=operator_attestation')
    await expect(remPanel).not.toContainText('Technically verified')
    await expect(remPanel).not.toContainText('Verified outcome — analyst attestation recorded')
    await expect(controls).toHaveCount(0)

    // Active-risk alerts require an explicit confirm_risk=true and a reason.
    const riskCheck = page.waitForResponse(r => (
      r.url().includes(`/api/v1/telemetry/alerts/${alert!.id}/resolve`) && r.request().method() === 'PATCH'
    ))
    await page.getByRole('button', { name: `Resolve alert ${alert!.id}` }).click()
    expect((await riskCheck).status()).toBe(409)
    const riskDialog = page.getByTestId('confirm-dialog')
    await expect(riskDialog).toBeVisible()
    await expect(riskDialog).toContainText('active risk signals')
    await riskDialog.getByLabel('Reason for resolving active-risk alert (required)').fill('Operator-attested remediation confirmed; active risk accepted for isolated E2E alert')
    const resolveResponse = page.waitForResponse(r => (
      r.url().includes(`/api/v1/telemetry/alerts/${alert!.id}/resolve`) && r.request().method() === 'PATCH'
    ))
    await riskDialog.getByTestId('confirm-dialog-confirm').click()
    const resolveRes = await resolveResponse
    expect(resolveRes.status()).toBe(200)
    expect(resolveRes.request().postDataJSON()).toMatchObject({
      resolved: true,
      confirm_risk: true,
      reason: expect.stringContaining('Operator-attested remediation confirmed'),
    })
    const feedback = page.getByRole('status').filter({ hasText: 'Marked resolved' })
    await expect(feedback).toBeVisible({ timeout: 10000 })
    await expect(feedback).toContainText('Triage state only — resolve is not a remediation outcome.')
    const after = await apiCall(page, `/telemetry/alerts/${alert!.id}`)
    expect(after.body.is_resolved).toBe(true)

    // Failed attestation is recorded as failed, never satisfied, and keeps resolve blocked.
    const failedProcess = `e2e-contract-failed-${Date.now()}.exe`
    const failedPlaybook = await apiCall(page, '/soar/playbooks', {
      method: 'POST',
      body: {
        name: `e2e-contract-failed-${Date.now()}`,
        description: 'temporary isolated playbook: webhook execution ACK then failed outcome',
        is_active: true,
        trigger_event_type: 'PROCESS_CREATED',
        trigger_process_name: failedProcess,
        actions: [{ action_type: 'webhook', target: 'http://127.0.0.1:8000/api/v1/auth/logout', params: {}, order: 0, autonomy: 'auto' }],
      },
    })
    expect(failedPlaybook.status).toBe(200)
    const failedPlaybookId = failedPlaybook.body.id
    let failedAlert!: { id: number; process_name: string }
    try {
      failedAlert = await createFreshAlert(page, failedProcess)
      await expect.poll(async () => {
        const d = await apiCall(page, `/telemetry/alerts/${failedAlert.id}`)
        const rows = Array.isArray(d.body?.remediations) ? d.body.remediations : []
        return rows[0]?.status ?? ''
      }, { timeout: 15000 }).toBe('ack_ok')
    } finally {
      await apiCall(page, `/soar/playbooks/${failedPlaybookId}`, { method: 'DELETE' })
    }
    const failedDetail = await apiCall(page, `/telemetry/alerts/${failedAlert!.id}`)
    const failedRem = failedDetail.body.remediations[0]
    await openPage(page, 'alerts')
    await page.getByRole('button', { name: 'Unresolved' }).click()
    await page.getByRole('button', { name: 'Refresh alerts' }).click()
    const failedRow = page.getByRole('button', { name: `${failedAlert.process_name} alert ${failedAlert.id}` })
    await expect(failedRow).toBeVisible({ timeout: 15000 })
    await failedRow.click()
    const failedRegion = page.getByRole('region', { name: `Alert ${failedAlert.id} details` })
    const failedPanel = failedRegion.getByTestId('alert-remediation')
    await expect(failedRegion.getByTestId(`remediation-verify-controls-${failedRem.id}`)).toBeVisible({ timeout: 15000 })
    await failedRegion.getByLabel(`Attestation outcome for remediation ${failedRem.id}`).selectOption('failed')
    await failedRegion.getByLabel(`Verification reason for remediation ${failedRem.id}`).fill('Endpoint state did not reach the target outcome')
    const failedPost = page.waitForResponse(r => (
      r.url().includes(`/api/v1/telemetry/remediations/${failedRem.id}/verify`) && r.request().method() === 'POST'
    ))
    await failedRegion.getByTestId(`remediation-verify-${failedRem.id}`).click()
    const failedPostRes = await failedPost
    expect(failedPostRes.status()).toBe(200)
    const failedPostBody = await failedPostRes.json()
    expect(failedPostBody).toMatchObject({
      status: 'failed',
      verified: false,
      attested: false,
      resolution_satisfied: false,
      verification_basis: null,
    })
    await expect(failedPanel).toContainText('status=failed', { timeout: 15000 })
    await expect(failedPanel.getByTestId(`remediation-outcome-badge-${failedRem.id}`)).toHaveText('Not verified')
    await expect(failedPanel).toContainText('verified=false · attested=false · resolution_satisfied=false · verification_basis=none')
    await expect(failedPanel).toContainText('Failed — not verified')
    await expect(failedRegion.getByTestId(`remediation-verify-controls-${failedRem.id}`)).toHaveCount(0)
    const failedResolve = page.waitForResponse(r => r.url().includes(`/api/v1/telemetry/alerts/${failedAlert.id}/resolve`) && r.request().method() === 'PATCH')
    await page.getByRole('button', { name: `Resolve alert ${failedAlert.id}` }).click()
    const failedResolveRes = await failedResolve
    expect(failedResolveRes.status()).toBe(409)
    expect(String((await failedResolveRes.json()).detail)).toContain('Cannot resolve alert with unverified remediation')
    expect((await apiCall(page, `/telemetry/alerts/${failedAlert.id}`)).body.is_resolved).toBe(false)
  })

  test('unverified remediation is shown Not verified and blocks resolve with the real 409 detail', async ({ page }) => {
    await page.goto('/')
    await waitForAuthRecovery(page)
    await cleanupContractPlaybooks(page)
    const name = `e2e-contract-kill-${Date.now()}`
    const triggerProcess = `e2e-contract-kill-${Date.now()}.exe`
    let playbookId: number | null = null
    let alert: { id: number; process_name: string }
    try {
      const created = await apiCall(page, '/soar/playbooks', {
        method: 'POST',
        body: {
          name,
          description: 'temporary isolated playbook: auto-eligible queued quarantine outcome',
          is_active: true,
          trigger_event_type: 'PROCESS_CREATED',
          trigger_process_name: triggerProcess,
          actions: [{ action_type: 'quarantine_binary', target: 'all', params: {}, order: 0, autonomy: 'auto' }],
        },
      })
      expect(created.status).toBe(200)
      playbookId = created.body.id
      alert = await createFreshAlert(page, triggerProcess)
      await expect.poll(async () => {
        const detail = await apiCall(page, `/telemetry/alerts/${alert.id}`)
        const rows = Array.isArray(detail.body?.remediations) ? detail.body.remediations : []
        return rows[0]?.status ?? ''
      }, { timeout: 15000 }).toBe('queued')
    } finally {
      if (playbookId !== null) await apiCall(page, `/soar/playbooks/${playbookId}`, { method: 'DELETE' })
    }

    const detailApi = await apiCall(page, `/telemetry/alerts/${alert!.id}`)
    const remediation = detailApi.body.remediations[0]
    expect(remediation.action).toBe('quarantine_binary')
    expect(remediation.status).toBe('queued')

    await openPage(page, 'alerts')
    await page.getByRole('button', { name: 'Unresolved' }).click()
    const row = page.getByRole('button', { name: `${alert!.process_name} alert ${alert!.id}` })
    await expect(row).toBeVisible({ timeout: 15000 })
    await row.click()
    const detail = page.getByRole('region', { name: `Alert ${alert!.id} details` })
    const remPanel = detail.getByTestId('alert-remediation')
    await expect(remPanel).toContainText('quarantine_binary', { timeout: 15000 })
    await expect(remPanel).toContainText('Not verified')
    await expect(remPanel).toContainText('status=queued')
    await expect(remPanel.getByText('Verified', { exact: true })).toHaveCount(0)

    const resolveResponse = page.waitForResponse(r => (
      r.url().includes(`/api/v1/telemetry/alerts/${alert!.id}/resolve`) && r.request().method() === 'PATCH'
    ))
    await page.getByRole('button', { name: `Resolve alert ${alert!.id}` }).click()
    const blocked = await resolveResponse
    expect(blocked.status()).toBe(409)
    const blockedBody = await blocked.json()
    expect(typeof blockedBody.detail).toBe('string')
    expect(blockedBody.detail).toContain(`Cannot resolve alert with unverified remediation: alert=${alert!.id} action=quarantine_binary id=${remediation.id} status=queued`)
    await expect(page.getByText(blockedBody.detail)).toBeVisible({ timeout: 10000 })

    const after = await apiCall(page, `/telemetry/alerts/${alert!.id}`)
    expect(after.body.is_resolved).toBe(false)
    await expect(page.getByRole('button', { name: `Resolve alert ${alert!.id}` })).toBeVisible({ timeout: 10000 })
  })
})

test.describe('Brain 5.0 SentinelX/OSINT real responses', () => {
  test('OSINT lookup shows provider_status, cache state and unavailable sources honestly', async ({ page }) => {
    await page.goto('/')
    await waitForAuthRecovery(page)
    await openPage(page, 'sentinel')
    await page.getByTestId('sentinel-target').fill('8.8.8.8')
    const responsePromise = page.waitForResponse(r => (
      r.url().includes('/api/v1/osint/ip/8.8.8.8') && r.request().method() === 'GET'
    ))
    await page.getByRole('button', { name: /Start Scan/ }).click()
    const response = await responsePromise
    expect(response.status()).toBe(200)
    const payload = await response.json()
    expect(payload.data).toBeTruthy()
    expect(payload.data.provider_status).toBeTruthy()

    const card = page.getByTestId('osint-provider-status')
    await expect(card).toBeVisible({ timeout: 15000 })
    await expect(page.getByTestId('osint-cache-state')).toHaveText(payload.cached ? 'Cached response' : 'Fresh lookup')
    const providerStatus = payload.data.provider_status as Record<string, unknown>
    for (const [provider, status] of Object.entries(providerStatus)) {
      await expect(page.getByTestId(`osint-provider-${provider}`)).toContainText(`${provider}: ${String(status)}`)
    }
    await expect(page.getByTestId('sentinel-provider-note')).toContainText('configured is not proof of health')

    const statuses = Object.values(providerStatus).map(String)
    if (statuses.some(status => status.toLowerCase() !== 'ok')) {
      await expect(card).toContainText('Missing/unavailable provider data is not a clean verdict.')
    }
    const sources = (payload.data.sources ?? {}) as Record<string, any>
    const errorTestIds: Record<string, string> = {
      abuseipdb: 'osint-abuseipdb-unavailable',
      shodan: 'osint-shodan-unavailable',
      virustotal: 'osint-virustotal-unavailable',
    }
    for (const [provider, testId] of Object.entries(errorTestIds)) {
      const source = sources[provider]
      if (source && typeof source === 'object' && typeof source.error === 'string') {
        const el = page.getByTestId(testId)
        await expect(el).toBeVisible()
        await expect(el).toContainText(source.error)
        await expect(el).toContainText(/not a clean verdict/i)
      }
    }
  })

  test('SentinelX verdict renders real nested provenance/coverage/freshness and alert evidence', async ({ page }) => {
    await page.goto('/')
    await waitForAuthRecovery(page)
    const verdictsApi = await apiCall(page, '/sentinelx/verdicts?limit=20')
    const items: any[] = Array.isArray(verdictsApi.body?.items) ? verdictsApi.body.items : []
    test.skip(items.length === 0, 'No real SentinelX verdict in the isolated stack (requires provider data/fixture)')
    const verdict = items[0]
    const evidence = verdict.evidence ?? {}
    const verdictData = evidence.verdict ?? evidence

    await openPage(page, 'sentinel')
    const card = page.getByTestId(`sentinel-verdict-provenance-${verdict.id}`)
    await expect(card).toBeVisible({ timeout: 15000 })
    const indicator = evidence.indicator ?? verdictData.indicator
    if (indicator) await expect(card).toContainText(`Indicator: ${indicator}`)
    if (verdictData.label) await expect(card).toContainText(`Verdict: ${verdictData.label}`)
    if (verdictData.coverage) await expect(card).toContainText('Coverage:')
    if (verdictData.provenance?.providers) {
      for (const [provider, status] of Object.entries(verdictData.provenance.providers)) {
        await expect(card).toContainText(`${provider}=${String(status)}`)
      }
    }
    if (verdictData.provenance?.origin) await expect(card).toContainText(`origin=${verdictData.provenance.origin}`)
    if (verdictData.freshness?.fetched_at) await expect(card).toContainText('Freshness:')
    if (verdictData.degraded === true) await expect(card).toContainText('Degraded verdict — not a clean result.')
    if (verdictData.coverage?.complete === false) await expect(card).toContainText('Coverage incomplete — not a clean result.')
    if (Array.isArray(verdictData.conflicts) && verdictData.conflicts.length) {
      await expect(card).toContainText(`Conflicts: ${verdictData.conflicts.join(', ')}`)
    }

    const alertsApi = await apiCall(page, '/telemetry/alerts?limit=100')
    const alerts: any[] = Array.isArray(alertsApi.body) ? alertsApi.body : []
    const alert = alerts.find((a: any) => a.event_type === 'sentinelx_ip_verdict' && a.evidence?.indicator === indicator)
    test.skip(!alert, 'No SentinelX alert for the verdict indicator in the isolated stack')
    await openPage(page, 'alerts')
    const row = page.getByRole('button', { name: `${alert.process_name || 'Unknown process'} alert ${alert.id}` })
    await expect(row).toBeVisible({ timeout: 15000 })
    await row.click()
    const detail = page.getByRole('region', { name: `Alert ${alert.id} details` })
    await expect(detail).toContainText('SentinelX Indicator', { timeout: 15000 })
    await expect(detail).toContainText(String(indicator))
    await expect(detail).toContainText('SentinelX Verdict')
    if (verdictData.label) await expect(detail).toContainText(String(verdictData.label))
    await expect(detail).toContainText('SentinelX Coverage')
    await expect(detail).toContainText('SentinelX Providers')
    await expect(detail).toContainText('SentinelX Freshness')
    await expect(detail).toContainText('SentinelX Degraded')
    if (evidence.proposed_rule_id) await expect(detail).toContainText(evidence.proposed_rule_id)
    if (evidence.context?.dst_ip) {
      await expect(detail).toContainText(String(evidence.context.dst_ip))
      await expect(detail).not.toContainText('Not collected for this event (process telemetry only)')
    }
    await expect(detail).not.toContainText('[object Object]')
  })
})

test.describe('Brain 5.0 /auth/me rate limit contract', () => {
  test.use({ extraHTTPHeaders: { 'X-Forwarded-For': RATE_LIMIT_IP } })

  test('429 is transient: shows Retry-After, keeps the session and recovers without login', async ({ page }) => {
    test.setTimeout(150000)
    await page.goto('/')
    const shell = await waitForAuthRecovery(page)
    expect(shell).toBe('sidebar')

    const exhausted = await page.evaluate(async (ip) => {
      let got429 = false
      for (let round = 0; round < 25 && !got429; round++) {
        const statuses = await Promise.all(Array.from({ length: 20 }, () => (
          fetch('/api/v1/auth/me', { headers: { 'X-Forwarded-For': ip } })
            .then(r => r.status)
            .catch(() => 0)
        )))
        got429 = statuses.includes(429)
      }
      return got429
    }, RATE_LIMIT_IP)
    expect(exhausted).toBe(true)

    const mePromise = page.waitForResponse(r => (
      r.url().includes('/api/v1/auth/me') && r.request().method() === 'GET'
    ))
    await page.reload()
    const me = await mePromise
    expect(me.status()).toBe(429)
    const retryAfterRaw = me.headers()['retry-after']
    expect(retryAfterRaw).toBeTruthy()
    const retryAfter = Number(retryAfterRaw)
    expect(retryAfter).toBeGreaterThan(0)

    const alert = page.getByTestId('session-probe-error')
    await expect(alert).toBeVisible({ timeout: 15000 })
    await expect(alert).toContainText('Session check is rate-limited (HTTP 429)')
    await expect(alert).toContainText('The session was not cleared')
    await expect(alert).toContainText(`Retry-After ${retryAfter}s.`)
    await expect(alert).toContainText('Retrying automatically in')
    const countdown = page.getByTestId('session-probe-countdown')
    const firstCountdown = await countdown.innerText()
    await expect(countdown).not.toHaveText(firstCountdown, { timeout: 4000 })
    await expect(page.getByRole('button', { name: 'Sign in instead' })).toBeHidden()
    await expect(page.getByTestId('login-email')).toHaveCount(0)

    const cookies = await page.context().cookies()
    expect(cookies.some(cookie => cookie.name === 'aegis_token' && cookie.value.length > 10)).toBe(true)

    const waitMs = Math.min(120, retryAfter) * 1000
    await expect(page.locator('#nav-dashboard')).toBeVisible({ timeout: waitMs + 25000 })
    await expect(page.getByTestId('session-probe-error')).toHaveCount(0)
    const meAfter = await apiCall(page, '/auth/me')
    expect(meAfter.status).toBe(200)
    expect(meAfter.body.role).toBe('admin')
  })
})
