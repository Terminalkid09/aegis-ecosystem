import { test, expect, type Browser, type Page } from '@playwright/test'
import { execFileSync } from 'node:child_process'
import { openPage, waitForAuthRecovery } from './nav'

const ENROLL_KEY = process.env.E2E_ENROLL_KEY ?? ''
const REDIS_CONTAINER = process.env.E2E_GATE_REDIS_CONTAINER ?? ''
const REDIS_PASSWORD = process.env.E2E_GATE_REDIS_PASSWORD ?? ''
const REDIS_USER = process.env.E2E_GATE_REDIS_USER ?? ''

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

function uniqueStamp() {
  return `${Date.now()}-${Math.floor(Math.random() * 10000)}`
}

async function cleanupGateArtifacts(page: Page) {
  const playbooks = await apiCall(page, '/soar/playbooks')
  if (Array.isArray(playbooks.body)) {
    for (const row of playbooks.body) {
      if (typeof row?.name === 'string' && row.name.startsWith('e2e-gate-')) {
        await apiCall(page, `/soar/playbooks/${row.id}`, { method: 'DELETE' })
      }
    }
  }
  const rules = await apiCall(page, '/rules/')
  if (Array.isArray(rules.body)) {
    for (const row of rules.body) {
      if (typeof row?.name === 'string' && row.name.startsWith('e2e-gate-')) {
        await apiCall(page, `/rules/${row.id}`, { method: 'DELETE' })
      }
    }
  }
}

async function createTempUser(adminPage: Page, role: 'analyst' | 'viewer') {
  const stamp = uniqueStamp()
  const email = `e2e-gate-${role}-${stamp}@gate.local`
  const username = `e2e-gate-${role}-${stamp}`
  const password = `E2eGate${role}Pass123!`
  const created = await apiCall(adminPage, '/users', {
    method: 'POST',
    body: { username, email, password, role },
  })
  expect(created.status).toBe(201)
  return { id: created.body.id as number, email, username, password, role }
}

async function loginAs(browser: Browser, user: { email: string; password: string }) {
  const context = await browser.newContext({ storageState: { cookies: [], origins: [] } })
  const page = await context.newPage()
  await page.goto('/')
  await page.getByTestId('login-email').fill(user.email)
  await page.getByTestId('login-password').fill(user.password)
  await page.locator('form').getByRole('button', { name: 'Sign In' }).click()
  await expect(page.locator('#nav-dashboard')).toBeVisible({ timeout: 20000 })
  return { context, page }
}

async function enrollAgent(page: Page, hostname: string, machineId: string) {
  if (!ENROLL_KEY) throw new Error('E2E_ENROLL_KEY is not set')
  const enrolled = await page.evaluate(async ({ enrollKey, hostname, machineId }) => {
    const res = await fetch('/api/v1/enroll/enroll', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        hostname,
        os: 'linux',
        enroll_key: enrollKey,
        agent_type: 'unified',
        machine_id: machineId,
      }),
    })
    if (!res.ok) throw new Error(`enroll failed: ${res.status} ${await res.text()}`)
    return res.json()
  }, { enrollKey: ENROLL_KEY, hostname, machineId })
  return { agentId: enrolled.agent_id as string, agentSecret: enrolled.agent_secret as string, hostname }
}

async function reportProcess(
  page: Page,
  agent: { agentId: string; agentSecret: string; hostname: string },
  processName: string,
  pid = 4242,
) {
  const result = await page.evaluate(async ({ agentId, agentSecret, hostname, processName, pid }) => {
    const res = await fetch('/api/v1/telemetry/report', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Agent-Id': agentId,
        Authorization: `Bearer ${agentSecret}`,
      },
      body: JSON.stringify({
        agentId,
        timestamp: new Date().toISOString(),
        eventType: 'PROCESS_CREATED',
        hostname,
        os: 'linux',
        pid,
        parentPid: 1000,
        parentProcessName: 'bash',
        processName,
        processPath: `/tmp/${processName}`,
        commandLine: `${processName} -NoProfile -EncodedCommand SQBFAFgA`,
        provenance: 'polling',
        quality: 'degraded',
      }),
    })
    const text = await res.text()
    return { status: res.status, body: text ? JSON.parse(text) : null }
  }, { agentId: agent.agentId, agentSecret: agent.agentSecret, hostname: agent.hostname, processName, pid })
  if (result.status !== 200) throw new Error(`telemetry report failed: ${result.status} ${JSON.stringify(result.body)}`)
}

async function createFreshAlert(page: Page, processName = 'powershell.exe', suffix = 'alert') {
  const stamp = uniqueStamp()
  const hostname = `e2e-gate-${suffix}-${stamp}`
  const agent = await enrollAgent(page, hostname, `e2e-gate-${suffix}-${stamp}`)
  await reportProcess(page, agent, processName)
  let alert: { id: number; process_name: string } | null = null
  await expect.poll(async () => {
    const list = await apiCall(page, '/telemetry/alerts?limit=100')
    const rows = Array.isArray(list.body) ? list.body : []
    const found = rows.find((a: any) => a.agent_hostname === hostname)
    alert = found ? { id: found.id, process_name: found.process_name } : null
    return alert?.id ?? 0
  }, { timeout: 20000 }).toBeGreaterThan(0)
  return { alert: alert as unknown as { id: number; process_name: string }, agent }
}

async function waitExecution(page: Page, playbookId: number, alertId: number) {
  let execution: any = null
  await expect.poll(async () => {
    const listed = await apiCall(page, '/soar/playbook-executions?limit=50')
    const rows = Array.isArray(listed.body) ? listed.body : []
    const found = rows.find((e: any) => e.playbook_id === playbookId && e.alert_id === alertId)
    execution = found ?? null
    return execution?.id ?? 0
  }, { timeout: 15000 }).toBeGreaterThan(0)
  return execution
}

async function pushTelemetryEvent(event: Record<string, unknown>) {
  if (!REDIS_CONTAINER || !REDIS_PASSWORD) {
    throw new Error('E2E_GATE_REDIS_CONTAINER/E2E_GATE_REDIS_PASSWORD are required for the real auto-remediation event path')
  }
  const redisArgs = ['exec', '-i', REDIS_CONTAINER, 'redis-cli'];
  if (REDIS_USER) redisArgs.push('--user', REDIS_USER);
  redisArgs.push('-a', REDIS_PASSWORD, '--no-auth-warning',
    'LPUSH', 'aegis:events', JSON.stringify(event));
  execFileSync('docker', redisArgs, { stdio: 'pipe' })
}

async function waitAlertByProcess(page: Page, processName: string, hostname: string) {
  let alert: any = null
  await expect.poll(async () => {
    const listed = await apiCall(page, '/telemetry/alerts?limit=100')
    const rows = Array.isArray(listed.body) ? listed.body : []
    const found = rows.find((a: any) => a.process_name === processName && a.agent_hostname === hostname)
    alert = found ?? null
    return alert?.id ?? 0
  }, { timeout: 20000 }).toBeGreaterThan(0)
  return alert
}

async function waitRemediation(page: Page, alertId: number, remediationId?: number, expectedStatus?: string) {
  let remediation: any = null
  await expect.poll(async () => {
    const detail = await apiCall(page, `/telemetry/alerts/${alertId}`)
    const rows = Array.isArray(detail.body?.remediations) ? detail.body.remediations : []
    const hit = rows.find((r: any) => (remediationId ? r.id === remediationId : r.action === 'kill_process'))
    if (hit && (!expectedStatus || hit.status === expectedStatus)) {
      remediation = hit
      return 1
    }
    return 0
  }, { timeout: 15000 }).toBe(1)
  return remediation as { id: number; alert_id: number; action: string; target?: string; status: string; details: string }
}

async function ackCommand(page: Page, agent: { agentId: string; agentSecret: string }, body: Record<string, unknown>) {
  return page.evaluate(async ({ agentId, agentSecret, body }) => {
    const res = await fetch('/api/v1/telemetry/commands/ack', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Agent-Id': agentId,
        Authorization: `Bearer ${agentSecret}`,
      },
      body: JSON.stringify(body),
    })
    const text = await res.text()
    let parsed: unknown = null
    try { parsed = text ? JSON.parse(text) : null } catch { parsed = text }
    return { status: res.status, body: parsed }
  }, { agentId: agent.agentId, agentSecret: agent.agentSecret, body })
}

async function openPlaybookExecution(page: Page, executionId: number) {
  const row = page.getByTestId(`playbook-execution-row-${executionId}`)
  await expect(row).toBeVisible({ timeout: 20000 })
  await row.click()
  const detail = page.getByTestId('playbook-execution-detail')
  await expect(detail).toBeVisible()
  return detail
}

async function auditRows(page: Page, action: string, resourceId: number) {
  const audit = await apiCall(page, `/audit/logs?action=${action}&limit=100`)
  const rows = Array.isArray(audit.body) ? audit.body : []
  return rows.filter((row: any) => String(row.resource_id) === String(resourceId))
}

test.describe('Brain autonomy approval gate', () => {
  test('playbook: recommended proposal, UI approve/reject, roles, idempotency, 409/404/422, completed not verified and resolve blocked', async ({ page }) => {
    await page.goto('/')
    await waitForAuthRecovery(page)
    await cleanupGateArtifacts(page)
    const stamp = uniqueStamp()
    let playbookId: number | null = null
    try {
      await openPage(page, 'playbooks')
      await expect(page.getByRole('heading', { name: /SOAR Playbooks/ })).toBeVisible({ timeout: 15000 })

      // Real UI 422: auto opt-in on a high/non-reversible action is rejected by Brain.
      await page.getByRole('button', { name: /New Playbook/ }).click()
      await page.getByLabel('Playbook name').fill(`e2e-gate-pb-${stamp}`)
      await page.getByLabel('Playbook description').fill('gate approval e2e')
      await page.getByLabel('Playbook event type trigger').fill('PROCESS_CREATED')
      await page.getByLabel('Playbook process trigger').fill('powershell.exe')
      await page.getByLabel('Action 1 type').selectOption('kill_process')
      await page.getByLabel('Action 1 target').fill('all')
      await page.getByLabel('Action 1 autonomy').selectOption('auto')
      const badCreate = page.waitForResponse(r => r.url().endsWith('/api/v1/soar/playbooks') && r.request().method() === 'POST')
      await page.getByRole('button', { name: 'Deploy Playbook' }).click()
      expect((await badCreate).status()).toBe(422)
      await expect(page.getByTestId('playbook-create-error')).toContainText('HTTP 422')
      await expect(page.getByTestId('playbook-create-error')).toContainText("Autonomy 'auto' is not allowed for action 'kill_process'")

      // Default recommended creates a proposal that requires approval.
      await page.getByLabel('Action 1 autonomy').selectOption('recommended')
      const goodCreate = page.waitForResponse(r => r.url().endsWith('/api/v1/soar/playbooks') && r.request().method() === 'POST')
      await page.getByRole('button', { name: 'Deploy Playbook' }).click()
      const createdResponse = await goodCreate
      expect(createdResponse.status()).toBe(200)
      const createdBody = await createdResponse.json()
      playbookId = createdBody.id
      await expect(page.getByTestId('playbook-create-error')).toHaveCount(0)
      const playbookCard = page.locator('div', { hasText: `e2e-gate-pb-${stamp}` }).filter({ hasText: 'autonomy=recommended' }).first()
      await expect(playbookCard).toContainText('recommended — proposal only; approval required before execution', { timeout: 15000 })
      await expect(playbookCard).toContainText('autonomy=recommended')
      await expect(playbookCard).toContainText('risk=high')
      await expect(playbookCard).toContainText('reversible=false')
      await expect(playbookCard).toContainText('approver=analyst')
      await expect(playbookCard).toContainText('auto_eligible=false')

      // Execution 1: pending_approval, approval and execution are separate, approve via UI.
      const first = await createFreshAlert(page, 'powershell.exe', 'pb1')
      const e1 = await waitExecution(page, playbookId, first.alert.id)
      expect(e1.status).toBe('pending_approval')
      expect(e1.approval).toMatchObject({ decision: 'pending', required_approver: 'analyst' })
      expect(e1.result?.actions?.[0]).toMatchObject({ autonomy: 'recommended', risk: 'high', reversible: false, decision: 'require_approval', reason: 'default_recommended' })

      await openPage(page, 'playbooks')
      let detail = await openPlaybookExecution(page, e1.id)
      await expect(detail).toContainText(`Execution #${e1.id}`)
      await expect(detail).toContainText('pending_approval')
      await expect(detail).toContainText('Pending approval — no action executed')
      await expect(detail.getByTestId('playbook-required-role')).toContainText('analyst')
      await expect(detail.getByTestId('playbook-execution-approval')).toContainText('Decision: pending')
      await expect(detail.getByTestId('playbook-execution-proposal')).toContainText('autonomy=recommended')
      await expect(detail.getByTestId('playbook-execution-proposal')).toContainText('decision=require_approval')
      await expect(detail.getByTestId('playbook-execution-proposal')).toContainText('proposal only, no command sent')
      await expect(detail.getByTestId('playbook-execution-outcome')).toContainText('No remediation actions recorded — outcome not verified.', { timeout: 15000 })
      await expect(detail.getByTestId('playbook-approve-button')).toBeEnabled()
      await expect(detail.getByTestId('playbook-reject-button')).toBeEnabled()
      await expect(detail.getByTestId('playbook-approve-button')).toHaveAttribute('aria-label', `Approve execution #${e1.id}`)

      await detail.getByLabel('Execution approval reason').fill('malware confermato e2e')
      const approveResponse = page.waitForResponse(r => r.url().endsWith(`/api/v1/soar/playbook-executions/${e1.id}/approval`) && r.request().method() === 'POST')
      await detail.getByTestId('playbook-approve-button').click()
      const approvedRes = await approveResponse
      expect(approvedRes.status()).toBe(200)
      const approvedBody = await approvedRes.json()
      expect(approvedBody.status).toBe('completed')
      expect(approvedBody.approval).toMatchObject({ decision: 'approved', reason: 'malware confermato e2e', required_approver: 'analyst' })
      expect(approvedBody.approval.actor.username).toBeTruthy()
      expect(approvedBody.result.actions[0].status).toBe('queued')

      await expect(detail.getByTestId('playbook-approval-notice')).toContainText('Execution completed is not a verified remediation outcome')
      await expect(detail).toContainText('Completed (execution only — outcome not verified)', { timeout: 15000 })
      await expect(detail).toContainText('Decision: approved')
      await expect(detail.getByTestId('playbook-approval-reason-display')).toContainText('malware confermato e2e')
      await expect(detail.getByTestId('playbook-approve-button')).toHaveCount(0)
      await expect(detail.getByTestId('playbook-execution-outcome')).toContainText('status=queued', { timeout: 15000 })
      await expect(detail.getByTestId('playbook-execution-outcome')).toContainText('Not verified')
      await expect(detail.getByTestId('playbook-execution-outcome')).toContainText('Queued — awaiting agent execution ACK (not verified)')
      // Execution status is completed but the row label never claims a verified outcome.
      const completedRowLabel = page.getByTestId(`playbook-execution-label-${e1.id}`)
      await expect(completedRowLabel).toContainText('Completed (execution only — outcome not verified)')
      await expect(completedRowLabel).not.toContainText('Verified outcome')

      // Idempotency (same decision 200, no new audit/action/remediation) and opposite 409.
      const replay = await apiCall(page, `/soar/playbook-executions/${e1.id}/approval`, { method: 'POST', body: { decision: 'approved' } })
      expect(replay.status).toBe(200)
      expect(replay.body.status).toBe('completed')
      expect(replay.body.approval.decision).toBe('approved')
      const opposite = await apiCall(page, `/soar/playbook-executions/${e1.id}/approval`, { method: 'POST', body: { decision: 'rejected' } })
      expect(opposite.status).toBe(409)
      expect(opposite.body.detail).toContain('execution is completed; no pending approval')
      const approvalAudit = await auditRows(page, 'playbook_approval', e1.id)
      expect(approvalAudit.length).toBe(2)
      expect(approvalAudit.map((r: any) => r.details?.event).sort()).toEqual(['decided', 'requested'])
      const actionAudit = await auditRows(page, 'playbook_action_result', e1.id)
      expect(actionAudit.length).toBe(1)
      expect(actionAudit[0].details.results[0].status).toBe('queued')
      const firstAlert = await apiCall(page, `/telemetry/alerts/${first.alert.id}`)
      expect(firstAlert.body.remediations).toHaveLength(1)
      expect(firstAlert.body.remediations[0].status).toBe('queued')

      // Resolve is blocked while remediation is only queued; real 409 detail is visible.
      await openPage(page, 'alerts')
      await page.getByRole('button', { name: 'Unresolved' }).click()
      await page.getByRole('button', { name: `powershell.exe alert ${first.alert.id}` }).click()
      const alertDetail1 = page.getByRole('region', { name: `Alert ${first.alert.id} details` })
      const remPanel1 = alertDetail1.getByTestId('alert-remediation')
      await expect(remPanel1).toContainText('kill_process', { timeout: 15000 })
      await expect(remPanel1).toContainText('Not verified')
      await expect(remPanel1).toContainText('status=queued')
      await expect(remPanel1).toContainText('Queued — awaiting agent execution ACK (not verified)')
      await expect(remPanel1).not.toContainText(/^Verified/)
      const blockedResolve = page.waitForResponse(r => r.url().endsWith(`/api/v1/telemetry/alerts/${first.alert.id}/resolve`) && r.request().method() === 'PATCH')
      await page.getByRole('button', { name: `Resolve alert ${first.alert.id}` }).click()
      expect((await blockedResolve).status()).toBe(409)
      await expect(page.getByText(/Cannot resolve alert with unverified remediation: .*status=queued/)).toBeVisible({ timeout: 10000 })
      const stillOpen = await apiCall(page, `/telemetry/alerts/${first.alert.id}`)
      expect(stillOpen.body.is_resolved).toBe(false)

      // Real agent ACK is not a verified outcome: Brain normalizes it to ack_ok,
      // resolve stays blocked until the analyst records the outcome attestation.
      const rem1 = firstAlert.body.remediations[0]
      const deliveryId = approvedBody.result.actions[0].delivery_id
      expect(deliveryId).toBeTruthy()
      const ack1 = await ackCommand(page, first.agent, {
        command: 'KILL_PROCESS', status: 'ok', alert_id: first.alert.id, delivery_id: deliveryId, details: 'pid terminated e2e',
      })
      expect(ack1.status).toBe(200)
      const remAfterAck = await waitRemediation(page, first.alert.id, rem1.id, 'ack_ok')
      expect(remAfterAck.status).toBe('ack_ok')
      await page.reload()
      await waitForAuthRecovery(page)
      await openPage(page, 'alerts')
      await page.getByRole('button', { name: 'Unresolved' }).click()
      await page.getByRole('button', { name: `powershell.exe alert ${first.alert.id}` }).click()
      const alertDetail1b = page.getByRole('region', { name: `Alert ${first.alert.id} details` })
      const remPanel1b = alertDetail1b.getByTestId('alert-remediation')
      await expect(remPanel1b).toContainText('status=ack_ok', { timeout: 15000 })
      await expect(remPanel1b).toContainText('Not verified')
      await expect(remPanel1b).toContainText('Execution ACK received — outcome not yet verified (requires operator attestation)')
      await expect(remPanel1b.getByTestId(`remediation-outcome-badge-${rem1.id}`)).toHaveText('Not verified')
      await expect(remPanel1b).not.toContainText('Technically verified')
      const blockedAfterAck = page.waitForResponse(r => r.url().endsWith(`/api/v1/telemetry/alerts/${first.alert.id}/resolve`) && r.request().method() === 'PATCH')
      await page.getByRole('button', { name: `Resolve alert ${first.alert.id}` }).click()
      expect((await blockedAfterAck).status()).toBe(409)
      await expect(page.getByText(/Cannot resolve alert with unverified remediation: .*status=ack_ok/)).toBeVisible({ timeout: 10000 })

      // Operator attestation recorded in the UI; only this unlocks resolve.
      const remTarget = String(remAfterAck.target ?? '')
      expect(remTarget).not.toBe('')
      await alertDetail1b.getByLabel(`Verification reason for remediation ${rem1.id}`).fill('Process termination observed in E2E agent log')
      await alertDetail1b.getByLabel(`Observed state for remediation ${rem1.id}`).fill('pid_absent')
      await alertDetail1b.getByLabel(`Verification method for remediation ${rem1.id}`).fill('E2E operator log check')
      await alertDetail1b.getByLabel(`Observed at timestamp for remediation ${rem1.id}`).fill(new Date().toISOString())
      const verify1 = page.waitForResponse(r => r.url().endsWith(`/api/v1/telemetry/remediations/${rem1.id}/verify`) && r.request().method() === 'POST')
      await alertDetail1b.getByTestId(`remediation-verify-${rem1.id}`).click()
      const verify1Res = await verify1
      expect(verify1Res.status()).toBe(200)
      const verify1Body = await verify1Res.json()
      expect(verify1Body).toMatchObject({
        status: 'operator_attested',
        verified: false,
        attested: true,
        resolution_satisfied: true,
        verification_basis: 'operator_attestation',
      })
      await expect(remPanel1b).toContainText('status=operator_attested', { timeout: 15000 })
      await expect(remPanel1b.getByTestId(`remediation-outcome-badge-${rem1.id}`)).toHaveText('Operator-attested')
      await expect(remPanel1b.getByTestId(`remediation-verification-fields-${rem1.id}`)).toContainText('verified=false · attested=true · resolution_satisfied=true · verification_basis=operator_attestation')
      await expect(remPanel1b).not.toContainText('Verified outcome — analyst attestation recorded')
      await expect(remPanel1b).not.toContainText('Technically verified')
      await expect(alertDetail1b.getByTestId(`remediation-verify-controls-${rem1.id}`)).toHaveCount(0)
      // Active-risk alerts require explicit confirmation and a reason.
      const riskCheck = page.waitForResponse(r => r.url().endsWith(`/api/v1/telemetry/alerts/${first.alert.id}/resolve`) && r.request().method() === 'PATCH')
      await page.getByRole('button', { name: `Resolve alert ${first.alert.id}` }).click()
      expect((await riskCheck).status()).toBe(409)
      const riskDialog = page.getByTestId('confirm-dialog')
      await expect(riskDialog).toBeVisible()
      await expect(riskDialog).toContainText('active risk signals')
      await riskDialog.getByLabel('Reason for resolving active-risk alert (required)').fill('Remediation operator-attested; active risk accepted for isolated E2E alert')
      const resolved = page.waitForResponse(r => r.url().endsWith(`/api/v1/telemetry/alerts/${first.alert.id}/resolve`) && r.request().method() === 'PATCH')
      await riskDialog.getByTestId('confirm-dialog-confirm').click()
      expect((await resolved).status()).toBe(200)
      await expect(page.getByText(/Marked resolved/).first()).toBeVisible({ timeout: 10000 })
      const closed = await apiCall(page, `/telemetry/alerts/${first.alert.id}`)
      expect(closed.body.is_resolved).toBe(true)

      // Execution 2: reject via UI, no remediation, idempotent reject, opposite 409.
      const second = await createFreshAlert(page, 'powershell.exe', 'pb2')
      const e2 = await waitExecution(page, playbookId, second.alert.id)
      expect(e2.status).toBe('pending_approval')
      await openPage(page, 'playbooks')
      detail = await openPlaybookExecution(page, e2.id)
      await expect(detail).toContainText(`Execution #${e2.id}`)
      await detail.getByLabel('Execution approval reason').fill('host critico e2e')
      const rejectResponse = page.waitForResponse(r => r.url().endsWith(`/api/v1/soar/playbook-executions/${e2.id}/approval`) && r.request().method() === 'POST')
      await detail.getByTestId('playbook-reject-button').click()
      const rejectedRes = await rejectResponse
      expect(rejectedRes.status()).toBe(200)
      const rejectedBody = await rejectedRes.json()
      expect(rejectedBody.status).toBe('rejected')
      expect(rejectedBody.approval).toMatchObject({ decision: 'rejected', reason: 'host critico e2e' })
      await expect(detail).toContainText('Execution #' + e2.id + ' rejected: no actions executed.', { timeout: 15000 })
      await expect(detail).toContainText('Rejected — no action executed')
      await expect(detail.getByTestId('playbook-approval-reason-display')).toContainText('host critico e2e')
      await expect(detail.getByTestId('playbook-execution-proposal')).toContainText('proposal only, no command sent')
      await expect(detail.getByTestId('playbook-execution-outcome')).toContainText('No remediation actions recorded — outcome not verified.', { timeout: 15000 })
      await expect(detail.getByTestId('playbook-approve-button')).toHaveCount(0)
      const rejectedAlert = await apiCall(page, `/telemetry/alerts/${second.alert.id}`)
      expect(rejectedAlert.body.remediations).toEqual([])
      const rejectReplay = await apiCall(page, `/soar/playbook-executions/${e2.id}/approval`, { method: 'POST', body: { decision: 'rejected' } })
      expect(rejectReplay.status).toBe(200)
      expect(rejectReplay.body.status).toBe('rejected')
      const rejectOpposite = await apiCall(page, `/soar/playbook-executions/${e2.id}/approval`, { method: 'POST', body: { decision: 'approved' } })
      expect(rejectOpposite.status).toBe(409)
      expect(rejectOpposite.body.detail).toContain('execution is rejected; no pending approval')
      expect((await auditRows(page, 'playbook_approval', e2.id)).length).toBe(2)
      expect((await auditRows(page, 'playbook_action_result', e2.id)).length).toBe(0)

      // Execution 3: stale UI snapshot gets the real 409 from Brain.
      const third = await createFreshAlert(page, 'powershell.exe', 'pb3')
      const e3 = await waitExecution(page, playbookId, third.alert.id)
      await openPage(page, 'playbooks')
      detail = await openPlaybookExecution(page, e3.id)
      await expect(detail.getByTestId('playbook-approve-button')).toBeEnabled()
      const directApprove = await apiCall(page, `/soar/playbook-executions/${e3.id}/approval`, { method: 'POST', body: { decision: 'approved' } })
      expect(directApprove.status).toBe(200)
      expect(directApprove.body.status).toBe('completed')
      const staleAttempt = page.waitForResponse(r => r.url().endsWith(`/api/v1/soar/playbook-executions/${e3.id}/approval`) && r.request().method() === 'POST')
      await detail.getByTestId('playbook-reject-button').click()
      expect((await staleAttempt).status()).toBe(409)
      await expect(detail.getByTestId('playbook-approval-error')).toContainText('HTTP 409: execution is completed; no pending approval', { timeout: 10000 })

      // Real 404 and 422 responses on the playbook approval endpoint.
      const missing = await apiCall(page, '/soar/playbook-executions/999999/approval', { method: 'POST', body: { decision: 'approved' } })
      expect(missing.status).toBe(404)
      expect(missing.body.detail).toBe('playbook execution not found')
      const invalidDecision = await apiCall(page, `/soar/playbook-executions/${e3.id}/approval`, { method: 'POST', body: { decision: 'maybe' } })
      expect(invalidDecision.status).toBe(422)
      expect(invalidDecision.body.detail).toBe('decision must be approved or rejected')
    } finally {
      if (playbookId !== null) await apiCall(page, `/soar/playbooks/${playbookId}`, { method: 'DELETE' })
      await cleanupGateArtifacts(page)
    }
  })

  test('remediation: auto rule pending_approval, UI approve/reject, roles, idempotency, resolve blocked until operator attestation', async ({ page, browser }) => {
    test.skip(!REDIS_CONTAINER || !REDIS_PASSWORD, 'E2E_GATE_REDIS_CONTAINER/E2E_GATE_REDIS_PASSWORD non impostati per il percorso auto-remediation reale')
    await page.goto('/')
    await waitForAuthRecovery(page)
    await cleanupGateArtifacts(page)
    const stamp = uniqueStamp()
    let ruleId: number | null = null
    let viewerContext: Awaited<ReturnType<Browser['newContext']>> | null = null
    try {
      const rule = await apiCall(page, '/rules/', {
        method: 'POST',
        body: {
          name: `e2e-gate-rule-${stamp}`,
          description: 'gate remediation e2e',
          target_field: 'process_name',
          pattern: `e2e-gate-rem-${stamp}-.*\\.exe`,
          severity: 'HIGH',
          is_active: true,
          auto_remediation: 'kill_process',
        },
      })
      expect(rule.status).toBe(200)
      ruleId = rule.body.id

      const hostname = `e2e-gate-rem-${stamp}`
      const agent = await enrollAgent(page, hostname, `e2e-gate-rem-${stamp}`)

      const pushEvent = (suffix: string, pid: number) => pushTelemetryEvent({
        eventId: `e2e-gate-evt-${stamp}-${suffix}`,
        agentId: agent.agentId,
        timestamp: new Date().toISOString(),
        eventType: 'PROCESS_CREATED',
        hostname,
        os: 'linux',
        pid,
        parentPid: 1000,
        parentProcessName: 'bash',
        processName: `e2e-gate-rem-${stamp}-${suffix}.exe`,
        processPath: `/tmp/e2e-gate-rem-${stamp}-${suffix}.exe`,
        commandLine: `e2e-gate-rem-${stamp}-${suffix}.exe --test`,
        provenance: 'polling',
        quality: 'degraded',
      })

      // Pending remediation from real Redis consumer + custom rule.
      pushEvent('approve', 5151)
      const alert1 = await waitAlertByProcess(page, `e2e-gate-rem-${stamp}-approve.exe`, hostname)
      const rem1 = await waitRemediation(page, alert1.id, undefined, 'pending_approval')
      expect(rem1.details).toContain('Approval required: kill_process is high risk')
      expect(rem1.details).toContain('no command sent')
      const listedRemediations = await apiCall(page, '/telemetry/remediations?limit=50')
      expect(Array.isArray(listedRemediations.body) && listedRemediations.body.some((r: any) => r.id === rem1.id && r.status === 'pending_approval')).toBe(true)

      await openPage(page, 'alerts')
      await page.getByRole('button', { name: 'Unresolved' }).click()
      await page.getByRole('button', { name: `e2e-gate-rem-${stamp}-approve.exe alert ${alert1.id}` }).click()
      const region1 = page.getByRole('region', { name: `Alert ${alert1.id} details` })
      const panel1 = region1.getByTestId('alert-remediation')
      await expect(panel1).toContainText('status=pending_approval', { timeout: 15000 })
      await expect(panel1).toContainText('Pending approval — decision required (not verified)')
      await expect(panel1).toContainText('Not verified')
      await expect(panel1).toContainText(rem1.details)
      await expect(region1.getByTestId(`remediation-required-role-${rem1.id}`)).toContainText('Required role: analyst')
      await expect(region1.getByTestId(`remediation-role-note-${rem1.id}`)).toContainText('Your role: admin — allowed to decide.')
      await expect(region1.getByTestId(`remediation-approve-${rem1.id}`)).toBeEnabled()
      await expect(region1.getByTestId(`remediation-reject-${rem1.id}`)).toBeEnabled()

      // Resolve blocked while pending_approval (before any command can be queued).
      const blockedPending = page.waitForResponse(r => r.url().endsWith(`/api/v1/telemetry/alerts/${alert1.id}/resolve`) && r.request().method() === 'PATCH')
      await page.getByRole('button', { name: `Resolve alert ${alert1.id}` }).click()
      expect((await blockedPending).status()).toBe(409)
      await expect(page.getByText(/Cannot resolve alert with unverified remediation: .*status=pending_approval/)).toBeVisible({ timeout: 10000 })
      expect((await apiCall(page, `/telemetry/alerts/${alert1.id}`)).body.is_resolved).toBe(false)

      // Approve via UI with reason: queued is still not verified.
      await region1.getByLabel(`Reason for remediation ${rem1.id}`).fill('malware confermato e2e')
      const approveRem = page.waitForResponse(r => r.url().endsWith(`/api/v1/telemetry/remediations/${rem1.id}/approval`) && r.request().method() === 'POST')
      await region1.getByTestId(`remediation-approve-${rem1.id}`).click()
      const approveRemRes = await approveRem
      expect(approveRemRes.status()).toBe(200)
      const approveRemBody = await approveRemRes.json()
      expect(approveRemBody.status).toBe('queued')
      expect(approveRemBody.details).toContain('[approval=approved')
      expect(approveRemBody.details).toContain('malware confermato e2e')
      expect(approveRemBody.details).toContain('Command queued: KILL_PROCESS')
      const deliveryId = /delivery_id=([a-f0-9]+)/.exec(approveRemBody.details || '')?.[1]
      expect(deliveryId).toBeTruthy()
      await expect(region1.getByTestId('remediation-approval-notice')).toContainText('status=queued')
      await expect(region1.getByTestId('remediation-approval-notice')).toContainText('Alert remains unresolved until an execution ACK followed by a valid operator attestation (or technical verification).')
      await expect(panel1).toContainText('status=queued', { timeout: 15000 })
      await expect(panel1).toContainText('Queued — awaiting agent execution ACK (not verified)')
      await expect(panel1).toContainText('Not verified')
      await expect(region1.getByTestId(`remediation-approve-${rem1.id}`)).toHaveCount(0)

      // Resolve still blocked while queued.
      const blockedQueued = page.waitForResponse(r => r.url().endsWith(`/api/v1/telemetry/alerts/${alert1.id}/resolve`) && r.request().method() === 'PATCH')
      await page.getByRole('button', { name: `Resolve alert ${alert1.id}` }).click()
      expect((await blockedQueued).status()).toBe(409)
      await expect(page.getByText(/Cannot resolve alert with unverified remediation: .*status=queued/)).toBeVisible({ timeout: 10000 })

      // Idempotency, opposite 409, 422 and audit once.
      const replayApprove = await apiCall(page, `/telemetry/remediations/${rem1.id}/approval`, { method: 'POST', body: { decision: 'approved' } })
      expect(replayApprove.status).toBe(200)
      expect(replayApprove.body.status).toBe('queued')
      expect(replayApprove.body.details).toContain(deliveryId)
      const oppositeReject = await apiCall(page, `/telemetry/remediations/${rem1.id}/approval`, { method: 'POST', body: { decision: 'rejected' } })
      expect(oppositeReject.status).toBe(409)
      expect(oppositeReject.body.detail).toContain('remediation is queued; no pending approval')
      const invalidDecision = await apiCall(page, `/telemetry/remediations/${rem1.id}/approval`, { method: 'POST', body: { decision: 'maybe' } })
      expect(invalidDecision.status).toBe(422)
      expect(invalidDecision.body.detail).toBe('decision must be approved or rejected')
      const approvalAudit1 = (await auditRows(page, 'auto_remediation_approval', alert1.id))
        .filter((row: any) => row.details?.remediation_id === rem1.id)
      expect(approvalAudit1.length).toBe(1)
      expect(approvalAudit1[0].details).toMatchObject({ decision: 'approved', result_status: 'queued', required_approver: 'analyst' })
      const requestAudit1 = (await auditRows(page, 'auto_remediation', alert1.id))
        .filter((row: any) => row.details?.remediation_id === rem1.id)
      expect(requestAudit1.length).toBe(1)
      expect(requestAudit1[0].details).toMatchObject({ status: 'pending_approval', decision: 'pending_approval', approval_required: true, delivery_id: null, approver: 'analyst' })

      // Agent ACK is not a verified outcome: backend normalizes positive ACK to
      // ack_ok, the alert stays unresolved and resolve is still blocked.
      const ackOk = await ackCommand(page, agent, {
        command: 'KILL_PROCESS', status: 'ok', alert_id: alert1.id, delivery_id: deliveryId, details: 'pid terminated e2e',
      })
      expect(ackOk.status).toBe(200)
      const remAfterAck = await waitRemediation(page, alert1.id, rem1.id, 'ack_ok')
      expect(remAfterAck.status).toBe('ack_ok')
      await page.reload()
      await waitForAuthRecovery(page)
      await openPage(page, 'alerts')
      await page.getByRole('button', { name: 'Unresolved' }).click()
      await page.getByRole('button', { name: `e2e-gate-rem-${stamp}-approve.exe alert ${alert1.id}` }).click()
      const region1b = page.getByRole('region', { name: `Alert ${alert1.id} details` })
      const remPanel1b = region1b.getByTestId('alert-remediation')
      await expect(remPanel1b).toContainText('status=ack_ok', { timeout: 15000 })
      await expect(remPanel1b).toContainText('Not verified')
      await expect(remPanel1b).toContainText('Execution ACK received — outcome not yet verified (requires operator attestation)')
      await expect(region1b.getByTestId(`remediation-verify-controls-${rem1.id}`)).toContainText('Operator attestation')
      await expect(region1b.getByTestId(`remediation-verify-controls-${rem1.id}`)).toContainText('human-recorded outcome, not a device-side verification')
      await expect(remPanel1b.getByTestId(`remediation-outcome-badge-${rem1.id}`)).toHaveText('Not verified')
      await expect(remPanel1b).not.toContainText('Technically verified')

      const blockedAck = page.waitForResponse(r => r.url().endsWith(`/api/v1/telemetry/alerts/${alert1.id}/resolve`) && r.request().method() === 'PATCH')
      await page.getByRole('button', { name: `Resolve alert ${alert1.id}` }).click()
      expect((await blockedAck).status()).toBe(409)
      await expect(page.getByText(/Cannot resolve alert with unverified remediation: .*status=ack_ok/)).toBeVisible({ timeout: 10000 })
      expect((await apiCall(page, `/telemetry/alerts/${alert1.id}`)).body.is_resolved).toBe(false)

      // Missing reason is rejected client-side before any API call.
      await region1b.getByTestId(`remediation-verify-${rem1.id}`).click()
      await expect(region1b.getByRole('alert')).toContainText('Verification reason is required')
      await expect(remPanel1b).toContainText('status=ack_ok')

      // Operator records the human attestation (real POST /verify); status is operator_attested, never verified.
      const remTarget = String(remAfterAck.target ?? '')
      expect(remTarget).not.toBe('')
      const observedState = 'pid_5151_absent'
      const method = 'E2E operator log check'
      const observedAt = new Date().toISOString()
      const reason = 'Process pid 5151 observed absent after ACK'
      await region1b.getByLabel(`Verification reason for remediation ${rem1.id}`).fill(reason)
      await region1b.getByLabel(`Observed state for remediation ${rem1.id}`).fill(observedState)
      await region1b.getByLabel(`Verification method for remediation ${rem1.id}`).fill(method)
      await region1b.getByLabel(`Observed at timestamp for remediation ${rem1.id}`).fill(observedAt)
      await region1b.getByLabel(`Additional verification evidence JSON for remediation ${rem1.id}`).fill('{"ticket":"CHG-E2E"}')
      const verifyResp = page.waitForResponse(r => r.url().endsWith(`/api/v1/telemetry/remediations/${rem1.id}/verify`) && r.request().method() === 'POST')
      await region1b.getByTestId(`remediation-verify-${rem1.id}`).click()
      const verifiedRes = await verifyResp
      expect(verifiedRes.status()).toBe(200)
      const verifiedBody = await verifiedRes.json()
      expect(verifiedBody).toMatchObject({
        status: 'operator_attested',
        verified: false,
        attested: true,
        resolution_satisfied: true,
        verification_basis: 'operator_attestation',
      })
      expect(verifiedBody.verification).toMatchObject({ outcome: 'operator_attested', verification_basis: 'operator_attestation' })
      await expect(remPanel1b).toContainText('status=operator_attested', { timeout: 15000 })
      await expect(remPanel1b.getByTestId(`remediation-outcome-badge-${rem1.id}`)).toHaveText('Operator-attested')
      await expect(remPanel1b.getByTestId(`remediation-verification-fields-${rem1.id}`)).toContainText('verified=false · attested=true · resolution_satisfied=true · verification_basis=operator_attestation')
      await expect(remPanel1b).not.toContainText('Verified outcome — analyst attestation recorded')
      await expect(remPanel1b).not.toContainText('Technically verified')
      await expect(region1b.getByTestId(`remediation-verify-controls-${rem1.id}`)).toHaveCount(0)
      await expect(region1b.getByRole('status').filter({ hasText: 'outcome recorded by operator attestation' })).toContainText('not a device verification')

      // Idempotent replay with identical evidence is 200; a later "failed" correction is 409.
      const replayVerify = await apiCall(page, `/telemetry/remediations/${rem1.id}/verify`, {
        method: 'POST',
        body: {
          outcome: 'attested',
          reason,
          evidence: {
            ticket: 'CHG-E2E',
            target: remTarget,
            observed_state: observedState,
            method,
            observed_at: observedAt,
            alert_id: alert1.id,
            remediation_id: rem1.id,
          },
        },
      })
      expect(replayVerify.status).toBe(200)
      expect(replayVerify.body.idempotent).toBe(true)
      expect(replayVerify.body.verification).toMatchObject({ outcome: 'operator_attested', idempotent: true, changed: false })
      const failedAfterAttested = await apiCall(page, `/telemetry/remediations/${rem1.id}/verify`, {
        method: 'POST', body: { outcome: 'failed', reason: 'attempt after attestation' },
      })
      expect(failedAfterAttested.status).toBe(409)
      expect(failedAfterAttested.body.detail).toContain('already terminal')

      // Only the operator attestation unlocks resolve; still a triage state only.
      const resolved = page.waitForResponse(r => r.url().endsWith(`/api/v1/telemetry/alerts/${alert1.id}/resolve`) && r.request().method() === 'PATCH')
      await page.getByRole('button', { name: `Resolve alert ${alert1.id}` }).click()
      expect((await resolved).status()).toBe(200)
      await expect(page.getByText(/Marked resolved/).first()).toBeVisible({ timeout: 10000 })
      expect((await apiCall(page, `/telemetry/alerts/${alert1.id}`)).body.is_resolved).toBe(true)
      const verifyAudit = await auditRows(page, 'remediation_outcome_attested', alert1.id)
      expect(verifyAudit.length).toBeGreaterThanOrEqual(1)

      // Rejection flow: reject via UI, no command, ACK cannot verify rejected row, resolve blocked.
      pushEvent('reject', 5252)
      const alert2 = await waitAlertByProcess(page, `e2e-gate-rem-${stamp}-reject.exe`, hostname)
      const rem2 = await waitRemediation(page, alert2.id, undefined, 'pending_approval')
      await openPage(page, 'alerts')
      await page.getByRole('button', { name: 'Unresolved' }).click()
      await page.getByRole('button', { name: `e2e-gate-rem-${stamp}-reject.exe alert ${alert2.id}` }).click()
      const region2 = page.getByRole('region', { name: `Alert ${alert2.id} details` })
      const panel2 = region2.getByTestId('alert-remediation')
      await expect(panel2).toContainText('status=pending_approval', { timeout: 15000 })
      await region2.getByLabel(`Reason for remediation ${rem2.id}`).fill('non confermato e2e')
      const rejectRem = page.waitForResponse(r => r.url().endsWith(`/api/v1/telemetry/remediations/${rem2.id}/approval`) && r.request().method() === 'POST')
      await region2.getByTestId(`remediation-reject-${rem2.id}`).click()
      const rejectRemRes = await rejectRem
      expect(rejectRemRes.status()).toBe(200)
      const rejectRemBody = await rejectRemRes.json()
      expect(rejectRemBody.status).toBe('rejected')
      expect(rejectRemBody.details).toContain('[approval=rejected')
      expect(rejectRemBody.details).toContain('non confermato e2e')
      await expect(region2.getByTestId('remediation-approval-notice')).toContainText('rejected: no command executed; alert remains unresolved.')
      await expect(panel2).toContainText('status=rejected', { timeout: 15000 })
      await expect(panel2).toContainText('Rejected — no command executed (not verified)')
      await expect(panel2).toContainText('Not verified')
      await expect(region2.getByTestId(`remediation-approve-${rem2.id}`)).toHaveCount(0)

      const blockedRejected = page.waitForResponse(r => r.url().endsWith(`/api/v1/telemetry/alerts/${alert2.id}/resolve`) && r.request().method() === 'PATCH')
      await page.getByRole('button', { name: `Resolve alert ${alert2.id}` }).click()
      expect((await blockedRejected).status()).toBe(409)
      await expect(page.getByText(/Cannot resolve alert with unverified remediation: .*status=rejected/)).toBeVisible({ timeout: 10000 })
      expect((await apiCall(page, `/telemetry/alerts/${alert2.id}`)).body.is_resolved).toBe(false)

      const ackRejected = await ackCommand(page, agent, { command: 'KILL_PROCESS', status: 'ok', alert_id: alert2.id })
      expect(ackRejected.status).toBe(200)
      const rem2AfterAck = await waitRemediation(page, alert2.id, rem2.id)
      expect(rem2AfterAck.status).toBe('rejected')
      expect((await apiCall(page, `/telemetry/alerts/${alert2.id}`)).body.is_resolved).toBe(false)
      const replayReject = await apiCall(page, `/telemetry/remediations/${rem2.id}/approval`, { method: 'POST', body: { decision: 'rejected' } })
      expect(replayReject.status).toBe(200)
      expect(replayReject.body.status).toBe('rejected')
      const oppositeApprove = await apiCall(page, `/telemetry/remediations/${rem2.id}/approval`, { method: 'POST', body: { decision: 'approved' } })
      expect(oppositeApprove.status).toBe(409)
      expect(oppositeApprove.body.detail).toContain('remediation is rejected; no pending approval')
      const approvalAudit2 = (await auditRows(page, 'auto_remediation_approval', alert2.id))
        .filter((row: any) => row.details?.remediation_id === rem2.id)
      expect(approvalAudit2.length).toBe(1)
      expect(approvalAudit2[0].details).toMatchObject({ decision: 'rejected', result_status: 'rejected' })

      // Real remediation 404 for admin (role check already passed), plus viewer denied UI/API.
      const missing = await apiCall(page, '/telemetry/remediations/999999/approval', { method: 'POST', body: { decision: 'approved' } })
      expect(missing.status).toBe(404)
      expect(missing.body.detail).toBe('remediation not found')

      pushEvent('viewer', 5353)
      const alert3 = await waitAlertByProcess(page, `e2e-gate-rem-${stamp}-viewer.exe`, hostname)
      const rem3 = await waitRemediation(page, alert3.id, undefined, 'pending_approval')
      const viewer = await createTempUser(page, 'viewer')
      const viewerLogin = await loginAs(browser, viewer)
      viewerContext = viewerLogin.context
      const viewerPage = viewerLogin.page
      await openPage(viewerPage, 'alerts')
      await viewerPage.getByRole('button', { name: 'Unresolved' }).click()
      await viewerPage.getByRole('button', { name: `e2e-gate-rem-${stamp}-viewer.exe alert ${alert3.id}` }).click()
      const viewerRegion = viewerPage.getByRole('region', { name: `Alert ${alert3.id} details` })
      await expect(viewerRegion.getByTestId(`remediation-required-role-${rem3.id}`)).toContainText('Required role: analyst', { timeout: 15000 })
      await expect(viewerRegion.getByTestId(`remediation-role-note-${rem3.id}`)).toContainText('Your role: viewer')
      await expect(viewerRegion.getByTestId(`remediation-role-note-${rem3.id}`)).toContainText('Approval disabled: required role analyst or admin; your role is viewer.')
      await expect(viewerRegion.getByTestId(`remediation-approve-${rem3.id}`)).toBeDisabled()
      await expect(viewerRegion.getByTestId(`remediation-reject-${rem3.id}`)).toBeDisabled()
      const viewerTry = await apiCall(viewerPage, `/telemetry/remediations/${rem3.id}/approval`, { method: 'POST', body: { decision: 'approved' } })
      expect(viewerTry.status).toBe(403)
      expect(viewerTry.body.detail).toBe('Remediation approval requires analyst or admin role')
      // Viewer is also denied the operator attestation endpoint (triage permission).
      const viewerVerify = await apiCall(viewerPage, `/telemetry/remediations/${rem3.id}/verify`, {
        method: 'POST', body: { outcome: 'attested', reason: 'viewer attestation attempt' },
      })
      expect(viewerVerify.status).toBe(403)
      expect(typeof viewerVerify.body.detail).toBe('string')
      expect((await waitRemediation(page, alert3.id, rem3.id)).status).toBe('pending_approval')
    } finally {
      if (viewerContext) await viewerContext.close()
      if (ruleId !== null) await apiCall(page, `/rules/${ruleId}`, { method: 'DELETE' })
      await cleanupGateArtifacts(page)
    }
  })

  test('roles: admin-required execution disabled for analyst/viewer, real 403 responses and real 403 shown in UI after role downgrade', async ({ page, browser }) => {
    await page.goto('/')
    await waitForAuthRecovery(page)
    await cleanupGateArtifacts(page)
    const stamp = uniqueStamp()
    let adminPlaybookId: number | null = null
    let killPlaybookId: number | null = null
    let analystContext: Awaited<ReturnType<Browser['newContext']>> | null = null
    let viewerContext: Awaited<ReturnType<Browser['newContext']>> | null = null
    try {
      const adminProcess = `e2e-gate-admin-${stamp}.exe`
      const adminPlaybook = await apiCall(page, '/soar/playbooks', {
        method: 'POST',
        body: {
          name: `e2e-gate-admin-pb-${stamp}`,
          description: 'admin-required unknown action',
          is_active: true,
          trigger_event_type: 'PROCESS_CREATED',
          trigger_process_name: adminProcess,
          actions: [{ action_type: 'teleport_host', target: 'all', params: {}, order: 0 }],
        },
      })
      expect(adminPlaybook.status).toBe(200)
      adminPlaybookId = adminPlaybook.body.id
      const adminAlert = await createFreshAlert(page, adminProcess, 'role-admin')
      const adminExec = await waitExecution(page, adminPlaybookId, adminAlert.alert.id)
      expect(adminExec.status).toBe('pending_approval')
      expect(adminExec.approval).toMatchObject({ decision: 'pending', required_approver: 'admin' })

      const analyst = await createTempUser(page, 'analyst')
      const viewer = await createTempUser(page, 'viewer')
      const analystLogin = await loginAs(browser, analyst)
      analystContext = analystLogin.context
      const analystPage = analystLogin.page
      const viewerLogin = await loginAs(browser, viewer)
      viewerContext = viewerLogin.context
      const viewerPage = viewerLogin.page

      // Analyst cannot decide admin-required execution: UI disabled + real API 403.
      await openPage(analystPage, 'playbooks')
      let analystDetail = await openPlaybookExecution(analystPage, adminExec.id)
      await expect(analystDetail.getByTestId('playbook-required-role')).toContainText('admin')
      await expect(analystDetail.getByTestId('playbook-required-role')).toContainText('(admin only)')
      await expect(analystDetail.getByTestId('playbook-approval-role-note')).toContainText('Your role: analyst')
      await expect(analystDetail.getByTestId('playbook-approval-role-note')).toContainText('required role admin (admin only)')
      await expect(analystDetail.getByTestId('playbook-approve-button')).toBeDisabled()
      await expect(analystDetail.getByTestId('playbook-reject-button')).toBeDisabled()
      const analystTry = await apiCall(analystPage, `/soar/playbook-executions/${adminExec.id}/approval`, { method: 'POST', body: { decision: 'approved' } })
      expect(analystTry.status).toBe(403)
      expect(analystTry.body.detail).toBe('approval requires role admin or admin')
      expect((await waitExecution(page, adminPlaybookId, adminAlert.alert.id)).status).toBe('pending_approval')

      // Viewer cannot decide any execution: UI disabled + real API 403.
      await openPage(viewerPage, 'playbooks')
      const viewerDetail = await openPlaybookExecution(viewerPage, adminExec.id)
      await expect(viewerDetail.getByTestId('playbook-required-role')).toContainText('admin')
      await expect(viewerDetail.getByTestId('playbook-approval-role-note')).toContainText('Your role: viewer')
      await expect(viewerDetail.getByTestId('playbook-approve-button')).toBeDisabled()
      await expect(viewerDetail.getByTestId('playbook-reject-button')).toBeDisabled()
      const viewerTry = await apiCall(viewerPage, `/soar/playbook-executions/${adminExec.id}/approval`, { method: 'POST', body: { decision: 'approved' } })
      expect(viewerTry.status).toBe(403)
      expect(viewerTry.body.detail).toBe('Playbook changes require analyst or admin role')

      // Admin approves the unknown action: real execution fails, never a verified success.
      await openPage(page, 'playbooks')
      const adminDetail = await openPlaybookExecution(page, adminExec.id)
      await expect(adminDetail.getByTestId('playbook-approve-button')).toBeEnabled()
      const adminApprove = page.waitForResponse(r => r.url().endsWith(`/api/v1/soar/playbook-executions/${adminExec.id}/approval`) && r.request().method() === 'POST')
      await adminDetail.getByTestId('playbook-approve-button').click()
      const adminApproveRes = await adminApprove
      expect(adminApproveRes.status()).toBe(200)
      const adminApprovedBody = await adminApproveRes.json()
      expect(adminApprovedBody.status).toBe('failed')
      expect(adminApprovedBody.approval).toMatchObject({ decision: 'approved', required_approver: 'admin' })
      expect(adminApprovedBody.result.actions[0]).toMatchObject({ status: 'failed', output: 'Unknown action type: teleport_host' })
      await expect(adminDetail).toContainText('Failed — not verified', { timeout: 15000 })
      await expect(adminDetail.getByTestId('playbook-execution-proposal')).toContainText('Unknown action type: teleport_host')
      await expect(adminDetail.getByTestId('playbook-execution-proposal')).toContainText('Not verified')

      // Real 404/422 on the playbook approval endpoint.
      const missing = await apiCall(page, '/soar/playbook-executions/999999/approval', { method: 'POST', body: { decision: 'approved' } })
      expect(missing.status).toBe(404)
      expect(missing.body.detail).toBe('playbook execution not found')
      const invalid = await apiCall(page, `/soar/playbook-executions/${adminExec.id}/approval`, { method: 'POST', body: { decision: 'invalid' } })
      expect(invalid.status).toBe(422)
      expect(invalid.body.detail).toBe('decision must be approved or rejected')

      // Analyst-required pending execution: downgrade the analyst while the UI still shows the button;
      // clicking sends the real POST and Brain returns the real 403, rendered in the UI.
      const killProcess = `e2e-gate-kill-${stamp}.exe`
      const killPlaybook = await apiCall(page, '/soar/playbooks', {
        method: 'POST',
        body: {
          name: `e2e-gate-kill-pb-${stamp}`,
          description: 'analyst-required action for stale role UI 403',
          is_active: true,
          trigger_event_type: 'PROCESS_CREATED',
          trigger_process_name: killProcess,
          actions: [{ action_type: 'kill_process', target: 'all', params: {}, order: 0 }],
        },
      })
      expect(killPlaybook.status).toBe(200)
      killPlaybookId = killPlaybook.body.id
      const killAlert = await createFreshAlert(page, killProcess, 'role-stale')
      const killExec = await waitExecution(page, killPlaybookId, killAlert.alert.id)
      expect(killExec.status).toBe('pending_approval')
      expect(killExec.approval).toMatchObject({ required_approver: 'analyst' })

      await openPage(analystPage, 'playbooks')
      analystDetail = await openPlaybookExecution(analystPage, killExec.id)
      await expect(analystDetail.getByTestId('playbook-approve-button')).toBeEnabled()
      const downgrade = await apiCall(page, `/users/${analyst.id}`, { method: 'PATCH', body: { role: 'viewer' } })
      expect(downgrade.status).toBe(200)
      const staleRoleAttempt = analystPage.waitForResponse(r => r.url().endsWith(`/api/v1/soar/playbook-executions/${killExec.id}/approval`) && r.request().method() === 'POST')
      await analystDetail.getByTestId('playbook-approve-button').click()
      expect((await staleRoleAttempt).status()).toBe(403)
      await expect(analystDetail.getByTestId('playbook-approval-error')).toContainText('HTTP 403: Playbook changes require analyst or admin role', { timeout: 10000 })
      expect((await waitExecution(page, killPlaybookId, killAlert.alert.id)).status).toBe('pending_approval')
    } finally {
      if (analystContext) await analystContext.close()
      if (viewerContext) await viewerContext.close()
      if (adminPlaybookId !== null) await apiCall(page, `/soar/playbooks/${adminPlaybookId}`, { method: 'DELETE' })
      if (killPlaybookId !== null) await apiCall(page, `/soar/playbooks/${killPlaybookId}`, { method: 'DELETE' })
      await cleanupGateArtifacts(page)
    }
  })
})
