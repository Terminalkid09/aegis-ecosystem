import { test, expect } from '@playwright/test'
import { openPage, waitForAuthRecovery } from './nav'

const ENROLL_KEY = process.env.E2E_ENROLL_KEY ?? ''

export async function createFreshAlert(page: import('@playwright/test').Page, processName = 'powershell.exe'): Promise<{ id: number; agent_hostname: string; process_name: string }> {
  if (!ENROLL_KEY) throw new Error('E2E_ENROLL_KEY is not set; cannot create a fresh isolated alert')
  const stamp = `${Date.now()}-${Math.floor(Math.random() * 10000)}`
  const hostname = `e2e-alert-${stamp}`
  const enrolled = await page.evaluate(async ({ enrollKey, hostname, stamp }) => {
    const enroll = await fetch('/api/v1/enroll/enroll', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        hostname,
        os: 'linux',
        enroll_key: enrollKey,
        agent_type: 'unified',
        machine_id: `e2e-alert-${stamp}`,
      }),
    })
    if (!enroll.ok) throw new Error(`enroll failed: ${enroll.status} ${await enroll.text()}`)
    return enroll.json()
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
  let alert: { id: number; agent_hostname: string; process_name: string } | undefined
  await expect.poll(async () => {
    const list = await page.evaluate(async (host) => {
      const res = await fetch('/api/v1/telemetry/alerts?limit=100')
      const body = res.ok ? await res.json() : []
      return Array.isArray(body) ? body.filter((a: any) => a.agent_hostname === host) : []
    }, hostname)
    alert = list[0]
    return alert?.id ?? 0
  }, { timeout: 20000 }).toBeGreaterThan(0)
  return alert as { id: number; agent_hostname: string; process_name: string }
}

async function ensureUnresolvedAlert(page: import('@playwright/test').Page) {
  const alert = await createFreshAlert(page)
  await page.evaluate(async (id) => {
    await fetch(`/api/v1/telemetry/alerts/${id}/resolve`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ resolved: false }),
    })
  }, alert.id)
  return alert
}

test.describe('UI-E1 alert triage and evidence quality', () => {
  test('alert detail separates severity, confidence, provenance, timestamp and honest unknowns', async ({ page }) => {
    await page.goto('/#alerts')
    await waitForAuthRecovery(page)
    const alert = await ensureUnresolvedAlert(page)
    // The Brain auto-enrichment loop creates the threat report within ~15s.
    // Wait for the real report before opening the alert so the detail snapshot
    // and the rendered recommendation cannot disagree because of that delay.
    let alertDetail: any = null
    await expect.poll(async () => {
      alertDetail = await page.evaluate(async (id) => {
        const res = await fetch(`/api/v1/telemetry/alerts/${id}`)
        return res.ok ? res.json() : null
      }, alert.id)
      return Array.isArray(alertDetail?.threat_reports) ? alertDetail.threat_reports.length : 0
    }, { timeout: 30000 }).toBeGreaterThan(0)
    const recommendations: string[] = Array.isArray(alertDetail?.threat_reports)
      ? alertDetail.threat_reports.flatMap((report: any) => (
        Array.isArray(report?.recommended_actions) ? report.recommended_actions.map(String) : []
      )).filter(Boolean)
      : []
    await openPage(page, 'alerts')
    await page.getByRole('button', { name: 'Unresolved' }).click()
    await page.getByRole('button', { name: 'Refresh alerts' }).click()

    const row = page.getByRole('button', { name: `powershell.exe alert ${alert.id}` })
    await expect(row).toBeVisible({ timeout: 15000 })
    await row.focus()
    await page.keyboard.press('Enter')

    const detail = page.getByRole('region', { name: `Alert ${alert.id} details` })
    await expect(detail).toBeVisible()
    await expect(detail).toContainText('Severity (impact)')
    await expect(detail).toContainText('Confidence (certainty)')
    await expect(detail).toContainText('Analyst disposition')
    await expect(detail).toContainText('Not classified — no disposition recorded')
    await expect(detail).toContainText('Recommendation (API)')
    if (recommendations.length) {
      // Real Brain threat_reports[].recommended_actions are rendered, never invented.
      await expect(detail).toContainText(`Threat report recommendation: ${recommendations.join(' | ')}`)
    } else {
      await expect(detail).toContainText('No recommendation provided by the API')
    }
    await expect(detail).toContainText('Remediation outcome (verified vs operator-attested)')
    await expect(detail).toContainText('Not verified — no remediation actions recorded')
    await expect(detail).toContainText('Correlation / dedup')
    await expect(detail).toContainText('No correlation or duplicate link reported')
    await expect(detail).toContainText('Timestamp (local + ISO)')
    await expect(detail).toContainText('UTC')
    await expect(detail).toContainText('ISO')
    await expect(detail).toContainText('Triage status')
    await expect(detail).toContainText('Resolved is a triage state, not proof that remediation succeeded.')
    await expect(detail.getByTestId('alert-tab-investigation')).toHaveAttribute('aria-selected', 'true')
    await expect(detail).toContainText('Evidence (observations)')
    await expect(detail).toContainText('Rule inference (description)')
    await expect(detail).toContainText('Collection')
    await expect(detail).toContainText('quality=degraded')
    // The seeded alert is missing user/network evidence on purpose: the UI must say so.
    await expect(detail.getByTestId('alert-incomplete-evidence')).toContainText('Do not treat this alert as confirmed')

    // Technical / raw evidence lives in its own tab, not mixed into triage.
    await detail.getByRole('tab', { name: /Technical/i }).click()
    await expect(detail.getByTestId('alert-tab-technical')).toHaveAttribute('aria-selected', 'true')
    const realExplanation = alertDetail?.evidence?.explanation
    if (realExplanation && typeof realExplanation === 'object') {
      const explanationBlock = detail.getByTestId('alert-explanation')
      await expect(explanationBlock).toBeVisible()
      await expect(explanationBlock).toContainText(`Facts (${Array.isArray(realExplanation.facts) ? realExplanation.facts.length : 0})`)
      await expect(explanationBlock).toContainText(`Inferences (${Array.isArray(realExplanation.inferences) ? realExplanation.inferences.length : 0})`)
      await expect(explanationBlock).toContainText(`Unknowns (${Array.isArray(realExplanation.unknowns) ? realExplanation.unknowns.length : 0})`)
      if (Array.isArray(realExplanation.facts) && realExplanation.facts.length > 0) {
        const fact = realExplanation.facts[0]
        if (fact?.name) await expect(explanationBlock.getByTestId('alert-explanation-facts')).toContainText(String(fact.name))
        if (fact?.source) await expect(explanationBlock.getByTestId('alert-explanation-facts')).toContainText(`source=${String(fact.source)}`)
      }
      if (realExplanation.severity?.rationale) {
        await expect(detail.getByTestId('alert-severity-rationale')).toContainText(String(realExplanation.severity.rationale))
      }
      if (realExplanation.confidence?.rationale) {
        await expect(detail.getByTestId('alert-confidence-rationale')).toContainText(String(realExplanation.confidence.rationale))
      }
    } else {
      await expect(detail.getByTestId('alert-explanation-missing')).toContainText('evidence.explanation not returned by the API')
    }
    await expect(detail).toContainText('Event / received timestamp')
    await expect(detail).toContainText('Single timestamp only — event and received time are not separated')
    await expect(detail).toContainText('Raw evidence link / hash')
    await expect(detail).toContainText('Not linked — the API returns no raw event link or hash')
    await expect(detail).not.toContainText('[object Object]')
    await expect(detail).not.toContainText('undefined')
  })

  test('resolve is reversible with Undo and the sensor quality badge stays visible', async ({ page }) => {
    await page.goto('/#alerts')
    await waitForAuthRecovery(page)
    const alert = await ensureUnresolvedAlert(page)
    await page.getByRole('button', { name: 'Unresolved' }).click()
    await page.getByRole('button', { name: 'Refresh alerts' }).click()
    const sensorBadge = page.getByTestId(`alert-sensor-${alert.id}`)
    await expect(sensorBadge).toBeVisible({ timeout: 15000 })
    await expect(sensorBadge).toContainText(/degraded|unknown|not collecting/)

    const resolveButton = page.getByRole('button', { name: `Resolve alert ${alert.id}` })
    await resolveButton.click()
    // Fresh suspicious-path alerts carry an active-risk signal: the Brain
    // refuses a plain resolve and asks for confirm_risk=true plus a reason.
    const riskDialog = page.getByTestId('confirm-dialog')
    await expect(riskDialog).toBeVisible({ timeout: 10000 })
    await expect(riskDialog).toContainText('active risk signals')
    await expect(riskDialog.getByTestId('confirm-dialog-confirm')).toBeDisabled()
    await expect(page.getByText('The change could not be saved')).toHaveCount(0)
    await riskDialog.getByLabel('Reason for resolving active-risk alert (required)').fill('Verified isolated E2E alert; encoded command is expected test input')
    await expect(riskDialog.getByTestId('confirm-dialog-confirm')).toBeEnabled()
    const confirmResolveResponse = page.waitForResponse(r =>
      r.url().includes(`/api/v1/telemetry/alerts/${alert.id}/resolve`) && r.request().method() === 'PATCH'
    )
    await riskDialog.getByTestId('confirm-dialog-confirm').click()
    const confirmResolve = await confirmResolveResponse
    expect(confirmResolve.status()).toBe(200)
    expect(confirmResolve.request().postDataJSON()).toMatchObject({
      resolved: true,
      confirm_risk: true,
      reason: 'Verified isolated E2E alert; encoded command is expected test input',
    })
    const resolvedNotice = page.getByRole('status').filter({ hasText: 'Marked resolved' })
    await expect(resolvedNotice).toBeVisible({ timeout: 10000 })
    await expect(resolvedNotice).toContainText('Triage state only — resolve is not a remediation outcome.')
    await page.getByRole('button', { name: 'Undo' }).click()
    await page.getByRole('button', { name: 'Unresolved' }).click()
    await expect(page.getByRole('button', { name: `Resolve alert ${alert.id}` })).toBeVisible({ timeout: 10000 })
  })
})
