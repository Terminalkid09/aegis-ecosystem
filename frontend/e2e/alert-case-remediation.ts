import { expect, type Page } from '@playwright/test'

const ENROLL_KEY = process.env.E2E_ENROLL_KEY ?? ''

export async function createFreshAlert(page: Page, processName = 'powershell.exe'): Promise<{ id: number; agent_hostname: string; process_name: string }> {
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
