import type { Page } from '@playwright/test'

export type SharedAgent = {
  agent_id: string
  agent_secret: string
  hostname: string
}

const cache = new Map<string, Promise<SharedAgent>>()

/**
 * Enroll one real test agent per spec worker and reuse its credentials.
 *
 * Brain rate-limits POST /api/v1/enroll/enroll to 10/minute per IP. Tests that
 * only need a real agent identity (alerts, telemetry, fleet rows) must not
 * enroll a new agent per test case, or a full suite run reaches the limit and
 * fails with 429 before exercising the UI. Each spec uses its own prefix, so
 * alerts remain isolated on their own agent hostname.
 */
export function getSharedAgent(page: Page, prefix: string): Promise<SharedAgent> {
  const cached = cache.get(prefix)
  if (cached) return cached
  const enrollKey = process.env.E2E_ENROLL_KEY ?? ''
  if (!enrollKey) return Promise.reject(new Error('E2E_ENROLL_KEY is not set'))
  const stamp = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`
  const hostname = `${prefix}-${stamp}`
  const promise = page.evaluate(async ({ enrollKey, hostname }) => {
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
    if (!res.ok) throw new Error(`enroll failed: ${res.status} ${await res.text()}`)
    return res.json()
  }, { enrollKey, hostname }).then((enrolled: any) => ({
    agent_id: String(enrolled.agent_id),
    agent_secret: String(enrolled.agent_secret),
    hostname,
  }))
  cache.set(prefix, promise)
  return promise
}
