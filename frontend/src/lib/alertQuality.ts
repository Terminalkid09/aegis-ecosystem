/**
 * Alert / sensor data-quality helpers.
 *
 * These helpers never invent data. When the Brain API does not serve a
 * field (analyst disposition, correlation/dedup links, verified remediation
 * outcome, dual timestamps), the UI says so explicitly instead of
 * presenting an assumption as a fact.
 *
 * Frozen contracts consulted: C1 (HTTP API), C2 (event schema),
 * C5 (sensor_mode: ebpf | fallback | etw | none).
 */

export type SensorHealth = {
  mode: string
  label: string
  badgeClass: string
  isCollecting: boolean
  /** True when the value must NOT be read as healthy collection. */
  isDegraded: boolean
  note: string
}

export function sensorHealth(input: {
  sensor_mode?: string | null
  provenance?: string | null
  status?: string | null
  quality?: string | null
}): SensorHealth {
  const mode = (input.sensor_mode || input.provenance || 'unknown').toLowerCase()
  const status = (input.status || '').toLowerCase()
  const quality = (input.quality || '').toLowerCase()

  if (mode === 'ebpf' || mode === 'etw') {
    return {
      mode,
      label: `collecting (${mode})`,
      badgeClass: 'badge-ok',
      isCollecting: true,
      isDegraded: false,
      note: 'Kernel/ETW collection active.',
    }
  }
  if (mode === 'fallback') {
    return {
      mode,
      label: 'degraded — polling fallback',
      badgeClass: 'severity-badge-low',
      isCollecting: false,
      isDegraded: true,
      note: 'Polling fallback. This is not healthy kernel collection; detections from this host need corroboration.',
    }
  }
  if (mode === 'none') {
    return {
      mode,
      label: 'not collecting',
      badgeClass: 'severity-badge-medium',
      isCollecting: false,
      isDegraded: true,
      note: 'Sensor reports no collection. Zero events from this host is not proof of a healthy host.',
    }
  }
  if (status === 'offline' || status === 'stale' || quality.startsWith('degraded')) {
    return {
      mode,
      label: `unknown (${status || quality || 'no mode in API'})`,
      badgeClass: 'severity-badge-medium',
      isCollecting: false,
      isDegraded: true,
      note: 'Host is stale/offline or degraded. Do not treat silence as health.',
    }
  }
  return {
    mode,
    label: 'unknown — no mode in API',
    badgeClass: 'severity-badge-low',
    isCollecting: false,
    isDegraded: true,
    note: 'The API did not report sensor_mode. Collection quality is unknown.',
  }
}

/**
 * Full timestamp: local time + UTC offset + ISO string.
 * The alert API only serves one timestamp today; event vs. received
 * time is a Brain contract request (see docs/benchmarks/5.0/ui-audit.md).
 */
export function formatTimestampFull(value: unknown): string {
  if (!value) return 'Timestamp not collected'
  const date = new Date(String(value))
  if (Number.isNaN(date.getTime())) return String(value)
  const offsetMinutes = -date.getTimezoneOffset()
  const sign = offsetMinutes >= 0 ? '+' : '-'
  const abs = Math.abs(offsetMinutes)
  const offset = `UTC${sign}${String(Math.floor(abs / 60)).padStart(2, '0')}:${String(abs % 60).padStart(2, '0')}`
  return `${date.toLocaleString()} (${offset}) · ISO ${date.toISOString()}`
}

export function analystDisposition(alert: any): string {
  const value =
    alert?.disposition ?? alert?.analyst_disposition ?? alert?.verdict ?? alert?.analyst_verdict
  if (typeof value === 'string' && value.trim()) return value
  return 'Not classified — contract pending (no disposition field in API)'
}

export function remediationOutcome(alert: any): string {
  const value =
    alert?.remediation_outcome ??
    alert?.verified_outcome ??
    alert?.remediation?.outcome ??
    alert?.remediation?.verified_outcome
  if (typeof value === 'string' && value.trim()) return value
  if (alert?.process_killed === true) return 'Kill queued (from resolve response, not a verified outcome)'
  return 'Not verified — no remediation outcome in API'
}

export function recommendationInfo(alert: any): string {
  const value =
    alert?.recommendation ??
    alert?.recommended_action ??
    alert?.remediation?.recommendation
  if (typeof value === 'string' && value.trim()) return value
  return 'Not provided — contract pending (no recommendation field in API)'
}

export function rawEvidenceInfo(alert: any): string {
  const value =
    alert?.raw_event_url ??
    alert?.raw_evidence_url ??
    alert?.evidence_url ??
    alert?.raw_event_id ??
    alert?.evidence?.raw_link ??
    alert?.evidence?.raw_event_id
  if (value !== undefined && value !== null && String(value).trim() !== '') {
    return String(value)
  }
  return 'Not linked — contract pending (no raw event link/hash in AlertResponse)'
}

export function timestampSeparationInfo(alert: any): string {
  const eventTs = alert?.event_timestamp ?? alert?.event_time ?? alert?.occurred_at
  const receivedTs = alert?.received_timestamp ?? alert?.received_at ?? alert?.ingested_at
  if (eventTs && receivedTs) {
    return `Event: ${formatTimestampFull(eventTs)} · Received: ${formatTimestampFull(receivedTs)}`
  }
  if (eventTs) return `Event: ${formatTimestampFull(eventTs)} · Received not in API (contract pending)`
  if (receivedTs) return `Received: ${formatTimestampFull(receivedTs)} · Event not in API (contract pending)`
  return 'Not separated in API (one timestamp only) — contract pending'
}

export function correlationInfo(alert: any): string {
  const value =
    alert?.correlation_id ??
    alert?.dedup_key ??
    alert?.duplicate_of ??
    alert?.evidence?.correlation_id ??
    alert?.evidence?.dedup_key
  if (value !== undefined && value !== null && String(value).trim() !== '') {
    return `Linked to ${String(value)}`
  }
  return 'No correlation/dedup link in API'
}

/** Evidence gaps for one alert, from fields the API actually serves. */
export function missingEvidence(alert: any): string[] {
  const ev = alert?.evidence && typeof alert.evidence === 'object' ? alert.evidence : {}
  const proc = ev.process && typeof ev.process === 'object' ? ev.process : {}
  const missing: string[] = []
  const user = proc.user ?? ev.user ?? alert?.user
  const cmd = proc.cmdline ?? ev.command_line ?? ev.cmdline
  const hasNetwork =
    ev.network || ev.src_ip || ev.dst_ip || ev.ip || alert?.src_ip || alert?.dst_ip
  if (!user) missing.push('user not collected')
  if (!cmd && !alert?.process_name) missing.push('command line not collected')
  if (!hasNetwork) missing.push('network evidence not collected for this event')
  if (!alert?.agent_hostname && !alert?.hostname) missing.push('hostname not collected')
  return missing
}

export function evidenceQuality(alert: any): { label: string; warning: string | null } {
  const missing = missingEvidence(alert)
  if (missing.length === 0) {
    return { label: 'Evidence complete (API fields present)', warning: null }
  }
  return {
    label: `Incomplete evidence (${missing.length} gap${missing.length === 1 ? '' : 's'})`,
    warning:
      'Do not treat this alert as confirmed. Missing: ' + missing.join('; ') + '.',
  }
}
