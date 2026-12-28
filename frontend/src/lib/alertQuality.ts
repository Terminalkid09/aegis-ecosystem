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
export function localUtcOffsetLabel(date: Date = new Date()): string {
  const offsetMinutes = -date.getTimezoneOffset()
  const sign = offsetMinutes >= 0 ? '+' : '-'
  const abs = Math.abs(offsetMinutes)
  return `UTC${sign}${String(Math.floor(abs / 60)).padStart(2, '0')}:${String(abs % 60).padStart(2, '0')}`
}

export function formatTimestampFull(value: unknown): string {
  if (!value) return 'Timestamp not collected'
  const date = new Date(String(value))
  if (Number.isNaN(date.getTime())) return String(value)
  return `${date.toLocaleString()} (${localUtcOffsetLabel(date)}) · ISO ${date.toISOString()}`
}

type LooseRecord = Record<string, unknown>

function asRecord(value: unknown): LooseRecord {
  return typeof value === 'object' && value !== null ? (value as LooseRecord) : {}
}

export type DispositionRecord = {
  alert_id?: number
  disposition?: string | null
  previous_disposition?: string | null
  revision?: number
  reason?: string | null
  evidence?: unknown
  actor?: { id?: number; username?: string; role?: string } | null
  decided_at?: string | null
  correction?: boolean
}

export type RemediationRecord = {
  id?: number
  alert_id?: number
  action?: string
  target?: string | null
  status?: string
  verified?: boolean
  attested?: boolean
  resolution_satisfied?: boolean
  verification_basis?: string | null
  executed_at?: string | null
  details?: string | null
}

export type RemediationVerificationFields = {
  status: string
  verified: boolean
  attested: boolean
  resolutionSatisfied: boolean
  verificationBasis: string | null
}

/**
 * Brain 5.0 (feat/brain 3505501) separates two outcomes:
 * - `verified` (verified=true, basis=independent_technical): independent
 *   technical verification of the device state (not produced by /verify);
 * - `operator_attested` (attested=true, basis=operator_attestation): human
 *   attestation recorded by POST /telemetry/remediations/{id}/verify with
 *   target-bound, fresh evidence. It is NOT device verification.
 * Both satisfy `resolution_satisfied` and unlock resolve; ACK/timeouts/errors
 * never do. Explicit API booleans win; malformed/contradictory payloads fail
 * closed to not satisfied.
 */
export function remediationVerificationFields(input: unknown): RemediationVerificationFields {
  const row = typeof input === 'object' && input !== null ? (input as LooseRecord) : null
  const status = String((row ? row.status : input) ?? '').trim().toLowerCase() || 'unknown'
  const rawBasis = row && typeof row.verification_basis === 'string'
    ? row.verification_basis.trim().toLowerCase()
    : ''
  const basis = rawBasis || (status === 'verified' ? 'independent_technical' : status === 'operator_attested' ? 'operator_attestation' : '')
  const verifiedFlag = row && typeof row.verified === 'boolean' ? row.verified : null
  const attestedFlag = row && typeof row.attested === 'boolean' ? row.attested : null
  const satisfiedFlag = row && typeof row.resolution_satisfied === 'boolean' ? row.resolution_satisfied : null

  const statusTechnical = status === 'verified' && basis !== 'operator_attestation'
  const statusAttested = status === 'operator_attested' && basis !== 'independent_technical'
  const verified = status !== 'operator_attested'
    && (verifiedFlag !== null ? verifiedFlag === true : statusTechnical)
    && (basis === '' || basis === 'independent_technical')
  const attested = !verified && status !== 'verified'
    && ((attestedFlag !== null ? attestedFlag === true : statusAttested) || statusAttested)
    && (basis === '' || basis === 'operator_attestation')
  const baseSatisfied = verified || attested
  const resolutionSatisfied = baseSatisfied && (satisfiedFlag === null ? true : satisfiedFlag === true)
  return {
    status,
    verified,
    attested,
    resolutionSatisfied,
    verificationBasis: verified ? (basis || 'independent_technical') : attested ? (basis || 'operator_attestation') : (basis || null),
  }
}

export function isRemediationVerified(input: unknown): boolean {
  return remediationVerificationFields(input).verified
}

export function isRemediationAttested(input: unknown): boolean {
  return remediationVerificationFields(input).attested
}

export function isResolutionSatisfied(input: unknown): boolean {
  return remediationVerificationFields(input).resolutionSatisfied
}

/** Statuses after a positive/negative execution attempt that allow an operator attestation. */
const REMEDIATION_VERIFIABLE_SUCCESS_STATUSES = new Set(['ack_ok', 'ok', 'success'])
const REMEDIATION_VERIFIABLE_FAILURE_STATUSES = new Set([
  'ack_ok', 'ok', 'success', 'timeout', 'offline', 'error', 'denied',
])

export function canVerifyRemediation(status: unknown, outcome: 'attested' | 'failed'): boolean {
  const key = String(status ?? '').trim().toLowerCase()
  return outcome === 'attested'
    ? REMEDIATION_VERIFIABLE_SUCCESS_STATUSES.has(key)
    : REMEDIATION_VERIFIABLE_FAILURE_STATUSES.has(key)
}

export type ApprovalStatusTone = 'pending' | 'rejected' | 'queued' | 'completed' | 'failed' | 'verified' | 'attested' | 'neutral'

export type ApprovalStatusInfo = {
  key: string
  label: string
  tone: ApprovalStatusTone
  verified: boolean
  attested: boolean
  resolutionSatisfied: boolean
}

/** Human labels for the gate states; queued/pending/completed are not success. */
export function remediationStatusInfo(input: unknown): ApprovalStatusInfo {
  const fields = remediationVerificationFields(input)
  const key = fields.status
  if (fields.verified) {
    return {
      key,
      label: 'Technically verified on device — independent verification',
      tone: 'verified',
      verified: true,
      attested: false,
      resolutionSatisfied: fields.resolutionSatisfied,
    }
  }
  if (fields.attested) {
    return {
      key,
      label: 'Operator-attested — human attestation, not device verification',
      tone: 'attested',
      verified: false,
      attested: true,
      resolutionSatisfied: fields.resolutionSatisfied,
    }
  }
  const base = { key, verified: false, attested: false, resolutionSatisfied: false }
  if (key === 'ack_ok' || key === 'ok' || key === 'success') {
    return { ...base, label: 'Execution ACK received — outcome not yet verified (requires operator attestation)', tone: 'completed' }
  }
  if (key === 'pending_approval') {
    return { ...base, label: 'Pending approval — decision required (not verified)', tone: 'pending' }
  }
  if (key === 'rejected') {
    return { ...base, label: 'Rejected — no command executed (not verified)', tone: 'rejected' }
  }
  if (key === 'queued') {
    return { ...base, label: 'Queued — awaiting agent execution ACK (not verified)', tone: 'queued' }
  }
  if (key === 'completed') {
    return { ...base, label: 'Completed — execution only (not a verified outcome)', tone: 'completed' }
  }
  if (key === 'failed') {
    return { ...base, label: 'Failed — not verified', tone: 'failed' }
  }
  return { ...base, label: key, tone: 'neutral' }
}

/** Execution status labels; `completed` never means a verified remediation. */
export function executionStatusInfo(status: unknown): ApprovalStatusInfo {
  const key = String(status ?? '').trim().toLowerCase() || 'unknown'
  const base = { key, verified: false, attested: false, resolutionSatisfied: false }
  if (key === 'pending_approval') {
    return { ...base, label: 'Pending approval — no action executed', tone: 'pending' }
  }
  if (key === 'rejected') {
    return { ...base, label: 'Rejected — no action executed', tone: 'rejected' }
  }
  if (key === 'running') {
    return { ...base, label: 'Running', tone: 'pending' }
  }
  if (key === 'completed') {
    return { ...base, label: 'Completed (execution only — outcome not verified)', tone: 'completed' }
  }
  if (key === 'failed') {
    return { ...base, label: 'Failed — not verified', tone: 'failed' }
  }
  if (key === 'dry_run') {
    return { ...base, label: 'Dry run — no execution', tone: 'neutral' }
  }
  if (key === 'operator_attested') {
    return { ...base, label: 'Operator-attested (not device verification)', tone: 'attested', attested: true, resolutionSatisfied: true }
  }
  if (key === 'verified') {
    return { ...base, label: 'Technically verified outcome', tone: 'verified', verified: true, resolutionSatisfied: true }
  }
  if (key === 'queued') {
    return { ...base, label: 'Queued — awaiting verified outcome', tone: 'queued' }
  }
  return { ...base, label: key, tone: 'neutral' }
}

/**
 * Action classification from docs/API_CONTRACTS_5.0.md §3.3: known actions
 * require approver `analyst` (admin always allowed); unknown actions require
 * `admin`. The remediation read response does not expose required_approver,
 * so the UI derives the role from this canonical classification.
 */
const ANALYST_APPROVER_ACTIONS = new Set([
  'webhook', 'verify', 'collect_ioc', 'kill_process', 'kill_process_tree',
  'quarantine_binary', 'remove_persistence', 'dns_sinkhole', 'block_ip',
  'block_ip_temporal', 'isolate_host', 'deisolate_host', 'release_host',
  'update_agent', 'eradicate',
])

export function remediationRequiredApprover(action: unknown): { role: 'analyst' | 'admin'; basis: string } {
  const key = String(action ?? '').trim().toLowerCase()
  if (ANALYST_APPROVER_ACTIONS.has(key)) {
    return { role: 'analyst', basis: 'known action (approver=analyst; admin always allowed)' }
  }
  return { role: 'admin', basis: 'unknown action (approver=admin)' }
}

/** Fail-closed role check matching Brain `_actor_allowed`. */
export function canDecideApproval(role: unknown, requiredApprover: unknown): boolean {
  const actor = String(role ?? '').trim().toLowerCase()
  const required = String(requiredApprover ?? '').trim().toLowerCase()
  if (actor === 'admin') return true
  return actor === 'analyst' && required === 'analyst'
}

export function dispositionLabel(value: unknown): string {
  const key = String(value ?? '').trim().toLowerCase()
  if (key === 'true_positive') return 'True positive'
  if (key === 'false_positive') return 'False positive'
  if (key === 'inconclusive') return 'Inconclusive'
  return key || 'unknown'
}

export function dispositionOf(alert: unknown): DispositionRecord | null {
  const a = asRecord(alert)
  const raw = a.disposition
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) return raw as DispositionRecord
  return null
}

export function analystDisposition(alert: unknown): string {
  const a = asRecord(alert)
  const hasField = Object.prototype.hasOwnProperty.call(a, 'disposition')
  const raw = a.disposition
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
    const r = asRecord(raw)
    const verdict = typeof r.disposition === 'string' ? r.disposition.trim() : ''
    if (!verdict) return 'Not classified — no disposition recorded'
    const bits = [dispositionLabel(verdict)]
    if (r.revision !== undefined && r.revision !== null) bits.push(`revision ${r.revision}`)
    const actor = asRecord(r.actor)
    if (actor.username) bits.push(`by ${String(actor.username)}`)
    if (r.decided_at) bits.push(`decided ${formatTimestampFull(r.decided_at)}`)
    if (r.correction === true && r.previous_disposition) {
      bits.push(`correction from ${dispositionLabel(r.previous_disposition)}`)
    }
    return bits.join(' · ')
  }
  if (typeof raw === 'string' && raw.trim()) return dispositionLabel(raw)
  if (hasField) return 'Not classified — no disposition recorded'
  const fallback = a.analyst_disposition ?? a.verdict ?? a.analyst_verdict
  if (typeof fallback === 'string' && fallback.trim()) return dispositionLabel(fallback)
  return 'Not classified — no disposition field in API (contract pending)'
}

export function remediationOutcome(alert: unknown): string {
  const a = asRecord(alert)
  const remediation = asRecord(a.remediation)
  const value =
    a.remediation_outcome ??
    a.verified_outcome ??
    remediation.outcome ??
    remediation.verified_outcome
  if (typeof value === 'string' && value.trim()) return value
  if (Array.isArray(a.remediations)) {
    const rows = a.remediations.filter((r): r is RemediationRecord => typeof r === 'object' && r !== null)
    if (rows.length === 0) return 'Not verified — no remediation actions recorded'
    const classified = rows.map((r) => ({ r, f: remediationVerificationFields(r) }))
    const satisfied = classified.filter(({ f }) => f.resolutionSatisfied)
    const technical = classified.filter(({ f }) => f.verified)
    const attested = classified.filter(({ f }) => f.attested)
    const blockers = classified.filter(({ f }) => !f.resolutionSatisfied)
    const detail = classified.map(({ r, f }) => (
      `${r.action || 'action'} ${f.status} [verified=${String(f.verified)}, attested=${String(f.attested)}, `
      + `resolution_satisfied=${String(f.resolutionSatisfied)}${f.verificationBasis ? `, basis=${f.verificationBasis}` : ''}]`
    )).join(', ')
    if (satisfied.length === rows.length) {
      if (technical.length === rows.length) {
        return `Technically verified (independent) — ${technical.length}/${rows.length} action(s): ${detail}`
      }
      return `Resolution satisfied — ${technical.length} technically verified, ${attested.length} operator-attested (not device verification): ${detail}`
    }
    return `Not satisfied — ${blockers.length}/${rows.length} action(s) lack resolution (verified=false, attested=false, resolution_satisfied=false): ${detail}`
  }
  if (a.process_killed === true) return 'Kill queued (not a verified outcome)'
  return 'Not verified — no remediation outcome in API'
}

export function recommendationInfo(alert: unknown): string {
  const a = asRecord(alert)
  const reports = Array.isArray(a.threat_reports)
    ? a.threat_reports.filter((r): r is LooseRecord => typeof r === 'object' && r !== null)
    : []
  const actions = reports.flatMap((r) => {
    const raw = r.recommended_actions
    if (Array.isArray(raw)) return raw.map((x) => String(x)).filter(Boolean)
    if (typeof raw === 'string' && raw.trim()) return [raw]
    return []
  })
  if (actions.length) return `Threat report recommendation: ${actions.join(' | ')}`
  const remediation = asRecord(a.remediation)
  const value = a.recommendation ?? a.recommended_action ?? remediation.recommendation
  if (typeof value === 'string' && value.trim()) return value
  if (Array.isArray(a.threat_reports)) return 'Not provided — no threat report recommendation in API (contract pending)'
  return 'Not provided — contract pending (no recommendation field in API)'
}

export function rawEvidenceInfo(alert: unknown): string {
  const a = asRecord(alert)
  const evidence = asRecord(a.evidence)
  const link =
    a.raw_event_url ??
    a.raw_evidence_url ??
    a.evidence_url ??
    a.raw_event_id ??
    evidence.raw_link ??
    evidence.raw_event_url ??
    evidence.raw_event_id
  const hash = a.raw_event_sha256 ?? a.raw_evidence_hash ?? evidence.raw_event_sha256 ?? evidence.raw_hash
  const parts = [
    link !== undefined && link !== null && String(link).trim() !== '' ? String(link) : '',
    hash !== undefined && hash !== null && String(hash).trim() !== '' ? `sha256 ${String(hash)}` : '',
  ].filter(Boolean)
  if (parts.length) return parts.join(' · ')
  return 'Not linked — contract pending (no raw event link/hash in AlertResponse)'
}

export function timestampSeparationInfo(alert: unknown): string {
  const a = asRecord(alert)
  const eventTs = a.event_timestamp ?? a.event_time ?? a.occurred_at
  const receivedTs = a.received_timestamp ?? a.received_at ?? a.ingested_at
  if (eventTs && receivedTs) {
    return `Event: ${formatTimestampFull(eventTs)} · Received: ${formatTimestampFull(receivedTs)}`
  }
  if (eventTs) return `Event: ${formatTimestampFull(eventTs)} · Received not in API (contract pending)`
  if (receivedTs) return `Received: ${formatTimestampFull(receivedTs)} · Event not in API (contract pending)`
  return 'Not separated in API (one timestamp only) — contract pending'
}

export function correlationInfo(alert: unknown): string {
  const a = asRecord(alert)
  const evidence = asRecord(a.evidence)
  const value =
    a.correlation_id ??
    a.dedup_key ??
    a.duplicate_of ??
    evidence.correlation_id ??
    evidence.dedup_key
  if (value !== undefined && value !== null && String(value).trim() !== '') {
    return `Linked to ${String(value)}`
  }
  return 'No correlation/dedup link in API'
}

export type SentinelVerdictInfo = {
  indicator?: string
  indicatorType?: string
  label?: string
  confidence?: number | string
  source?: string
  coverage: LooseRecord
  provenance: LooseRecord
  freshness: LooseRecord
  degraded?: boolean
  conflicts: string[]
}

/**
 * Read the SentinelX verdict from the shape the Brain really returns:
 * alert evidence has { indicator, indicator_type, verdict: { label,
 * confidence, coverage, provenance, freshness, degraded, conflicts } }.
 * Flat verdict objects are accepted as a fallback. Missing fields stay absent.
 */
export function sentinelVerdictInfo(input: unknown): SentinelVerdictInfo | null {
  const outer = asRecord(input)
  const evidence = outer.evidence && typeof outer.evidence === 'object' && !Array.isArray(outer.evidence)
    ? asRecord(outer.evidence)
    : outer
  const verdict = evidence.verdict && typeof evidence.verdict === 'object' && !Array.isArray(evidence.verdict)
    ? asRecord(evidence.verdict)
    : evidence
  const keys = ['label', 'confidence', 'source', 'coverage', 'provenance', 'freshness', 'degraded', 'conflicts']
  if (!keys.some((key) => verdict[key] !== undefined)) return null
  const confidence = verdict.confidence
  return {
    indicator: typeof evidence.indicator === 'string'
      ? evidence.indicator
      : (typeof verdict.indicator === 'string' ? verdict.indicator : undefined),
    indicatorType: typeof evidence.indicator_type === 'string'
      ? evidence.indicator_type
      : (typeof verdict.indicator_type === 'string' ? verdict.indicator_type : undefined),
    label: typeof verdict.label === 'string' ? verdict.label : undefined,
    confidence: typeof confidence === 'number' || typeof confidence === 'string' ? confidence : undefined,
    source: typeof verdict.source === 'string' ? verdict.source : undefined,
    coverage: asRecord(verdict.coverage),
    provenance: asRecord(verdict.provenance),
    freshness: asRecord(verdict.freshness),
    degraded: typeof verdict.degraded === 'boolean' ? verdict.degraded : undefined,
    conflicts: Array.isArray(verdict.conflicts) ? verdict.conflicts.map(String) : [],
  }
}

function stringList(value: unknown): string[] {
  return Array.isArray(value) ? value.map(String).filter(Boolean) : []
}

/** Human-readable lines for a real SentinelX verdict; no invented defaults. */
export function sentinelVerdictLines(info: SentinelVerdictInfo): string[] {
  const lines: string[] = []
  if (info.indicator) {
    lines.push(`Indicator: ${info.indicator}${info.indicatorType ? ` (${info.indicatorType})` : ''}`)
  }
  if (info.label !== undefined) {
    const conf = info.confidence !== undefined ? ` ${String(info.confidence)}%` : ''
    lines.push(`Verdict: ${info.label}${conf}${info.source ? ` · source=${info.source}` : ''}`)
  }
  const coverage = info.coverage
  if (Object.keys(coverage).length) {
    const complete = coverage.complete === true ? 'complete' : coverage.complete === false ? 'incomplete' : 'unknown'
    const responded = stringList(coverage.responded)
    const missing = stringList(coverage.missing)
    lines.push(
      `Coverage: ${complete} · responded: ${responded.length ? responded.join(', ') : 'none'}`
      + ` · missing: ${missing.length ? missing.join(', ') : 'none'}`,
    )
  }
  const provenance = info.provenance
  const providers = asRecord(provenance.providers)
  const providerEntries = Object.entries(providers)
  if (providerEntries.length) {
    lines.push(`Providers: ${providerEntries.map(([name, status]) => `${name}=${String(status)}`).join(', ')}`)
  }
  if (Object.keys(provenance).length) {
    const bits = [
      provenance.origin ? `origin=${String(provenance.origin)}` : '',
      provenance.fetched_at ? `fetched_at=${String(provenance.fetched_at)}` : '',
      provenance.age_seconds !== undefined && provenance.age_seconds !== null ? `age=${String(provenance.age_seconds)}s` : '',
      provenance.cache_hit !== undefined ? `cache_hit=${provenance.cache_hit === true ? 'yes' : 'no'}` : '',
      provenance.stale !== undefined ? `stale=${provenance.stale === true ? 'yes' : 'no'}` : '',
    ].filter(Boolean)
    if (bits.length) lines.push(`Provenance: ${bits.join(' · ')}`)
  }
  const freshness = info.freshness
  if (Object.keys(freshness).length) {
    const bits = [
      freshness.origin ? `origin=${String(freshness.origin)}` : '',
      freshness.fetched_at ? `fetched_at=${String(freshness.fetched_at)}` : '',
      freshness.age_seconds !== undefined && freshness.age_seconds !== null ? `age=${String(freshness.age_seconds)}s` : '',
      freshness.cache_hit !== undefined ? `cache_hit=${freshness.cache_hit === true ? 'yes' : 'no'}` : '',
      freshness.stale !== undefined ? `stale=${freshness.stale === true ? 'yes' : 'no'}` : '',
    ].filter(Boolean)
    if (bits.length) lines.push(`Freshness: ${bits.join(' · ')}`)
  }
  if (info.degraded !== undefined) lines.push(`Degraded: ${info.degraded ? 'yes' : 'no'}`)
  if (info.conflicts.length) lines.push(`Conflicts: ${info.conflicts.join(', ')}`)
  return lines
}

/** Evidence gaps for one alert, from fields the API actually serves. */
export function missingEvidence(alert: unknown): string[] {
  const a = asRecord(alert)
  const ev = asRecord(a.evidence)
  const proc = asRecord(ev.process)
  const missing: string[] = []
  const user = proc.user ?? ev.user ?? a.user
  const cmd = proc.cmdline ?? ev.command_line ?? ev.cmdline
  const hasNetwork = ev.network || ev.src_ip || ev.dst_ip || ev.ip || a.src_ip || a.dst_ip
  if (!user) missing.push('user not collected')
  if (!cmd && !a.process_name) missing.push('command line not collected')
  if (!hasNetwork) missing.push('network evidence not collected for this event')
  if (!a.agent_hostname && !a.hostname) missing.push('hostname not collected')
  return missing
}

/** Last-known-data notice for when a refetch fails but data is on screen. */
export function staleDetail(dataUpdatedAt: number): string {
  const when = dataUpdatedAt
    ? new Date(dataUpdatedAt).toLocaleTimeString()
    : 'unknown time'
  return `Showing last known data from ${when} — refresh failed. This is not fresh data.`
}

export function evidenceQuality(alert: unknown): { label: string; warning: string | null } {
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
