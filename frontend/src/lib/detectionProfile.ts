/**
 * Read-only view of the server-authorized detection profile returned by
 * GET /api/v1/telemetry/agents (`detection_profile`).
 *
 * The profile is never derived from client-declared capabilities or from
 * audit rows. Missing or malformed payloads fail closed to `unknown`: the UI
 * must not present an unproven agent as `dev`.
 */

type LooseRecord = Record<string, unknown>

function asRecord(value: unknown): LooseRecord | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as LooseRecord)
    : null
}

export type DetectionProfileView = {
  profile: 'standard' | 'dev' | 'unknown'
  isDev: boolean
  missing: boolean
  malformed: boolean
  label: string
  badgeClass: string
  authorizedBy: string | null
  userId: number | null
  reason: string
  updatedAt: string | null
  detail: string
}

function unknownProfile(malformed: boolean, detail: string): DetectionProfileView {
  return {
    profile: 'unknown',
    isDev: false,
    missing: !malformed,
    malformed,
    label: malformed ? 'unknown — malformed profile payload (not treated as dev)' : 'unknown — detection_profile not reported by API',
    badgeClass: 'badge-muted',
    authorizedBy: null,
    userId: null,
    reason: '',
    updatedAt: null,
    detail,
  }
}

function optionalString(value: unknown, maxLength: number): string | null {
  if (typeof value !== 'string') return null
  const trimmed = value.trim()
  if (!trimmed) return null
  return trimmed.slice(0, maxLength)
}

function optionalUserId(value: unknown): number | null {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0 ? value : null
}

function optionalIsoTimestamp(value: unknown): string | null {
  if (typeof value !== 'string' || !value.trim()) return null
  const parsed = new Date(value)
  return Number.isNaN(parsed.getTime()) ? null : value.trim()
}

export function detectionProfileInfo(agent: unknown): DetectionProfileView {
  const record = asRecord(agent)
  if (!record || !Object.prototype.hasOwnProperty.call(record, 'detection_profile')) {
    return unknownProfile(false, 'The API did not return detection_profile; server authorization is unknown, not standard and not dev.')
  }
  const raw = record.detection_profile
  const entry = asRecord(raw)
  if (!entry) {
    return unknownProfile(true, 'detection_profile is not an object; dev authorization is not accepted from malformed data.')
  }
  const rawProfile = typeof entry.profile === 'string' ? entry.profile.trim().toLowerCase() : ''
  if (rawProfile !== 'standard' && rawProfile !== 'dev') {
    return unknownProfile(true, `Unsupported detection_profile value "${rawProfile || 'missing'}"; only standard or dev are valid.`)
  }
  if (rawProfile === 'standard') {
    return {
      profile: 'standard',
      isDev: false,
      missing: false,
      malformed: false,
      label: 'standard',
      badgeClass: 'badge-muted',
      authorizedBy: null,
      userId: null,
      reason: '',
      updatedAt: null,
      detail: 'Server-authorized default profile; no dev authorization recorded.',
    }
  }

  const authorizedBy = optionalString(entry.authorized_by, 128)
  if (!authorizedBy) {
    return unknownProfile(true, 'dev profile without authorized_by is invalid and fails closed to unknown.')
  }
  const userId = optionalUserId(entry.user_id)
  const reason = typeof entry.reason === 'string' ? entry.reason.trim().slice(0, 500) : ''
  const updatedAt = optionalIsoTimestamp(entry.updated_at)
  const bits = [`Authorized by ${authorizedBy}`]
  if (userId !== null) bits.push(`user #${userId}`)
  if (reason) bits.push(reason)
  if (updatedAt) bits.push(`updated ${updatedAt}`)
  else bits.push('updated time not reported')
  return {
    profile: 'dev',
    isDev: true,
    missing: false,
    malformed: false,
    label: 'dev',
    badgeClass: 'badge-info',
    authorizedBy,
    userId,
    reason,
    updatedAt,
    detail: bits.join(' · '),
  }
}

export function detectionProfileForDisplay(agent: unknown): string {
  const info = detectionProfileInfo(agent)
  if (info.profile === 'dev') return `dev — ${info.detail}`
  if (info.profile === 'standard') return 'standard — server default'
  return info.label
}
