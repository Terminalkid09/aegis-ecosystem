/**
 * Read-only display helpers for firewall/DNS policy views (rules and observed
 * network flows). Nothing here changes flow or rule semantics: a flow stays
 * an observation, never a verdict, and missing values stay "unknown" rather
 * than being replaced with plausible numbers.
 */

import type { FlowRecord, PolicyRule } from '@/services/api'

/** True for loopback addresses: 127.0.0.0/8 (v4) and ::1 (v6). */
export function isLoopbackIp(ip?: string | null): boolean {
  if (!ip) return false
  const value = ip.trim().toLowerCase()
  return value === '::1' || value.startsWith('127.')
}

/**
 * True only when both counters are present and numeric and both are zero.
 * A missing/null counter is unknown (e.g. no conntrack accounting or the
 * Windows owner table), never zero, so it must not match the zero-traffic
 * badge or the zero-only filter.
 */
export function isZeroTraffic(flow: FlowRecord): boolean {
  const bytes = flow.flow_bytes
  const packets = flow.flow_packets
  const bytesZero = typeof bytes === 'number' && Number.isFinite(bytes) && bytes === 0
  const packetsZero = typeof packets === 'number' && Number.isFinite(packets) && packets === 0
  return bytesZero && packetsZero
}

export function formatFlowBytes(bytes?: number | null): string {
  if (typeof bytes !== 'number' || !Number.isFinite(bytes)) return 'unknown'
  if (bytes < 1024) return `${bytes} B`
  const units = ['KB', 'MB', 'GB', 'TB']
  let value = bytes / 1024
  let unit = 0
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024
    unit += 1
  }
  return `${value.toFixed(1)} ${units[unit]}`
}

/** Short human label for a possibly missing flow field. */
export function flowValue(value?: string | null): string {
  const text = typeof value === 'string' ? value.trim() : ''
  return text ? text : 'unknown'
}

export interface FlowFilters {
  /** Exact protocol ('' = any), e.g. 'tcp'. */
  proto: string
  /** Exact direction ('' = any), e.g. 'outbound'. */
  direction: string
  /** Exact sensor ('' = any), e.g. 'conntrack'. */
  sensor: string
  /** Case-insensitive substring of the owning process ('' = any). */
  processText: string
  /** Only flows with a loopback endpoint. */
  loopbackOnly: boolean
  /** Only flows with zero bytes and zero packets. */
  zeroOnly: boolean
  /** Only flows carrying a DNS qname. */
  hasDns: boolean
}

export const EMPTY_FLOW_FILTERS: FlowFilters = {
  proto: '',
  direction: '',
  sensor: '',
  processText: '',
  loopbackOnly: false,
  zeroOnly: false,
  hasDns: false,
}

export function flowFiltersActive(f: FlowFilters): boolean {
  return Boolean(
    f.proto || f.direction || f.sensor || f.processText.trim()
    || f.loopbackOnly || f.zeroOnly || f.hasDns,
  )
}

/** Client-side guided filters applied over the records the API returned. */
export function matchesFlowFilters(flow: FlowRecord, f: FlowFilters): boolean {
  if (f.proto && flowValue(flow.flow_proto).toLowerCase() !== f.proto.toLowerCase()) return false
  if (f.direction && flowValue(flow.direction).toLowerCase() !== f.direction.toLowerCase()) return false
  if (f.sensor && flowValue(flow.flow_sensor).toLowerCase() !== f.sensor.toLowerCase()) return false
  if (f.processText.trim()
    && !flowValue(flow.owner_process).toLowerCase().includes(f.processText.trim().toLowerCase())) {
    return false
  }
  if (f.loopbackOnly && !isLoopbackIp(flow.src_ip) && !isLoopbackIp(flow.dst_ip)) return false
  if (f.zeroOnly && !isZeroTraffic(flow)) return false
  if (f.hasDns && !flow.dns_qname) return false
  return true
}

export interface RuleFilters {
  /** Exact rule state ('' = any). */
  state: string
  /** Exact provider ('' = any). */
  provider: string
  /** Case-insensitive substring over id, value and reason ('' = any). */
  search: string
}

export const EMPTY_RULE_FILTERS: RuleFilters = { state: '', provider: '', search: '' }

export function ruleFiltersActive(f: RuleFilters): boolean {
  return Boolean(f.state || f.provider || f.search.trim())
}

export function matchesRuleFilters(rule: PolicyRule, f: RuleFilters): boolean {
  if (f.state && rule.state !== f.state) return false
  if (f.provider && rule.provider !== f.provider) return false
  const q = f.search.trim().toLowerCase()
  if (q) {
    const haystack = `${rule.id} ${rule.value} ${rule.reason} ${rule.action} ${rule.selector}`.toLowerCase()
    if (!haystack.includes(q)) return false
  }
  return true
}

/** Sorted unique non-empty option values for guided filter selects. */
export function uniqueOptions(values: Array<string | null | undefined>): string[] {
  const seen = new Set<string>()
  for (const value of values) {
    if (typeof value === 'string' && value.trim()) seen.add(value.trim())
  }
  return [...seen].sort((a, b) => a.localeCompare(b))
}
