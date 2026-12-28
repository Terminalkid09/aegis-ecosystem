import type { PolicyRule } from '@/services/api'

export const STATE_BADGE: Record<string, string> = {
  proposed: 'severity-badge-low',
  approved: 'severity-badge-medium',
  delivering: 'severity-badge-medium',
  applied: 'badge-ok',
  failed: 'severity-badge-critical',
  pending_rollback: 'severity-badge-high',
  rolled_back: 'severity-badge-info',
  expired: 'severity-badge-info',
}

export const DEVICE_BADGE: Record<string, string> = {
  applied: 'badge-ok',
  pending: 'severity-badge-low',
  failed: 'severity-badge-critical',
  pending_rollback: 'severity-badge-high',
  expired: 'severity-badge-info',
}

export function errorDetail(error: unknown): string {
  const detail = (error as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail)) return detail.map(item => String((item as { msg?: string })?.msg ?? item)).join('; ')
  if (error instanceof Error) return error.message
  return ''
}

export function parsePorts(raw: string): number[] | null {
  const text = raw.trim()
  if (!text) return null
  const parts = text.split(',').map(value => Number(value.trim()))
  if (parts.some(value => !Number.isInteger(value) || value < 1 || value > 65535)) {
    throw new Error('Ports must be comma-separated integers between 1 and 65535')
  }
  return parts
}

export function matchSummary(rule: PolicyRule): string {
  const match = rule.match ?? {}
  const parts: string[] = []
  if (match.src_cidr) parts.push(`src ${String(match.src_cidr)}`)
  if (match.dst_cidr) parts.push(`dst ${String(match.dst_cidr)}`)
  if (match.proto) parts.push(String(match.proto))
  if (Array.isArray(match.src_ports) && match.src_ports.length) parts.push(`sport ${match.src_ports.join(',')}`)
  if (Array.isArray(match.dst_ports) && match.dst_ports.length) parts.push(`dport ${match.dst_ports.join(',')}`)
  return parts.join(' · ')
}

export function targetLabel(rule: PolicyRule): string {
  if (!rule.target) return rule.provider
  const label = rule.target_label || rule.target
  return `${rule.provider} → ${rule.target_type || 'target'} ${label}`
}
