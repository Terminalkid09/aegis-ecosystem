/**
 * U2/U5 — versioned design tokens shared by the React console and the
 * standalone Kraken console.  The JSON file is the canonical exported copy
 * (frontend/src/lib/design-tokens.json); the CSS in src/index.css consumes
 * the same values through @theme / CSS custom properties.  Do not declare a
 * second palette: add a token here and in index.css together.
 */
import rawTokens from './design-tokens.json'

export type SeverityKey = 'critical' | 'high' | 'medium' | 'low' | 'info'

export interface SeverityToken {
  label: string
  hsl: string
  cssVar: string
}

export interface DesignTokens {
  version: number
  severities: Record<SeverityKey, SeverityToken>
  focusRing: { width: string; offset: string; cssVar: string }
  radius: { sm: string; md: string; lg: string }
  spacing: {
    unit: string
    gutter: string
    tableRowCompact: string
    tableRowComfortable: string
  }
  type: {
    fontFamily: string
    display: string
    title: string
    body: string
    caption: string
    mono: string
  }
  elevation: { flat: string; raised: string; overlay: string }
}

export const DESIGN_TOKENS = rawTokens as DesignTokens
export const SEVERITY_ORDER: SeverityKey[] = ['critical', 'high', 'medium', 'low', 'info']

export function normalizeSeverity(severity: string | null | undefined): SeverityKey {
  const key = (severity ?? '').trim().toLowerCase()
  return (SEVERITY_ORDER as string[]).includes(key) ? (key as SeverityKey) : 'info'
}

export function severityCssVar(severity: string | null | undefined): string {
  const key = normalizeSeverity(severity)
  return DESIGN_TOKENS.severities[key].cssVar
}

export function severityClass(severity: string | null | undefined): string {
  return `severity-badge severity-badge-${normalizeSeverity(severity)}`
}

export function severityTextClass(severity: string | null | undefined): string {
  return `severity-text-${normalizeSeverity(severity)}`
}

export function severityBorderClass(severity: string | null | undefined): string {
  return `severity-border-${normalizeSeverity(severity)}`
}
