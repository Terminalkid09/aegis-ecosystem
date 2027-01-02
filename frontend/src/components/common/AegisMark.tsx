import { useId } from 'react'
import { cn } from '@/lib/utils'

/**
 * Aegis mark: Athena's watchful owl with spread wings.
 * Fixed ice/indigo gradient so it stays recognisable in dark and light themes.
 */
export function AegisMark({ size = 18, className }: { size?: number; className?: string }) {
  const uid = useId().replace(/[^a-zA-Z0-9_-]/g, '')
  const wing = `aegis-wing-${uid}`
  const head = `aegis-head-${uid}`
  const body = `aegis-body-${uid}`
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      className={cn('shrink-0', className)}
      aria-hidden="true"
      focusable="false"
    >
      <defs>
        <linearGradient id={wing} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="hsl(var(--brand-ice))" />
          <stop offset=".5" stopColor="hsl(var(--brand-sky))" />
          <stop offset="1" stopColor="hsl(var(--brand-indigo))" />
        </linearGradient>
        <linearGradient id={head} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="hsl(var(--brand-ice-soft))" />
          <stop offset=".55" stopColor="hsl(var(--brand-sky))" />
          <stop offset="1" stopColor="hsl(var(--brand-indigo-soft))" />
        </linearGradient>
        <linearGradient id={body} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="hsl(var(--brand-sky))" />
          <stop offset="1" stopColor="hsl(var(--brand-indigo))" />
        </linearGradient>
      </defs>
      {/* wings: three layered feather blades per side */}
      <path fill={`url(#${wing})`} d="M29 27C24 18 16 11 6 11c4 4 5 7 5 11-5 1-8 4-9 9 6 0 10 2 13 6-5 1-8 3-9 7 8 1 15-1 22-5l1-12Z" />
      <path fill="hsl(var(--brand-navy))" opacity=".85" d="M11 21c4 4 8 8 11 12l-2 1c-3-4-7-8-11-11l2-2Zm-3 12c3 2 6 5 8 8l-2 1c-2-3-5-5-8-7l2-2Z" />
      <path fill={`url(#${wing})`} d="M35 27c5-9 13-16 23-16-4 4-5 7-5 11 5 1 8 4 9 9-6 0-10 2-13 6 5 1 8 3 9 7-8 1-15-1-22-5l-1-12Z" />
      <path fill="hsl(var(--brand-navy))" opacity=".85" d="M53 21c-4 4-8 8-11 12l2 1c3-4 7-8 11-11l-2-2Zm3 12c-3 2-6 5-8 8l2 1c2-3 5-5 8-7l-2-2Z" />
      <path fill={`url(#${head})`} d="M21 27 18 10c4 2 8 5 10 8l-7 9Z" />
      <path fill={`url(#${head})`} d="M43 27 46 10c-4 2-8 5-10 8l7 9Z" />
      <path fill={`url(#${body})`} d="M32 15c-9 0-15 5-15 14 0 5 2 9 5 12-2 6 0 12 5 16l5 4 5-4c5-4 7-10 5-16 3-3 5-7 5-12 0-9-6-14-15-14Z" />
      <circle cx="24" cy="31" r="8.5" fill="none" stroke="hsl(var(--brand-navy))" strokeWidth="1.6" opacity=".55" />
      <circle cx="40" cy="31" r="8.5" fill="none" stroke="hsl(var(--brand-navy))" strokeWidth="1.6" opacity=".55" />
      <path fill="hsl(var(--brand-navy))" d="M16 24c8 0 13 3 16 8 3-5 8-8 16-8-4-5-10-7-16-7s-12 2-16 7Z" />
      <circle cx="24" cy="31" r="6.4" fill="hsl(var(--brand-navy))" />
      <circle cx="40" cy="31" r="6.4" fill="hsl(var(--brand-navy))" />
      <circle cx="25.2" cy="30.4" r="2.4" fill="hsl(var(--brand-glow))" />
      <circle cx="41.2" cy="30.4" r="2.4" fill="hsl(var(--brand-glow))" />
      <path fill="hsl(var(--brand-navy))" d="M32 34l-3.6 6.2L32 45l3.6-4.8L32 34Z" />
      <path d="M26 48l6 4 6-4M28 53l4 3 4-3" fill="none" stroke="hsl(var(--brand-navy))" strokeWidth="2" strokeLinecap="round" />
    </svg>
  )
}
