import { type ClassValue, clsx } from 'clsx'
import { twMerge } from 'tailwind-merge'
import { severityClass, severityTextClass } from '@/lib/design-tokens'

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs))
}

/** Audit schermo-nero: normalizza risposte API a array. Accetta array,
 *  {items: []}, null/undefined; qualsiasi altra forma -> []. */
export function asArray<T = any>(value: unknown): T[] {
  if (Array.isArray(value)) return value as T[]
  if (value && typeof value === 'object' && Array.isArray((value as any).items)) {
    return (value as any).items as T[]
  }
  return []
}

export function formatBytes(bytes: number): string {
  if (!bytes) return 'n/a'
  if (bytes > 1073741824) return `${(bytes / 1073741824).toFixed(1)} GB`
  if (bytes > 1048576) return `${(bytes / 1048576).toFixed(1)} MB`
  if (bytes > 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${bytes} B`
}

export function formatDisk(mb: number): string {
  if (!mb) return 'n/a'
  if (mb > 1024) return `${(mb / 1024).toFixed(1)} GB`
  return `${mb} MB`
}

export function timeAgo(date: string | Date): string {
  const now = new Date()
  const d = new Date(date)
  const diff = Math.floor((now.getTime() - d.getTime()) / 1000)
  if (diff < 60) return `${diff}s ago`
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`
  return `${Math.floor(diff / 86400)}d ago`
}

export function severityColor(severity: string): string {
  return severityTextClass(severity)
}

export function severityBadge(severity: string): string {
  return severityClass(severity)
}
