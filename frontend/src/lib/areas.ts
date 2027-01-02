import { LayoutDashboard, Network, Search, Settings2, Siren } from 'lucide-react'
import type { ElementType } from 'react'
import type { Page } from '@/store/appStore'

export type AreaId = 'dashboard' | 'triage' | 'investigate' | 'fleet' | 'system'

export interface AreaDef {
  id: AreaId
  label: string
  shortLabel: string
  icon: ElementType
  defaultPage: Page
  description: string
}

export const AREAS: AreaDef[] = [
  {
    id: 'dashboard',
    label: 'Dashboard',
    shortLabel: 'Dashboard',
    icon: LayoutDashboard,
    defaultPage: 'dashboard',
    description: 'Posture and live operations',
  },
  {
    id: 'triage',
    label: 'Triage',
    shortLabel: 'Triage',
    icon: Siren,
    defaultPage: 'alerts',
    description: 'Alerts, incidents and deception',
  },
  {
    id: 'investigate',
    label: 'Investigate',
    shortLabel: 'Investigate',
    icon: Search,
    defaultPage: 'sentinel',
    description: 'Search, timeline, replay and analysis',
  },
  {
    id: 'fleet',
    label: 'Fleet & policies',
    shortLabel: 'Fleet',
    icon: Network,
    defaultPage: 'agents',
    description: 'Endpoints, deployment and policies',
  },
  {
    id: 'system',
    label: 'System',
    shortLabel: 'System',
    icon: Settings2,
    defaultPage: 'settings',
    description: 'Logs, audit, settings and access',
  },
]

export const PAGE_AREA: Record<Page, AreaId> = {
  dashboard: 'dashboard',
  alerts: 'triage',
  incidents: 'triage',
  kraken: 'triage',
  workbench: 'triage',
  honeytoken: 'triage',
  sentinel: 'investigate',
  search: 'investigate',
  timeline: 'investigate',
  timemachine: 'investigate',
  ai: 'investigate',
  discovery: 'investigate',
  coverage: 'investigate',
  agents: 'fleet',
  deploy: 'fleet',
  playbooks: 'fleet',
  rules: 'fleet',
  suppressions: 'fleet',
  firewall: 'fleet',
  dns: 'fleet',
  capture: 'fleet',
  yara: 'fleet',
  logsources: 'system',
  syslog: 'system',
  audit: 'system',
  ocsf: 'system',
  settings: 'system',
  users: 'system',
}

export function areaForPage(page: Page): AreaId {
  return PAGE_AREA[page] ?? 'dashboard'
}

export function areaDef(area: AreaId): AreaDef {
  return AREAS.find(entry => entry.id === area) ?? AREAS[0]
}
