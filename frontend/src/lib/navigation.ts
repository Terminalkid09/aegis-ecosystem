import {
  Activity,
  AlertTriangle,
  Binary,
  BookMarked,
  BookOpen,
  Bot,
  Bug,
  Clock3,
  Database,
  FileText,
  Globe,
  History,
  KeyRound,
  LayoutDashboard,
  Monitor,
  Network,
  Settings,
  Rocket,
  ScrollText,
  Search,
  SearchCode,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Users as UsersIcon,
  Zap,
} from 'lucide-react'
import type { ElementType } from 'react'
import type { Page } from '@/store/appStore'
import type { AreaId } from '@/lib/areas'

export type NavItem = {
  id: Page
  label: string
  icon: ElementType
  area: AreaId
  description: string
  adminOnly?: boolean
}

/** Pages grouped by area; order here is the order of context-bar tabs. */
export const NAV_ITEMS: NavItem[] = [
  // Dashboard
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard, area: 'dashboard', description: 'Threat level, SOC posture and live host telemetry' },

  // Triage
  { id: 'alerts', label: 'Alerts', icon: AlertTriangle, area: 'triage', description: 'Triage detections and inspect structured evidence' },
  { id: 'incidents', label: 'Incidents', icon: Zap, area: 'triage', description: 'Group, assign and track incident investigations' },
  { id: 'kraken', label: 'Kraken', icon: Bug, area: 'triage', description: 'Deception events, alerts and Kraken console access' },
  { id: 'workbench', label: 'SOC Workbench', icon: Activity, area: 'triage', description: 'Correlation rules, scheduled hunts and detection proposals' },
  { id: 'honeytoken', label: 'Honeytokens', icon: KeyRound, area: 'triage', description: 'Decoy files, access alerts and inventory' },

  // Investigate
  { id: 'sentinel', label: 'SentinelX', icon: Search, area: 'investigate', description: 'Detection console and investigation workspace' },
  { id: 'search', label: 'Log Search', icon: SearchCode, area: 'investigate', description: 'Search normalized SIEM events and sources' },
  { id: 'timeline', label: 'Timeline', icon: Clock3, area: 'investigate', description: 'Unified event timeline across sources' },
  { id: 'timemachine', label: 'Time Machine', icon: History, area: 'investigate', description: 'Replay a closed window and hand it to AI Chat' },
  { id: 'ai', label: 'AI Chat', icon: Bot, area: 'investigate', description: 'Read-only analyst chat with citations and context' },
  { id: 'discovery', label: 'Discovery', icon: Network, area: 'investigate', description: 'Network inventory and agent host discovery' },
  { id: 'coverage', label: 'ATT&CK Coverage', icon: ShieldCheck, area: 'investigate', description: 'Technique coverage and detection mapping' },

  // Fleet & policies
  { id: 'agents', label: 'Endpoints', icon: Monitor, area: 'fleet', description: 'Fleet health, coverage, isolation and certificates' },
  { id: 'deploy', label: 'Deploy', icon: Rocket, area: 'fleet', description: 'Enrollment, deployment jobs and host bootstrap' },
  { id: 'playbooks', label: 'Playbooks', icon: BookOpen, area: 'fleet', description: 'Automated response playbooks' },
  { id: 'rules', label: 'Rules', icon: BookMarked, area: 'fleet', description: 'Custom detection rules and tuning' },
  { id: 'suppressions', label: 'Suppressions', icon: ShieldOff, area: 'fleet', description: 'Governed tuning and suppression rules' },
  { id: 'firewall', label: 'Firewall', icon: ShieldAlert, area: 'fleet', description: 'Firewall policy approval, dry-run and rollback' },
  { id: 'dns', label: 'DNS', icon: Globe, area: 'fleet', description: 'DNS sinkhole and NXDOMAIN policy' },
  { id: 'capture', label: 'Packet Capture', icon: Network, area: 'fleet', description: 'Bounded on-demand packet sessions' },
  { id: 'yara', label: 'YARA & FIM', icon: Binary, area: 'fleet', description: 'File integrity monitoring and YARA rules' },

  // System
  { id: 'logsources', label: 'Log Sources', icon: Database, area: 'system', description: 'Registered collectors and ingestion health' },
  { id: 'syslog', label: 'Syslog', icon: ScrollText, area: 'system', description: 'Ingested syslog stream' },
  { id: 'audit', label: 'Audit Log', icon: FileText, area: 'system', description: 'Operator and system audit trail' },
  { id: 'ocsf', label: 'OCSF Export', icon: FileText, area: 'system', description: 'Export events in OCSF format' },
  { id: 'settings', label: 'Settings', icon: Settings, area: 'system', description: 'AI, API keys, trusted devices, shortcuts and preferences' },
  { id: 'users', label: 'Users & Roles', icon: UsersIcon, area: 'system', description: 'Accounts, roles and permissions', adminOnly: true },
]

export function navItemsForArea(area: AreaId, isAdmin: boolean): NavItem[] {
  return NAV_ITEMS.filter(item => item.area === area && (!item.adminOnly || isAdmin))
}

export function navItemForPage(page: Page): NavItem | undefined {
  return NAV_ITEMS.find(item => item.id === page)
}
