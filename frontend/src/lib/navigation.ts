import {
  AlertTriangle,
  Binary,
  BookMarked,
  BookOpen,
  Bot,
  Bug,
  Clock3,
  Database,
  FileSearch,
  FileText,
  Globe,
  History,
  KeyRound,
  LayoutDashboard,
  Monitor,
  Network,
  Rocket,
  ScrollText,
  Search,
  SearchCode,
  Settings,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Users as UsersIcon,
  Zap,
} from 'lucide-react'
import type { ElementType } from 'react'
import { type Page } from '@/store/appStore'

export type NavItem = {
  id: Page
  label: string
  icon: ElementType
  section?: string
  description: string
  adminOnly?: boolean
}

export const NAV_ITEMS: NavItem[] = [
  { id: 'dashboard',  label: 'Dashboard',      icon: LayoutDashboard, section: 'MONITOR', description: 'Threat level, SOC posture and live host telemetry' },
  { id: 'alerts',     label: 'Alerts',          icon: AlertTriangle, description: 'Triage detections and inspect structured evidence' },
  { id: 'agents',     label: 'Endpoints',       icon: Monitor, description: 'Fleet health, coverage, isolation and certificates' },
  { id: 'incidents',  label: 'Incidents',       icon: Zap, description: 'Group, assign and track incident investigations' },
  { id: 'discovery',  label: 'Discovery',       icon: Network, section: 'INVESTIGATE', description: 'Network inventory and agent host discovery' },
  { id: 'sentinel',   label: 'SentinelX',       icon: Search, description: 'Detection console and investigation workspace' },
  { id: 'total',      label: 'Aegis Total',     icon: FileSearch, description: 'Full-spectrum intelligence and posture reports' },
  { id: 'timemachine', label: 'Time Machine',   icon: History, description: 'Replay a closed window and hand it to AI Chat' },
  { id: 'ai',         label: 'AI Chat',         icon: Bot, description: 'Read-only analyst chat with citations and context' },
  { id: 'honeytoken', label: 'Honeytokens',     icon: KeyRound, description: 'Decoy files, access alerts and inventory' },
  { id: 'search',     label: 'Log Search',      icon: SearchCode, section: 'SIEM', description: 'Search normalized SIEM events and sources' },
  { id: 'timeline',   label: 'Timeline',        icon: Clock3, description: 'Unified event timeline across sources' },
  { id: 'coverage',   label: 'ATT&CK Coverage', icon: ShieldCheck, description: 'Technique coverage and detection mapping' },
  { id: 'suppressions', label: 'Suppressions', icon: ShieldOff, description: 'Governed tuning and suppression rules' },
  { id: 'ocsf',       label: 'OCSF Export',     icon: FileText, description: 'Export events in OCSF format' },
  { id: 'kraken',     label: 'Kraken',          icon: Bug, description: 'Deception lab, scenarios and detonation' },
  { id: 'logsources', label: 'Log Sources',     icon: Database, description: 'Registered collectors and ingestion health' },
  { id: 'yara',       label: 'YARA & FIM',      icon: Binary, description: 'File integrity monitoring and YARA rules' },
  { id: 'deploy',     label: 'Deploy',          icon: Rocket, section: 'MANAGE', description: 'Enrollment, deployment jobs and host bootstrap' },
  { id: 'playbooks',  label: 'Playbooks',       icon: BookOpen, description: 'Automated response playbooks' },
  { id: 'rules',      label: 'Rules',           icon: BookMarked, description: 'Custom detection rules and tuning' },
  { id: 'firewall',   label: 'Firewall',        icon: ShieldAlert, description: 'Firewall policy approval, dry-run and rollback' },
  { id: 'dns',        label: 'DNS',             icon: Globe, description: 'DNS sinkhole and NXDOMAIN policy' },
  { id: 'capture',    label: 'Packet Capture',  icon: Network, description: 'Bounded on-demand packet sessions' },
  { id: 'audit',      label: 'Audit Log',       icon: FileText, section: 'LOGS', description: 'Operator and system audit trail' },
  { id: 'syslog',     label: 'Syslog',          icon: ScrollText, description: 'Ingested syslog stream' },
  { id: 'settings',   label: 'Settings',        icon: Settings, section: 'SYSTEM', description: 'AI, API keys, trusted devices, notifications and preferences' },
  { id: 'users',      label: 'Users & Roles',   icon: UsersIcon, section: 'SYSTEM', description: 'Accounts, roles and permissions', adminOnly: true },
]
