import { useEffect, useState } from 'react'
import {
  Sun,
  Moon,
  Shield,
  LayoutDashboard,
  AlertTriangle,
  Monitor,
  Network,
  Rocket,
  Search,
  FileSearch,
  Bot,
  BookOpen,
  BookMarked,
  FileText,
  ScrollText,
  Settings,
  ChevronLeft,
  ChevronRight,
  LogOut,
  User,
  Zap,
  Database,
  SearchCode,
  Binary,
  Bug,
  Clock3,
  ShieldCheck,
  ShieldOff,
  Users as UsersIcon,
  KeyRound,
  Globe,
  ShieldAlert,
  X,
} from 'lucide-react'
import { type Page, useAppStore } from '@/store/appStore'
import { cn } from '@/lib/utils'
import { authAPI } from '@/services/api'

const NAV_ITEMS: { id: Page; label: string; icon: React.ElementType; section?: string; adminOnly?: boolean }[] = [
  { id: 'dashboard',  label: 'Dashboard',      icon: LayoutDashboard, section: 'MONITOR' },
  { id: 'alerts',     label: 'Alerts',          icon: AlertTriangle },
  { id: 'agents',     label: 'Endpoints',       icon: Monitor },
  { id: 'incidents',  label: 'Incidents',       icon: Zap },
  { id: 'discovery',  label: 'Discovery',       icon: Network,         section: 'INVESTIGATE' },
  { id: 'sentinel',   label: 'SentinelX',       icon: Search },
  { id: 'total',      label: 'Aegis Total',     icon: FileSearch },
  { id: 'ai',         label: 'AI Chat',         icon: Bot },
  { id: 'honeytoken', label: 'Honeytokens',     icon: KeyRound },
  { id: 'search',     label: 'Log Search',      icon: SearchCode,      section: 'SIEM' },
  { id: 'timeline',   label: 'Timeline',        icon: Clock3 },
  { id: 'coverage',   label: 'ATT&CK Coverage', icon: ShieldCheck },
  { id: 'suppressions', label: 'Suppressions', icon: ShieldOff },
  { id: 'ocsf',       label: 'OCSF Export',     icon: FileText },
  { id: 'kraken',     label: 'Kraken',          icon: Bug },
  { id: 'logsources', label: 'Log Sources',     icon: Database },
  { id: 'yara',       label: 'YARA & FIM',      icon: Binary },
  { id: 'deploy',     label: 'Deploy',          icon: Rocket,          section: 'MANAGE' },
  { id: 'playbooks',  label: 'Playbooks',       icon: BookOpen },
  { id: 'rules',      label: 'Rules',           icon: BookMarked },
  { id: 'firewall',   label: 'Firewall',        icon: ShieldAlert },
  { id: 'dns',        label: 'DNS',             icon: Globe },
  { id: 'capture',    label: 'Packet Capture',  icon: Network },
  { id: 'audit',      label: 'Audit Log',       icon: FileText,        section: 'LOGS' },
  { id: 'syslog',     label: 'Syslog',          icon: ScrollText },
  { id: 'settings',   label: 'Settings',        icon: Settings,        section: 'SYSTEM' },
  { id: 'users',      label: 'Users & Roles',   icon: UsersIcon,       section: 'SYSTEM', adminOnly: true },
]

export function Sidebar({ mobileOpen = false, onMobileClose }: { mobileOpen?: boolean; onMobileClose?: () => void }) {
  const { currentPage, setCurrentPage, user, logout, liveStats, sidebarCollapsed, toggleSidebar } = useAppStore()
  const [theme, setTheme] = useState<'dark' | 'light'>(() => {
    if (typeof document === 'undefined') return 'dark'
    return document.documentElement.dataset.theme === 'light' ? 'light' : 'dark'
  })
  useEffect(() => {
    document.documentElement.dataset.theme = theme
    try { window.localStorage.setItem('aegis-theme', theme) } catch { /* storage off */ }
  }, [theme])

  const criticalCount = liveStats?.current_critical_alerts ?? 0
  const navItems = NAV_ITEMS.filter(item =>
    !item.adminOnly || (user?.role || '').toLowerCase() === 'admin')

  async function handleLogout() {
    try { await authAPI.logout() } catch {}
    logout()
  }

  return (
    <>
    {mobileOpen && (
      <div
        className="fixed inset-0 z-40 bg-black/50 md:hidden"
        onClick={onMobileClose}
        aria-hidden="true"
      />
    )}
    <aside
      id="app-sidebar"
      className={cn(
        'flex flex-col h-screen border-r border-[hsl(var(--border))] bg-[hsl(var(--card))] transition-all duration-200 shrink-0',
        'fixed inset-y-0 left-0 z-50 w-64 md:static md:z-auto',
        mobileOpen ? 'translate-x-0' : '-translate-x-full md:translate-x-0',
        sidebarCollapsed ? 'md:w-14' : 'md:w-56'
      )}
    >
      {/* Logo */}
      <div className="flex items-center justify-between px-3 py-4 border-b border-[hsl(var(--border))]">
        {!sidebarCollapsed && (
          <div className="flex items-center gap-2">
            <div className="p-1.5 rounded-lg bg-[hsl(var(--primary)/0.15)] border border-[hsl(var(--primary)/0.25)]">
              <Shield size={16} className="text-[hsl(var(--primary))]" />
            </div>
            <span className="font-bold text-sm tracking-wider text-white">AEGIS</span>
            {criticalCount > 0 && (
              <span className="badge badge-critical animate-pulse-glow ml-1">{criticalCount}</span>
            )}
          </div>
        )}
        {sidebarCollapsed && (
          <div className="mx-auto p-1.5 rounded-lg bg-[hsl(var(--primary)/0.15)] border border-[hsl(var(--primary)/0.25)]">
            <Shield size={16} className="text-[hsl(var(--primary))]" />
          </div>
        )}
        {!sidebarCollapsed && (
          <button
            onClick={toggleSidebar}
            aria-label="Collapse sidebar"
            className="hidden md:inline-flex p-1 rounded text-muted-foreground hover:text-foreground hover:bg-secondary transition-colors"
          >
            <ChevronLeft size={14} aria-hidden="true" />
          </button>
        )}
        <button
          type="button"
          onClick={onMobileClose}
          aria-label="Close navigation"
          className="md:hidden p-1.5 rounded text-muted-foreground hover:text-foreground hover:bg-secondary transition-colors"
        >
          <X size={16} aria-hidden="true" />
        </button>
      </div>

      {/* Nav */}
      <nav className="flex-1 overflow-y-auto px-2 py-2 space-y-0.5">
        {navItems.map((item) => (
          <div key={item.id}>
            {item.section && !sidebarCollapsed && (
              <p className="text-[10px] font-semibold tracking-widest text-[hsl(var(--muted-foreground))] px-2 pt-4 pb-1 uppercase">
                {item.section}
              </p>
            )}
            <button
              id={`nav-${item.id}`}
              type="button"
              onClick={() => { setCurrentPage(item.id); onMobileClose?.() }}
              aria-label={item.label}
              aria-current={currentPage === item.id ? 'page' : undefined}
              className={cn(
                'sidebar-item w-full text-left',
                currentPage === item.id && 'active',
                sidebarCollapsed && 'justify-center px-0'
              )}
              title={sidebarCollapsed ? item.label : undefined}
            >
              <item.icon size={16} className="shrink-0" aria-hidden="true" />
              {!sidebarCollapsed && <span>{item.label}</span>}
              {!sidebarCollapsed && item.id === 'alerts' && criticalCount > 0 && (
                <span className="ml-auto badge badge-critical">{criticalCount}</span>
              )}
            </button>
          </div>
        ))}
      </nav>

      {/* Theme, user + collapse */}
      <div className="border-t border-[hsl(var(--border))] p-2 space-y-1">
        <button
          type="button"
          onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
          aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
          title={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
          className={cn(
            'sidebar-item w-full text-left',
            sidebarCollapsed && 'justify-center px-0'
          )}
        >
          {theme === 'dark'
            ? <Sun size={16} className="shrink-0" aria-hidden="true" />
            : <Moon size={16} className="shrink-0" aria-hidden="true" />}
          {!sidebarCollapsed && <span>{theme === 'dark' ? 'Light theme' : 'Dark theme'}</span>}
        </button>
        {sidebarCollapsed ? (
          <button
            type="button"
            onClick={toggleSidebar}
            aria-label="Expand sidebar"
            className="w-full flex justify-center p-2 rounded text-muted-foreground hover:text-foreground hover:bg-secondary transition-colors"
          >
            <ChevronRight size={14} aria-hidden="true" />
          </button>
        ) : user ? (
          <div className="flex items-center gap-2 px-2 py-1.5 rounded-lg bg-[hsl(var(--secondary))]">
            <div className="w-7 h-7 rounded-full bg-[hsl(var(--primary)/0.2)] flex items-center justify-center text-[hsl(var(--primary))] shrink-0">
              <User size={12} />
            </div>
            <div className="flex-1 min-w-0">
              <p className="text-xs font-semibold text-white truncate">{user.username}</p>
              <p className="text-[10px] text-[hsl(var(--muted-foreground))] truncate uppercase">{user.role}</p>
            </div>
            <button
              type="button"
              onClick={handleLogout}
              aria-label="Logout"
              title="Logout"
              className="p-1 rounded text-muted-foreground hover:text-[hsl(var(--severity-critical))] transition-colors"
            >
              <LogOut size={12} aria-hidden="true" />
            </button>
          </div>
        ) : null}
      </div>
    </aside>
    </>
  )
}
