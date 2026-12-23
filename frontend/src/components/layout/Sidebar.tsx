import { useEffect, useState } from 'react'
import {
  Sun,
  Moon,
  Shield,
  ChevronLeft,
  ChevronRight,
  LogOut,
  User,
  X,
} from 'lucide-react'
import { useAppStore } from '@/store/appStore'
import { cn } from '@/lib/utils'
import { authAPI } from '@/services/api'
import { NAV_ITEMS } from '@/lib/navigation'
import { applyTheme, getPreferredTheme, persistTheme, type Theme } from '@/lib/theme'

export function Sidebar({ mobileOpen = false, onMobileClose }: { mobileOpen?: boolean; onMobileClose?: () => void }) {
  const { currentPage, setCurrentPage, user, logout, liveStats, sidebarCollapsed, toggleSidebar } = useAppStore()
  const [theme, setTheme] = useState<Theme>(() => getPreferredTheme())
  useEffect(() => {
    applyTheme(theme)
    persistTheme(theme)
  }, [theme])

  const criticalCount = liveStats?.current_critical_alerts ?? 0
  const navItems = NAV_ITEMS.filter(item =>
    !item.adminOnly || (user?.role || '').toLowerCase() === 'admin')

  async function handleLogout() {
    try { await authAPI.logout() } catch { /* session already gone */ }
    logout()
  }

  return (
    <>
      {mobileOpen && (
        <div
          className="fixed inset-0 z-40 bg-[hsl(var(--background)/0.72)] backdrop-blur-sm md:hidden"
          onClick={onMobileClose}
          aria-hidden="true"
        />
      )}
      <aside
        id="app-sidebar"
        className={cn(
          'flex h-screen shrink-0 flex-col border-r border-[hsl(var(--border))] bg-[hsl(var(--sidebar))] transition-all duration-200',
          'fixed inset-y-0 left-0 z-50 w-64 md:static md:z-auto',
          mobileOpen ? 'translate-x-0' : '-translate-x-full md:translate-x-0',
          sidebarCollapsed ? 'md:w-[3.5rem]' : 'md:w-[15rem]',
        )}
      >
        {/* Brand */}
        <div className={cn('flex items-center border-b border-[hsl(var(--border))] py-3', sidebarCollapsed ? 'justify-center px-2' : 'justify-between px-3.5')}>
          {!sidebarCollapsed && (
            <div className="flex min-w-0 items-center gap-2.5">
              <div className="relative flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[hsl(var(--primary)/0.35)] bg-[hsl(var(--primary)/0.12)] text-[hsl(var(--primary))] shadow-[0_0_18px_-6px_hsl(var(--primary)/0.7)]">
                <Shield size={17} aria-hidden="true" />
              </div>
              <div className="min-w-0">
                <div className="flex items-center gap-1.5">
                  <span className="text-[13px] font-black tracking-[0.16em] text-foreground">AEGIS</span>
                  {criticalCount > 0 && (
                    <span className="badge badge-critical animate-pulse-glow">{criticalCount}</span>
                  )}
                </div>
                <p className="text-[9px] font-semibold uppercase tracking-[0.16em] text-[hsl(var(--muted-foreground))]">Security Console</p>
              </div>
            </div>
          )}
          {sidebarCollapsed && (
            <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-[hsl(var(--primary)/0.35)] bg-[hsl(var(--primary)/0.12)] text-[hsl(var(--primary))]">
              <Shield size={17} aria-hidden="true" />
            </div>
          )}
          {!sidebarCollapsed && (
            <button
              type="button"
              onClick={toggleSidebar}
              aria-label="Collapse sidebar"
              className="hidden rounded-md p-1 text-[hsl(var(--muted-foreground))] transition-colors hover:bg-[hsl(var(--secondary))] hover:text-foreground md:inline-flex"
            >
              <ChevronLeft size={14} aria-hidden="true" />
            </button>
          )}
          <button
            type="button"
            onClick={onMobileClose}
            aria-label="Close navigation"
            className="rounded-md p-1.5 text-[hsl(var(--muted-foreground))] transition-colors hover:bg-[hsl(var(--secondary))] hover:text-foreground md:hidden"
          >
            <X size={16} aria-hidden="true" />
          </button>
        </div>

        {/* Navigation */}
        <nav className="flex-1 space-y-0.5 overflow-y-auto px-2 py-2" aria-label="Primary">
          {navItems.map((item, index) => {
            const previousSection = index > 0 ? navItems[index - 1]?.section : undefined
            const showSection = Boolean(item.section) && item.section !== previousSection
            return (
            <div key={item.id}>
              {showSection && !sidebarCollapsed && (
                <p className="px-2 pb-1 pt-3.5 text-[9px] font-bold uppercase tracking-[0.16em] text-[hsl(var(--muted-foreground)/0.82)]">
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
                  sidebarCollapsed && 'justify-center px-0',
                )}
                title={sidebarCollapsed ? item.label : undefined}
              >
                <item.icon size={15} className="shrink-0" aria-hidden="true" />
                {!sidebarCollapsed && <span className="truncate">{item.label}</span>}
                {!sidebarCollapsed && item.id === 'alerts' && criticalCount > 0 && (
                  <span className="badge badge-critical ml-auto">{criticalCount}</span>
                )}
              </button>
            </div>
          )})}
        </nav>

        {/* Theme, user and collapse */}
        <div className="space-y-1.5 border-t border-[hsl(var(--border))] p-2">
          <button
            type="button"
            onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
            aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
            title={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
            className={cn('sidebar-item w-full text-left', sidebarCollapsed && 'justify-center px-0')}
          >
            {theme === 'dark'
              ? <Sun size={15} className="shrink-0" aria-hidden="true" />
              : <Moon size={15} className="shrink-0" aria-hidden="true" />}
            {!sidebarCollapsed && <span>{theme === 'dark' ? 'Light theme' : 'Dark theme'}</span>}
            {!sidebarCollapsed && <span className="ml-auto text-[9px] font-bold uppercase tracking-wider text-[hsl(var(--muted-foreground))]">{theme}</span>}
          </button>

          {sidebarCollapsed ? (
            <button
              type="button"
              onClick={toggleSidebar}
              aria-label="Expand sidebar"
              className="flex w-full justify-center rounded-md p-2 text-[hsl(var(--muted-foreground))] transition-colors hover:bg-[hsl(var(--secondary))] hover:text-foreground"
            >
              <ChevronRight size={14} aria-hidden="true" />
            </button>
          ) : user ? (
            <div className="flex items-center gap-2 rounded-lg border border-[hsl(var(--border))] bg-[hsl(var(--surface-2))] px-2 py-1.5">
              <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md bg-[hsl(var(--primary)/0.15)] text-[hsl(var(--primary))]">
                <User size={13} aria-hidden="true" />
              </div>
              <div className="min-w-0 flex-1">
                <p className="truncate text-[11px] font-semibold text-foreground">{user.username}</p>
                <p className="truncate text-[9px] uppercase tracking-[0.12em] text-[hsl(var(--muted-foreground))]">{user.role}</p>
              </div>
              <button
                type="button"
                onClick={handleLogout}
                aria-label="Logout"
                title="Logout"
                className="rounded-md p-1 text-[hsl(var(--muted-foreground))] transition-colors hover:bg-[hsl(var(--secondary))] hover:text-[hsl(var(--severity-critical))]"
              >
                <LogOut size={13} aria-hidden="true" />
              </button>
            </div>
          ) : null}
        </div>
      </aside>
    </>
  )
}
