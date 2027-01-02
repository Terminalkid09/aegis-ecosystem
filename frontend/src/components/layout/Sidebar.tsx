import { useEffect, useState } from 'react'
import {
  ChevronLeft,
  ChevronRight,
  LogOut,
  Moon,
  Sun,
  User,
  X,
} from 'lucide-react'
import { useAppStore } from '@/store/appStore'
import { cn } from '@/lib/utils'
import { authAPI } from '@/services/api'
import { AREAS } from '@/lib/areas'
import { formatBinding } from '@/lib/shortcuts'
import { applyTheme, getPreferredTheme, persistTheme, toggleTheme, type Theme } from '@/lib/theme'
import { AegisMark } from '@/components/common/AegisMark'

export function Sidebar({ mobileOpen = false, onMobileClose }: { mobileOpen?: boolean; onMobileClose?: () => void }) {
  const {
    currentArea,
    setCurrentArea,
    currentPage,
    user,
    logout,
    liveStats,
    sidebarCollapsed,
    toggleSidebar,
    shortcuts,
  } = useAppStore()
  const [theme, setThemeState] = useState<Theme>(() => getPreferredTheme())
  useEffect(() => {
    applyTheme(theme)
    persistTheme(theme)
  }, [theme])
  useEffect(() => {
    const onTheme = (event: Event) => {
      const next = (event as CustomEvent<Theme>).detail
      if (next === 'light' || next === 'dark') setThemeState(next)
    }
    window.addEventListener('aegis:theme', onTheme)
    return () => window.removeEventListener('aegis:theme', onTheme)
  }, [])

  const criticalCount = liveStats?.current_critical_alerts ?? 0

  async function handleLogout() {
    try { await authAPI.logout() } catch { /* session already gone */ }
    logout()
  }

  function switchTheme() {
    const next = toggleTheme()
    setThemeState(next)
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
          'fixed inset-y-0 left-0 z-50 flex h-screen shrink-0 flex-col border-r border-[hsl(var(--border))] bg-[hsl(var(--sidebar))] transition-all duration-200 md:static md:z-auto',
          'w-[15rem]',
          mobileOpen ? 'translate-x-0' : '-translate-x-full md:translate-x-0',
          sidebarCollapsed ? 'md:w-[3.75rem]' : 'md:w-[13.5rem]',
        )}
      >
        {/* Brand */}
        <div className={cn('flex h-[3.25rem] shrink-0 items-center border-b border-[hsl(var(--border))]', sidebarCollapsed ? 'justify-center px-2' : 'justify-between px-3.5')}>
          {!sidebarCollapsed && (
            <div className="flex min-w-0 items-center gap-2.5">
              <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[hsl(var(--border))] bg-[hsl(var(--surface-2))] text-[hsl(var(--primary))]">
                <AegisMark size={18} />
              </div>
              <div className="min-w-0">
                <div className="flex items-center gap-1.5">
                  <span className="text-[13px] font-bold tracking-[0.14em] text-foreground">AEGIS</span>
                  {criticalCount > 0 && <span className="badge badge-critical">{criticalCount}</span>}
                </div>
                <p className="text-[9px] font-medium uppercase tracking-[0.14em] text-[hsl(var(--muted-foreground))]" title="Aegis — the watchful owl of Athena">Watchful owl</p>
              </div>
            </div>
          )}
          {sidebarCollapsed && (
            <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-[hsl(var(--border))] bg-[hsl(var(--surface-2))] text-[hsl(var(--primary))]">
              <AegisMark size={18} />
            </div>
          )}
          {!sidebarCollapsed && (
            <button
              type="button"
              onClick={toggleSidebar}
              aria-label="Collapse sidebar"
              title={`Collapse sidebar (${formatBinding(shortcuts.sidebar ?? 'mod+b')})`}
              className="hidden rounded-md p-1.5 text-[hsl(var(--muted-foreground))] transition-colors hover:bg-[hsl(var(--secondary))] hover:text-foreground md:inline-flex"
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

        {/* Primary areas (5) */}
        <nav className={cn('flex-1 overflow-y-auto py-2.5', sidebarCollapsed ? 'px-2' : 'px-2.5')} aria-label="Primary">
          {!sidebarCollapsed && <p className="eyebrow mb-1.5 px-1.5">Workspace</p>}
          <div className="space-y-0.5">
            {AREAS.map((area) => {
              const active = currentArea === area.id
              const Icon = area.icon
              const domId = area.id === 'dashboard' ? 'nav-dashboard' : `area-${area.id}`
              return (
                <button
                  key={area.id}
                  id={domId}
                  type="button"
                  onClick={() => { setCurrentArea(area.id); onMobileClose?.() }}
                  aria-label={area.label}
                  aria-current={active && currentPage === area.defaultPage && area.id === 'dashboard' ? 'page' : undefined}
                  title={sidebarCollapsed ? area.label : area.description}
                  className={cn('sidebar-area', active && 'active', sidebarCollapsed && 'justify-center px-0')}
                >
                  <Icon size={16} className="shrink-0" aria-hidden="true" />
                  {!sidebarCollapsed && <span className="truncate">{area.label}</span>}
                  {!sidebarCollapsed && area.id === 'triage' && criticalCount > 0 && (
                    <span className="badge badge-critical ml-auto">{criticalCount}</span>
                  )}
                </button>
              )
            })}
          </div>
          {sidebarCollapsed && (
            <button
              type="button"
              onClick={toggleSidebar}
              aria-label="Expand sidebar"
              title={`Expand sidebar (${formatBinding(shortcuts.sidebar ?? 'mod+b')})`}
              className="mt-2 flex w-full justify-center rounded-md p-2 text-[hsl(var(--muted-foreground))] transition-colors hover:bg-[hsl(var(--secondary))] hover:text-foreground"
            >
              <ChevronRight size={14} aria-hidden="true" />
            </button>
          )}
        </nav>

        {/* Footer: theme, user, logout */}
        <div className={cn('shrink-0 space-y-2 border-t border-[hsl(var(--border))] p-2.5', sidebarCollapsed && 'px-2')}>
          <button
            type="button"
            onClick={switchTheme}
            aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
            title={`${theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'} (${formatBinding(shortcuts.theme ?? 'mod+shift+l')})`}
            className={cn('sidebar-item w-full text-left', sidebarCollapsed && 'justify-center px-0')}
          >
            {theme === 'dark'
              ? <Sun size={15} className="shrink-0" aria-hidden="true" />
              : <Moon size={15} className="shrink-0" aria-hidden="true" />}
            {!sidebarCollapsed && <span className="text-xs">{theme === 'dark' ? 'Light theme' : 'Dark theme'}</span>}
          </button>

          {user ? (
            sidebarCollapsed ? (
              <button
                type="button"
                onClick={handleLogout}
                aria-label="Logout"
                title={`${user.username} · Logout`}
                className="flex w-full justify-center rounded-md p-2 text-[hsl(var(--muted-foreground))] transition-colors hover:bg-[hsl(var(--secondary))] hover:text-foreground"
              >
                <LogOut size={14} aria-hidden="true" />
              </button>
            ) : (
              <div className="flex items-center gap-2 rounded-lg border border-[hsl(var(--border))] bg-[hsl(var(--surface-1))] px-2 py-1.5">
                <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md bg-[hsl(var(--secondary))] text-[hsl(var(--muted-foreground))]">
                  <User size={13} aria-hidden="true" />
                </div>
                <div className="min-w-0 flex-1">
                  <p className="truncate text-[11px] font-semibold text-foreground">{user.username}</p>
                  <p className="truncate text-[9px] uppercase tracking-[0.1em] text-[hsl(var(--muted-foreground))]">{user.role}</p>
                </div>
                <button
                  type="button"
                  onClick={handleLogout}
                  aria-label="Logout"
                  title="Logout"
                  className="rounded-md p-1.5 text-[hsl(var(--muted-foreground))] transition-colors hover:bg-[hsl(var(--secondary))] hover:text-[hsl(var(--severity-critical))]"
                >
                  <LogOut size={13} aria-hidden="true" />
                </button>
              </div>
            )
          ) : null}
        </div>
      </aside>
    </>
  )
}
