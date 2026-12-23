import { AlertTriangle, Menu, Monitor, Search, ShieldAlert } from 'lucide-react'
import { NAV_ITEMS } from '@/lib/navigation'
import { useAppStore } from '@/store/appStore'
import { cn } from '@/lib/utils'

export function Topbar({ onOpenNav, onOpenPalette }: { onOpenNav: () => void; onOpenPalette: () => void }) {
  const { currentPage, setCurrentPage, liveStats, user } = useAppStore()
  const item = NAV_ITEMS.find(entry => entry.id === currentPage)
  const critical = liveStats?.current_critical_alerts ?? 0
  const unresolved = liveStats?.unresolved_alerts ?? 0
  const activeAgents = liveStats?.active_agents ?? 0

  return (
    <header className="topbar" data-testid="topbar">
      <button
        type="button"
        onClick={onOpenNav}
        aria-label="Open navigation"
        aria-controls="app-sidebar"
        className="btn btn-ghost btn-icon md:hidden"
      >
        <Menu size={16} aria-hidden="true" />
      </button>

      <div className="flex min-w-0 items-center gap-2">
        <span className="hidden items-center gap-1.5 text-[10px] font-bold uppercase tracking-[0.18em] text-[hsl(var(--muted-foreground))] sm:inline-flex">
          <span className="text-[hsl(var(--primary))]">Aegis</span>
          <span aria-hidden="true" className="text-[hsl(var(--border))]">/</span>
          <span>{item?.section ?? 'Console'}</span>
        </span>
        <span className="hidden text-[hsl(var(--border))] md:inline" aria-hidden="true">/</span>
        <span className="truncate text-[13px] font-semibold tracking-tight text-foreground">{item?.label ?? 'Dashboard'}</span>
        {item?.description && (
          <span className="hidden truncate text-[11px] text-[hsl(var(--muted-foreground))] xl:inline">— {item.description}</span>
        )}
      </div>

      <div className="ml-auto flex items-center gap-1.5 sm:gap-2">
        {user && liveStats && (
          <div className="hidden items-center gap-1.5 lg:flex" role="status" aria-label="Live operational status">
            <button
              type="button"
              onClick={() => setCurrentPage('alerts')}
              className={cn('status-pill', critical > 0 && 'status-pill-critical')}
              title={`${critical} critical alerts open`}
            >
              <ShieldAlert size={12} aria-hidden="true" />
              <span className="tabular-nums">{critical}</span>
              <span className="hidden xl:inline">critical</span>
            </button>
            <button
              type="button"
              onClick={() => setCurrentPage('alerts')}
              className={cn('status-pill', unresolved > 0 && 'status-pill-warning')}
              title={`${unresolved} unresolved alerts`}
            >
              <AlertTriangle size={12} aria-hidden="true" />
              <span className="tabular-nums">{unresolved}</span>
              <span className="hidden xl:inline">unresolved</span>
            </button>
            <button
              type="button"
              onClick={() => setCurrentPage('agents')}
              className={cn('status-pill', activeAgents > 0 && 'status-pill-ok')}
              title={`${activeAgents} active agents`}
            >
              <Monitor size={12} aria-hidden="true" />
              <span className="tabular-nums">{activeAgents}</span>
              <span className="hidden xl:inline">online</span>
            </button>
          </div>
        )}

        <button
          type="button"
          onClick={onOpenPalette}
          className="btn btn-ghost btn-sm hidden sm:inline-flex"
          aria-label="Open command palette"
          data-testid="command-button"
        >
          <Search size={13} aria-hidden="true" />
          <span className="hidden md:inline">Jump to…</span>
          <kbd className="kbd ml-1">Ctrl K</kbd>
        </button>
        <button
          type="button"
          onClick={onOpenPalette}
          className="btn btn-ghost btn-icon sm:hidden"
          aria-label="Open command palette"
        >
          <Search size={15} aria-hidden="true" />
        </button>
      </div>
    </header>
  )
}
