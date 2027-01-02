import { AlertTriangle, Bug, Keyboard, Menu, Monitor, Search, ShieldAlert } from 'lucide-react'
import { AegisMark } from '@/components/common/AegisMark'
import { navItemForPage } from '@/lib/navigation'
import { areaDef } from '@/lib/areas'
import { formatBinding } from '@/lib/shortcuts'
import { useAppStore } from '@/store/appStore'
import { cn } from '@/lib/utils'

export function Topbar({
  onOpenNav,
  onOpenPalette,
  onOpenHelp,
}: {
  onOpenNav: () => void
  onOpenPalette: () => void
  onOpenHelp: () => void
}) {
  const { currentPage, currentArea, setCurrentPage, liveStats, user, shortcuts } = useAppStore()
  const item = navItemForPage(currentPage)
  const area = areaDef(currentArea)
  const critical = liveStats?.current_critical_alerts ?? 0
  const unresolved = liveStats?.unresolved_alerts ?? 0
  const activeAgents = liveStats?.active_agents ?? 0
  const showArea = Boolean(item && item.label !== area.label)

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
        <span
          className="hidden items-center gap-1 rounded border border-[hsl(var(--border))] bg-[hsl(var(--surface-1))] px-1.5 py-0.5 text-[10px] font-bold uppercase tracking-[0.12em] text-[hsl(var(--primary))] sm:inline-flex"
          data-testid="service-identity-aegis"
          title="You are in the Aegis console. Kraken is a separate service."
        >
          <AegisMark size={12} />
          Aegis
        </span>
        {showArea && (
          <>
            <span className="hidden text-[11px] font-semibold tracking-[0.02em] text-[hsl(var(--muted-foreground))] sm:inline">
              {area.label}
            </span>
            <span className="hidden text-[hsl(var(--border-strong,var(--border)))] sm:inline" aria-hidden="true">/</span>
          </>
        )}
        <span className="truncate text-[13px] font-semibold text-foreground">{item?.label ?? 'Dashboard'}</span>
      </div>

      <div className="ml-auto flex items-center gap-1.5 sm:gap-2">
        {user && liveStats && (
          <div className="hidden items-center gap-1 lg:flex" role="status" aria-label="Live operational status">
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
              <span className="hidden xl:inline">open</span>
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
          onClick={() => setCurrentPage('kraken')}
          className="btn btn-ghost btn-sm hidden md:inline-flex"
          data-testid="service-link-kraken"
          title="Open the read-only Kraken correlation view inside Aegis"
        >
          <Bug size={13} aria-hidden="true" />
          <span className="hidden lg:inline">Kraken</span>
        </button>
        <button
          type="button"
          onClick={onOpenPalette}
          className="btn btn-ghost btn-sm hidden sm:inline-flex"
          aria-label="Open command palette"
          data-testid="command-button"
        >
          <Search size={13} aria-hidden="true" />
          <span className="hidden md:inline">Jump to…</span>
          <kbd className="kbd ml-1">{formatBinding(shortcuts.palette ?? 'mod+k')}</kbd>
        </button>
        <button
          type="button"
          onClick={onOpenPalette}
          className="btn btn-ghost btn-icon sm:hidden"
          aria-label="Open command palette"
        >
          <Search size={15} aria-hidden="true" />
        </button>
        <button
          type="button"
          onClick={onOpenHelp}
          className="btn btn-ghost btn-icon"
          aria-label="Keyboard shortcuts"
          title={`Keyboard shortcuts (${formatBinding(shortcuts.help ?? '?')})`}
        >
          <Keyboard size={15} aria-hidden="true" />
        </button>
      </div>
    </header>
  )
}
