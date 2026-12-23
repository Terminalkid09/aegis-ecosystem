import { useAppStore } from '@/store/appStore'
import { navItemsForArea } from '@/lib/navigation'
import { cn } from '@/lib/utils'

export function ContextBar() {
  const { currentArea, currentPage, setCurrentPage, user, liveStats } = useAppStore()
  const isAdmin = (user?.role || '').toLowerCase() === 'admin'
  const items = navItemsForArea(currentArea, isAdmin)
  // Dashboard is a single-page area: no second navigation row needed.
  if (items.length <= 1) return null
  const critical = liveStats?.current_critical_alerts ?? 0

  return (
    <nav className="context-bar" aria-label="Area pages">
      {items.map((item) => {
        const active = currentPage === item.id
        const Icon = item.icon
        return (
          <button
            key={item.id}
            id={`nav-${item.id}`}
            type="button"
            aria-current={active ? 'page' : undefined}
            onClick={() => setCurrentPage(item.id)}
            className={cn('context-tab', active && 'active')}
          >
            <Icon size={14} aria-hidden="true" />
            <span>{item.label}</span>
            {item.id === 'alerts' && critical > 0 && (
              <span className="badge badge-critical ml-0.5">{critical}</span>
            )}
          </button>
        )
      })}
    </nav>
  )
}
