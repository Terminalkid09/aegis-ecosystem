import { useMemo, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Activity, AlertTriangle, Bug, Clock3, ExternalLink, Loader2, RefreshCcw, SearchCode } from 'lucide-react'
import { timelineAPI } from '@/services/api'
import { type Page, useAppStore } from '@/store/appStore'
import { cn, severityBadge, severityColor, timeAgo } from '@/lib/utils'
import { formatTimestampFull } from '@/lib/alertQuality'
import { StaleBanner } from '@/components/common/PageState'
import { staleDetail } from '@/lib/alertQuality'

type Source = 'siem' | 'deception' | 'alert' | 'incident' | 'telemetry'

type TimelineItem = {
  id: string
  source: Source
  time: string | null
  severity: string
  title: string
  detail: string
  host: string | null
  ip: string | null
  link: { page: Page; id: string | number }
}

type TimelineResponse = {
  items?: TimelineItem[]
  counts?: Partial<Record<Source, number>>
}

const SOURCES: { id: Source; label: string; icon: React.ElementType; color: string }[] = [
  { id: 'siem', label: 'SIEM', icon: SearchCode, color: 'text-[hsl(var(--primary))]' },
  { id: 'deception', label: 'Deception', icon: Bug, color: 'severity-text-info' },
  { id: 'alert', label: 'Alerts', icon: AlertTriangle, color: 'severity-text-high' },
  { id: 'incident', label: 'Incidents', icon: Activity, color: 'severity-text-medium' },
  { id: 'telemetry', label: 'Telemetry', icon: Clock3, color: 'severity-text-low' },
]

const ROW_HEIGHT = 62
const VIEW_HEIGHT = 560

export default function Timeline() {
  const setCurrentPage = useAppStore((state) => state.setCurrentPage)
  const [hours, setHours] = useState(24)
  const [selected, setSelected] = useState<Source[]>(SOURCES.map((source) => source.id))
  const [scrollTop, setScrollTop] = useState(0)
  const [selectedIndex, setSelectedIndex] = useState(0)
  const [detailOpen, setDetailOpen] = useState(false)
  const viewportRef = useRef<HTMLDivElement>(null)

  const sources = useMemo(
    () => SOURCES.map((source) => source.id).filter((id) => selected.includes(id)),
    [selected]
  )

  const { data, isFetching, isError, refetch, dataUpdatedAt } = useQuery({
    queryKey: ['timeline', hours, sources],
    queryFn: () => timelineAPI.query({ hours, limit: 500, sources: sources.join(',') })
      .then((res) => (res.data ?? {}) as TimelineResponse),
    refetchInterval: 30000,
  })

  const items: TimelineItem[] = data?.items ?? []
  const counts = data?.counts ?? {}
  const safeIndex = items.length ? Math.min(selectedIndex, items.length - 1) : 0
  const selectedItem = items[safeIndex]

  const start = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - 5)
  const end = Math.min(items.length, start + Math.ceil(VIEW_HEIGHT / ROW_HEIGHT) + 10)
  const visible = items.slice(start, end)

  function toggleSource(source: Source) {
    setSelected((current) => {
      if (current.includes(source)) {
        return current.length === 1 ? current : current.filter((value) => value !== source)
      }
      return [...current, source]
    })
    setScrollTop(0)
    setSelectedIndex(0)
    setDetailOpen(false)
  }

  function moveSelection(nextIndex: number) {
    if (!items.length) return
    const index = Math.max(0, Math.min(items.length - 1, nextIndex))
    setSelectedIndex(index)
    setDetailOpen(false)
    const nextTop = Math.max(0, index * ROW_HEIGHT - Math.floor(VIEW_HEIGHT / 2))
    setScrollTop(nextTop)
    viewportRef.current?.scrollTo({ top: nextTop })
  }

  function openPage(page: Page) {
    setCurrentPage(page)
  }

  return (
    <div className="space-y-6 animate-slide-in">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h1 className="page-title flex items-center gap-2">
            <Clock3 className="text-[hsl(var(--primary))]" aria-hidden="true" /> Unified Timeline
          </h1>
          <p className="page-subtitle mt-0.5">
            SIEM, deception, alerts, incidents and telemetry in one ordered investigation view.
            Kraken operations remain in the Kraken UI.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <select
            aria-label="Timeline time window"
            className="input w-40"
            value={hours}
            onChange={(event) => { setHours(Number(event.target.value)); setSelectedIndex(0); setDetailOpen(false) }}
          >
            <option value={1}>Last hour</option>
            <option value={6}>Last 6 hours</option>
            <option value={24}>Last 24 hours</option>
            <option value={72}>Last 3 days</option>
            <option value={168}>Last 7 days</option>
          </select>
          <button
            onClick={() => refetch()}
            disabled={isFetching}
            className="btn btn-ghost py-1.5 px-3"
          >
            {isFetching ? <Loader2 size={14} className="animate-spin" aria-hidden="true" /> : <RefreshCcw size={14} aria-hidden="true" />} Refresh
          </button>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        {SOURCES.map(({ id, label, icon: Icon, color }) => {
          const active = selected.includes(id)
          return (
            <button
              key={id}
              type="button"
              onClick={() => toggleSource(id)}
              aria-pressed={active}
              className={cn(
                'flex items-center gap-1.5 rounded-full border px-3 py-1.5 text-xs font-medium transition-colors',
                active
                  ? 'border-[hsl(var(--primary)/0.4)] bg-[hsl(var(--primary)/0.12)] text-foreground'
                  : 'border-border text-muted-foreground hover:text-foreground'
              )}
            >
              <Icon size={12} className={active ? color : ''} aria-hidden="true" />
              {label}
              <span className="font-mono text-[10px] opacity-70">{counts[id] ?? 0}</span>
            </button>
          )
        })}
        <span className="ml-auto text-xs text-muted-foreground" role="status" aria-live="polite">
          {items.length.toLocaleString()} events · virtualised list · Arrow keys select, Enter opens details. Showing the first {items.length} of the loaded window (the API returns up to 500 events with no offset).
        </span>
      </div>

      {isError && items.length > 0 && (
        <StaleBanner detail={staleDetail(dataUpdatedAt)} onRetry={() => refetch()} />
      )}
      {isError && (
        <div role="alert" className="rounded-lg border border-[hsl(var(--severity-critical)/0.4)] bg-[hsl(var(--severity-critical)/0.08)] px-3 py-2 text-xs flex items-center justify-between gap-3">
          <span>Timeline could not be loaded. Your previous view is still available.</span>
          <button type="button" onClick={() => refetch()} className="btn btn-ghost py-1 px-2">Retry</button>
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <div className="card overflow-hidden xl:col-span-2">
          {isFetching && items.length === 0 ? (
            <div role="status" aria-live="polite" data-testid="timeline-loading" className="py-20 flex items-center justify-center gap-2 text-muted-foreground">
              <Loader2 size={20} className="animate-spin text-[hsl(var(--primary))]" aria-hidden="true" /> Loading timeline…
            </div>
          ) : isError && items.length === 0 ? (
            <div role="alert" data-testid="timeline-error" className="py-20 text-center text-sm text-[hsl(var(--severity-critical))]">
              Timeline could not be loaded. This is an error, not an empty window.
              <button type="button" onClick={() => refetch()} className="btn btn-ghost ml-2 py-1 px-2">Retry</button>
            </div>
          ) : items.length === 0 ? (
            <div data-testid="timeline-empty" className="py-20 text-center text-sm text-muted-foreground italic">
              No events in this window and source selection.
            </div>
          ) : (
            <div
              ref={viewportRef}
              role="listbox"
              tabIndex={0}
              aria-label="Timeline events"
              aria-activedescendant={items[safeIndex] ? `timeline-item-${safeIndex}` : undefined}
              className="overflow-y-auto outline-none focus-visible:ring-2 focus-visible:ring-[hsl(var(--ring))]"
              style={{ height: VIEW_HEIGHT }}
              onScroll={(event) => setScrollTop(event.currentTarget.scrollTop)}
              onKeyDown={(event) => {
                if (event.key === 'ArrowDown') {
                  event.preventDefault()
                  moveSelection(safeIndex + 1)
                } else if (event.key === 'ArrowUp') {
                  event.preventDefault()
                  moveSelection(safeIndex - 1)
                } else if (event.key === 'Home') {
                  event.preventDefault()
                  moveSelection(0)
                } else if (event.key === 'End') {
                  event.preventDefault()
                  moveSelection(items.length - 1)
                } else if (event.key === 'Enter') {
                  if (items.length) {
                    event.preventDefault()
                    setDetailOpen(true)
                  }
                } else if (event.key === 'Escape') {
                  event.preventDefault()
                  setDetailOpen(false)
                }
              }}
              data-testid="timeline-viewport"
            >
              <div style={{ height: items.length * ROW_HEIGHT, position: 'relative' }}>
                {visible.map((item, index) => {
                  const absoluteIndex = start + index
                  const source = SOURCES.find((entry) => entry.id === item.source) ?? SOURCES[0]
                  const Icon = source.icon
                  const isSelected = absoluteIndex === safeIndex
                  return (
                    <div
                      key={item.id}
                      id={`timeline-item-${absoluteIndex}`}
                      role="option"
                      aria-selected={isSelected}
                      onClick={() => { setSelectedIndex(absoluteIndex); setDetailOpen(true) }}
                      className={cn(
                        'absolute left-0 right-0 flex items-center gap-3 border-b border-border px-4 text-left cursor-pointer transition-colors hover:bg-secondary/60',
                        isSelected && 'bg-secondary/70 ring-1 ring-inset ring-[hsl(var(--primary)/0.5)]'
                      )}
                      style={{ top: absoluteIndex * ROW_HEIGHT, height: ROW_HEIGHT }}
                      title={`Read details for ${item.title}`}
                    >
                      <span className="w-28 shrink-0 text-[10px] font-mono text-muted-foreground" title={formatTimestampFull(item.time)}>
                        {item.time ? new Date(item.time).toLocaleString() : 'not collected'}
                      </span>
                      <span className={cn('flex w-24 shrink-0 items-center gap-1.5 text-[10px] font-bold uppercase tracking-wide', source.color)}>
                        <Icon size={12} aria-hidden="true" /> {source.label}
                      </span>
                      <span className={cn('badge shrink-0', severityBadge(item.severity))}>
                        {item.severity}
                      </span>
                      <span className="min-w-0 flex-1">
                        <span className={cn('block truncate text-sm font-medium text-foreground', severityColor(item.severity))}>
                          {item.title}
                        </span>
                        <span className="block truncate text-[11px] text-muted-foreground">
                          {item.host || item.ip || '—'}{item.detail ? ` · ${item.detail}` : ''}
                        </span>
                      </span>
                      <span className="hidden shrink-0 text-[10px] text-muted-foreground sm:block">
                        {item.time ? timeAgo(item.time) : ''}
                      </span>
                      <ExternalLink size={12} className="shrink-0 text-muted-foreground" aria-hidden="true" />
                    </div>
                  )
                })}
              </div>
            </div>
          )}
        </div>

        <aside
          aria-label="Event details"
          data-testid="timeline-detail"
          className="card p-4 h-fit"
        >
          {detailOpen && selectedItem ? (
            <div className="space-y-3">
              <div className="flex items-center justify-between gap-2">
                <p className="eyebrow">Event details</p>
                <button type="button" onClick={() => setDetailOpen(false)} className="btn btn-ghost py-1 px-2 text-xs">
                  Close
                </button>
              </div>
              <span className={cn('badge', severityBadge(selectedItem.severity))}>{selectedItem.severity}</span>
              <h2 className="section-title break-words">{selectedItem.title}</h2>
              <dl className="text-xs space-y-2">
                <div><dt className="eyebrow">Source</dt><dd>{selectedItem.source}</dd></div>
                <div><dt className="eyebrow">Time (local + UTC offset)</dt><dd>{formatTimestampFull(selectedItem.time)}</dd></div>
                <div><dt className="eyebrow">Host / IP</dt><dd className="font-mono">{[selectedItem.host, selectedItem.ip].filter(Boolean).join(' · ') || '—'}</dd></div>
                {selectedItem.detail && (
                  <div><dt className="eyebrow">Detail</dt><dd className="break-words">{selectedItem.detail}</dd></div>
                )}
              </dl>
              <button type="button" onClick={() => openPage(selectedItem.link.page)} className="btn btn-primary text-xs">
                Open {selectedItem.link.page} <ExternalLink size={12} aria-hidden="true" />
              </button>
            </div>
          ) : (
            <div className="text-xs text-muted-foreground space-y-2">
              <p className="eyebrow">Event details</p>
              <p>Select an event with the arrow keys and press Enter (or click a row) to read its details here without leaving the timeline.</p>
            </div>
          )}
        </aside>
      </div>
    </div>
  )
}
