import { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Activity, RefreshCcw, Loader2 } from 'lucide-react'
import { syslogAPI } from '@/services/api'
import { cn } from '@/lib/utils'
import { useRovingList } from '@/hooks/useRovingList'
import { severityClass, normalizeSeverity } from '@/lib/design-tokens'
import { formatTimestampFull } from '@/lib/alertQuality'
import { ErrorState, Pager, StaleBanner } from '@/components/common/PageState'
import { staleDetail } from '@/lib/alertQuality'

const SEVERITY_LABELS: Record<number, string> = { 0: 'Emerg', 1: 'Alert', 2: 'Crit', 3: 'Error', 4: 'Warn', 5: 'Notice', 6: 'Info', 7: 'Debug' }

type SyslogEvent = {
  id: number
  timestamp?: string | null
  severity?: number | null
  hostname?: string | null
  app_name?: string | null
  message?: string | null
}

function syslogSeverity(severity?: number | null): string {
  if (severity === null || severity === undefined) return normalizeSeverity('unknown')
  const value = severity
  if (value <= 1) return normalizeSeverity('critical')
  if (value <= 3) return normalizeSeverity('high')
  if (value === 4) return normalizeSeverity('medium')
  if (value === 5) return normalizeSeverity('low')
  return normalizeSeverity('info')
}

function syslogSeverityLabel(severity?: number | null): string {
  if (severity === null || severity === undefined) return 'unknown'
  return SEVERITY_LABELS[severity] ?? String(severity)
}

const PAGE_SIZES = [100, 200, 500]
const SEVERITY_FILTERS = Object.entries(SEVERITY_LABELS).map(([value, label]) => ({ value: Number(value), label }))

export default function SyslogViewer() {
  const qc = useQueryClient()
  const [selectedId, setSelectedId] = useState<number | null>(null)
  const [page, setPage] = useState(0)
  const [pageSize, setPageSize] = useState(100)
  const [hostnameFilter, setHostnameFilter] = useState('')
  const [severityFilter, setSeverityFilter] = useState('')

  const { data: events = [], isLoading, isError, refetch, dataUpdatedAt } = useQuery<SyslogEvent[]>({
    queryKey: ['syslog-events', page, pageSize, hostnameFilter, severityFilter],
    queryFn: () => syslogAPI.getEvents({
      limit: pageSize,
      skip: page * pageSize,
      ...(hostnameFilter.trim() ? { hostname: hostnameFilter.trim() } : {}),
      ...(severityFilter !== '' ? { severity: Number(severityFilter) } : {}),
    }).then(r => (Array.isArray(r.data) ? r.data as SyslogEvent[] : [])),
    refetchInterval: 15000,
  })

  const { containerRef, getItemProps } = useRovingList<HTMLTableSectionElement>({
    count: events.length,
    onActivate: (index) => {
      const event = events[index]
      if (event) setSelectedId(current => current === event.id ? null : event.id)
    },
    onEscape: () => setSelectedId(null),
  })
  const selected = events.find(event => event.id === selectedId) ?? null
  const latestEvent = events.reduce<string | null>((latest, event) => {
    if (!event.timestamp) return latest
    if (!latest) return event.timestamp
    return new Date(event.timestamp).getTime() > new Date(latest).getTime() ? event.timestamp : latest
  }, null)

  return (
    <div className="space-y-6 animate-slide-in">
      <div className="flex justify-between items-end shrink-0">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2 text-foreground">
            <Activity className="text-purple-400" /> Syslog Events
          </h1>
          <p className="text-sm text-[hsl(var(--muted-foreground))] mt-0.5">
            Centralized network telemetry from devices that speak syslog (RFC 5424/3164).
            <span className="ml-2 text-[11px]">↑/↓ select a row · Enter reads the full message · Esc closes</span>
          </p>
        </div>
        <button
          onClick={() => qc.invalidateQueries({ queryKey: ['syslog-events'] })}
          disabled={isLoading}
          className="btn btn-ghost py-1.5 px-3 border border-[hsl(var(--border))]"
        >
          {isLoading ? <Loader2 size={14} className="animate-spin" /> : <RefreshCcw size={14} />}
          Refresh
        </button>
      </div>

      <div className="card p-4" role="search" aria-label="Filter syslog events">
        <div className="flex flex-wrap items-end gap-3">
          <label className="text-[10px] font-semibold uppercase tracking-widest text-[hsl(var(--muted-foreground))]">
            Severity
            <select
              data-testid="syslog-severity"
              aria-label="Filter syslog by severity"
              className="input mt-1 w-full min-w-40 normal-case tracking-normal font-normal text-xs"
              value={severityFilter}
              onChange={event => { setSeverityFilter(event.target.value); setPage(0) }}
            >
              <option value="">Any severity</option>
              {SEVERITY_FILTERS.map(option => (
                <option key={option.value} value={option.value}>{option.value} · {option.label}</option>
              ))}
            </select>
          </label>
          <label className="flex-1 min-w-54 text-[10px] font-semibold uppercase tracking-widest text-[hsl(var(--muted-foreground))]">
            Hostname
            <input
              data-testid="syslog-hostname"
              aria-label="Filter syslog by hostname"
              className="input mt-1 w-full normal-case tracking-normal font-normal text-xs"
              placeholder="Hostname contains… (server-side match)"
              value={hostnameFilter}
              onChange={event => { setHostnameFilter(event.target.value); setPage(0) }}
            />
          </label>
          <label className="text-[10px] font-semibold uppercase tracking-widest text-[hsl(var(--muted-foreground))]">
            Page size
            <select
              data-testid="syslog-page-size"
              aria-label="Rows per page"
              className="input mt-1 w-full min-w-28 normal-case tracking-normal font-normal text-xs"
              value={pageSize}
              onChange={event => { setPageSize(Number(event.target.value)); setPage(0) }}
            >
              {PAGE_SIZES.map(size => <option key={size} value={size}>{size} rows</option>)}
            </select>
          </label>
          {(severityFilter !== '' || hostnameFilter.trim()) && (
            <button
              type="button"
              className="btn btn-ghost py-1.5 px-3 text-xs border border-[hsl(var(--border))]"
              onClick={() => { setSeverityFilter(''); setHostnameFilter(''); setPage(0) }}
            >
              Clear filters
            </button>
          )}
        </div>
        <p className="mt-2 text-[11px] text-[hsl(var(--muted-foreground))]">
          Severity and hostname are filtered by the backend before paging; an empty result is not proof that no syslog was ever received.
        </p>
      </div>

      {isError && events.length > 0 && (
        <StaleBanner detail={staleDetail(dataUpdatedAt)} onRetry={() => refetch()} />
      )}
      {!isLoading && !isError && (
        <p data-testid="syslog-freshness" className="text-[11px] text-[hsl(var(--muted-foreground))]">
          {latestEvent
            ? `Latest event on this page: ${formatTimestampFull(latestEvent)}. The API returns paged rows without a total; this is not a completeness claim.`
            : 'No event timestamp available on this page.'}
        </p>
      )}

      {selected && (
        <div key="detail" data-testid="syslog-detail" className="card p-4 border-purple-500/30 bg-purple-500/5 space-y-2">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-bold uppercase tracking-widest text-purple-300">Selected syslog event</span>
            <span className={cn(severityClass(syslogSeverity(selected.severity)), 'px-2 py-0.5 rounded text-[9px] font-bold uppercase tracking-widest border')}>
              {syslogSeverityLabel(selected.severity)}
            </span>
          </div>
          <div className="text-xs font-mono text-[hsl(var(--muted-foreground))]">
            {formatTimestampFull(selected.timestamp)} · {selected.hostname || 'Not collected'} · {selected.app_name || 'Not collected'}
          </div>
          <p className="text-sm font-mono text-foreground break-words whitespace-pre-wrap">{selected.message || '—'}</p>
        </div>
      )}

      <div key="list" className="card overflow-hidden">
        {isLoading ? (
          <div className="py-16 flex flex-col items-center justify-center text-[hsl(var(--muted-foreground))] italic gap-4">
            <Loader2 size={32} className="animate-spin text-purple-400" />
            Loading syslog events...
          </div>
        ) : isError ? (
          <div className="p-6">
            <ErrorState message="Syslog events are unavailable. This is an error, not an empty syslog." onRetry={() => refetch()} />
          </div>
        ) : events.length === 0 ? (
          <div className="py-16 text-center text-[hsl(var(--muted-foreground))] italic border border-dashed border-[hsl(var(--border))] rounded-lg m-4 bg-[hsl(var(--secondary)/0.5)]">
            <Activity size={32} className="mx-auto mb-3 opacity-20 text-purple-400" />
            No syslog events received yet. Enable SYSLOG_ENABLED in the Brain and point the device at its syslog port.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm whitespace-nowrap" data-testid="syslog-table">
              <thead className="bg-[hsl(var(--secondary))] text-[hsl(var(--muted-foreground))] text-xs uppercase tracking-wider">
                <tr>
                  <th className="p-4 font-medium">Timestamp</th>
                  <th className="p-4 font-medium">Severity</th>
                  <th className="p-4 font-medium">Hostname</th>
                  <th className="p-4 font-medium">App</th>
                  <th className="p-4 font-medium w-full">Message</th>
                </tr>
              </thead>
              <tbody ref={containerRef} className="divide-y divide-[hsl(var(--border))]">
                {events.map((event, index) => (
                  <tr
                    key={event.id}
                    {...getItemProps(index)}
                    onClick={() => setSelectedId(current => current === event.id ? null : event.id)}
                    aria-selected={selectedId === event.id}
                    className={cn(
                      'hover:bg-[hsl(var(--secondary)/50)] transition-colors cursor-pointer',
                      selectedId === event.id && 'bg-[hsl(var(--primary)/0.08)]'
                    )}
                  >
                    <td className="p-4 text-xs text-[hsl(var(--muted-foreground))] font-mono" title={formatTimestampFull(event.timestamp)}>
                      {event.timestamp ? new Date(event.timestamp).toLocaleString() : 'Not collected'}
                    </td>
                    <td className="p-4">
                      <span className={cn(severityClass(syslogSeverity(event.severity)), 'px-2 py-0.5 rounded text-[9px] font-bold uppercase tracking-widest border')}>
                        {syslogSeverityLabel(event.severity)}
                      </span>
                    </td>
                    <td className="p-4 text-foreground font-medium">{event.hostname || '—'}</td>
                    <td className="p-4 text-[hsl(var(--muted-foreground))]">{event.app_name || '—'}</td>
                    <td className="p-4 text-[hsl(var(--muted-foreground))] text-xs font-mono max-w-xl truncate" title={event.message || ''}>
                      {event.message || '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {!isLoading && !isError && events.length > 0 && (
          <div className="border-t border-[hsl(var(--border))]">
            <Pager page={page} pageSize={pageSize} itemCount={events.length} onPage={setPage} testId="syslog-pager" />
          </div>
        )}
      </div>
    </div>
  )
}
