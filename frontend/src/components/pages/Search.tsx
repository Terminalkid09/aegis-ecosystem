import { Fragment, useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  SearchCode, Loader2, RefreshCcw, Filter, ChevronDown, ChevronRight,
  Database, Activity, X,
} from 'lucide-react'
import { siemAPI } from '@/services/api'
import { cn } from '@/lib/utils'
import { severityClass } from '@/lib/design-tokens'
import { useRovingList } from '@/hooks/useRovingList'
import { formatTimestampFull } from '@/lib/alertQuality'
import { ErrorState, EmptyState, StaleBanner } from '@/components/common/PageState'
import { staleDetail } from '@/lib/alertQuality'

interface CatalogField {
  field: string
  description: string
}

interface SearchSource {
  name: string
  source_type?: string
}

const CORE_FIELDS = [
  'severity', 'source', 'source_type', 'hostname', 'src_ip', 'dst_ip', 'user', 'process_name',
] as const

const FALLBACK_FIELDS: CatalogField[] = [
  { field: 'category', description: 'Log source category' },
  { field: 'dns_query', description: 'DNS query' },
  { field: 'domain', description: 'Application domain/host' },
  { field: 'dst_ip', description: 'Destination IP' },
  { field: 'dst_port', description: 'Destination port' },
  { field: 'event_id', description: 'Single event identifier (dedup)' },
  { field: 'file_name', description: 'File name' },
  { field: 'file_path', description: 'File path' },
  { field: 'hostname', description: 'Host that generated the event' },
  { field: 'http_method', description: 'HTTP method' },
  { field: 'http_status', description: 'HTTP status code' },
  { field: 'ip', description: 'Event IP address' },
  { field: 'message_id', description: 'EventID / message id' },
  { field: 'process_name', description: 'Process name' },
  { field: 'protocol', description: 'Normalized protocol (tcp/udp/icmp)' },
  { field: 'severity', description: 'INFO | LOW | MEDIUM | HIGH | CRITICAL' },
  { field: 'signature', description: 'IDS or provider signature' },
  { field: 'signature_id', description: 'Signature ID / EventID' },
  { field: 'source', description: 'Configured log source name' },
  { field: 'source_type', description: 'Parser family (windows_event, zeek, suricata, firewall…)' },
  { field: 'src_ip', description: 'Source IP' },
  { field: 'src_port', description: 'Source port' },
  { field: 'url', description: 'Requested URL' },
  { field: 'user', description: 'User involved' },
]

const FIELD_LABELS: Record<string, string> = {
  severity: 'Severity',
  source: 'Log source',
  source_type: 'Source type',
  hostname: 'Hostname',
  src_ip: 'Source IP',
  dst_ip: 'Destination IP',
  user: 'User',
  process_name: 'Process name',
  protocol: 'Protocol',
  src_port: 'Source port',
  dst_port: 'Destination port',
  http_method: 'HTTP method',
  http_status: 'HTTP status',
  url: 'URL',
  domain: 'Domain',
  dns_query: 'DNS query',
  ip: 'Event IP',
  file_name: 'File name',
  file_path: 'File path',
  signature: 'Signature',
  signature_id: 'Signature ID',
  category: 'Category',
  message_id: 'Message / Event ID',
  event_id: 'Event ID',
}

const FIELD_PLACEHOLDERS: Record<string, string> = {
  hostname: 'web-01 or web-* (exact value)',
  src_ip: '203.0.113.10',
  dst_ip: '198.51.100.20',
  user: 'alice or SERVICE$',
  process_name: 'powershell.exe',
  protocol: 'tcp, udp, icmp, rdp…',
  src_port: '51234',
  dst_port: '443',
  http_status: '200, 403, 500…',
  url: '/login?id=42',
  domain: 'portal.acme.local',
  dns_query: 'example.com',
  ip: '203.0.113.10',
  file_name: 'invoice.pdf',
  file_path: 'C:\\Users\\Public',
  signature: 'ET SCAN',
  signature_id: '4624',
  category: 'intrusion_attempt',
  message_id: '4624',
  event_id: 'kraken:rdp:…',
}

const SEVERITIES = ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
const HTTP_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']
const PROTOCOLS = ['tcp', 'udp', 'icmp', 'rdp', 'http', 'dns']
const PAGE_SIZES = [50, 100, 250]

interface EventRow {
  id: number
  time: string | null
  source: string | null
  source_type: string | null
  severity: string | null
  hostname: string | null
  user: string | null
  src_ip: string | null
  src_port: number | null
  dst_ip: string | null
  dst_port: number | null
  process_name: string | null
  message: string | null
  [key: string]: unknown
}

export default function Search() {
  const [text, setText] = useState('')
  const [hours, setHours] = useState<number>(24)
  const [filters, setFilters] = useState<Record<string, string>>({})
  const [order, setOrder] = useState<'desc' | 'asc'>('desc')
  const [page, setPage] = useState(0)
  const [pageSize, setPageSize] = useState(100)
  const [expanded, setExpanded] = useState<number | null>(null)
  const [showAllFields, setShowAllFields] = useState(true)

  // Filtri attivi (solo quelli valorizzati) — inviati al backend come allowlist.
  const activeFilters = useMemo(
    () => Object.fromEntries(
      Object.entries(filters).map(([k, v]) => [k, v.trim()]).filter(([, v]) => v !== '')
    ),
    [filters]
  )

  const { data, isFetching, isError, refetch, dataUpdatedAt } = useQuery({
    queryKey: ['siem-search', text, hours, activeFilters, order, page, pageSize],
    queryFn: () => siemAPI.search({
      text: text.trim() || undefined,
      hours,
      filters: activeFilters,
      limit: pageSize,
      offset: page * pageSize,
      order,
    }).then(r => r.data),
  })

  const { data: stats } = useQuery({
    queryKey: ['siem-search-stats', hours],
    queryFn: () => siemAPI.getEventStats(hours).then(r => r.data),
    staleTime: 30_000,
  })

  const { data: fieldCatalog } = useQuery({
    queryKey: ['siem-search-fields'],
    queryFn: () => siemAPI.getFields().then(r => r.data),
    staleTime: 10 * 60_000,
  })

  const { data: sources = [] } = useQuery<SearchSource[]>({
    queryKey: ['siem-search-sources'],
    queryFn: () => siemAPI.getSources().then(r => (Array.isArray(r.data?.items) ? r.data.items : [])),
    staleTime: 60_000,
  })

  const { data: catalog } = useQuery({
    queryKey: ['siem-search-catalog'],
    queryFn: () => siemAPI.getCatalog().then(r => r.data),
    staleTime: 5 * 60_000,
  })

  const items: EventRow[] = data?.items || []
  const totalRaw = data?.total
  const total: number | null = typeof totalRaw === 'number' && Number.isFinite(totalRaw) ? totalRaw : null
  const pages = total === null ? 1 : Math.max(1, Math.ceil(total / pageSize))

  const normalizedCatalog: CatalogField[] = useMemo(() => {
    const fromServer = Array.isArray(fieldCatalog?.fields) ? fieldCatalog.fields as CatalogField[] : []
    return fromServer.length ? fromServer : FALLBACK_FIELDS
  }, [fieldCatalog])

  const fields = useMemo(() => {
    const rank = (name: string) => {
      const index = CORE_FIELDS.indexOf(name as typeof CORE_FIELDS[number])
      return index === -1 ? CORE_FIELDS.length : index
    }
    return [...normalizedCatalog].sort((a, b) => {
      const diff = rank(a.field) - rank(b.field)
      return diff !== 0 ? diff : a.field.localeCompare(b.field)
    })
  }, [normalizedCatalog])

  const visibleFields = useMemo(() => {
    if (showAllFields) return fields
    const core = new Set<string>(CORE_FIELDS)
    return fields.filter(f => core.has(f.field))
  }, [fields, showAllFields])

  const sourceOptions = useMemo(() => {
    const names = new Set<string>()
    for (const source of sources) if (source?.name) names.add(source.name)
    const current = filters.source?.trim()
    if (current) names.add(current)
    return Array.from(names).sort((a, b) => a.localeCompare(b))
  }, [sources, filters.source])

  const sourceTypeOptions = useMemo(() => {
    const types = new Set<string>()
    for (const parser of (catalog?.parsers || [])) {
      if (parser?.source_type) types.add(String(parser.source_type))
    }
    for (const key of Object.keys(stats?.by_source_type || {})) types.add(key)
    const current = filters.source_type?.trim()
    if (current) types.add(current)
    return Array.from(types).sort((a, b) => a.localeCompare(b))
  }, [catalog, stats, filters.source_type])

  const { containerRef: resultsRef, getItemProps: resultItemProps } = useRovingList<HTMLTableSectionElement>({
    count: items.length,
    onActivate: (index) => {
      const event = items[index]
      if (event) setExpanded(current => current === event.id ? null : event.id)
    },
    onEscape: () => setExpanded(null),
  })

  function setFilter(field: string, value: string) {
    setFilters(prev => ({ ...prev, [field]: value }))
    setPage(0)
  }

  function removeFilter(field: string) {
    setFilters(prev => {
      const next = { ...prev }
      delete next[field]
      return next
    })
    setPage(0)
  }

  function reset() {
    setText('')
    setHours(24)
    setFilters({})
    setOrder('desc')
    setPage(0)
    setPageSize(100)
  }

  const descByField = useMemo(() => {
    const map: Record<string, string> = {}
    for (const field of fields) map[field.field] = field.description
    return map
  }, [fields])

  const activeEntries = Object.entries(activeFilters).map(([key, value]) => [key, String(value)] as const)
  const hasFilters = activeEntries.length > 0 || Boolean(text.trim()) || hours !== 24

  function fieldLabel(field: string) {
    return FIELD_LABELS[field] || field.replace(/_/g, ' ')
  }

  function renderFilterControl(field: string) {
    const value = filters[field] || ''
    const label = fieldLabel(field)
    const common = {
      'aria-label': `Filter by ${label}`,
      'data-testid': `search-filter-${field}`,
      className: 'input w-full text-xs normal-case tracking-normal font-normal',
    }
    if (field === 'severity') {
      return (
        <select {...common} value={value} onChange={e => setFilter(field, e.target.value)}>
          <option value="">Any severity</option>
          {SEVERITIES.map(option => <option key={option} value={option}>{option}</option>)}
        </select>
      )
    }
    if (field === 'http_method') {
      return (
        <select {...common} value={value} onChange={e => setFilter(field, e.target.value)}>
          <option value="">Any method</option>
          {HTTP_METHODS.map(option => <option key={option} value={option}>{option}</option>)}
        </select>
      )
    }
    if (field === 'source') {
      return (
        <select {...common} value={value} onChange={e => setFilter(field, e.target.value)}>
          <option value="">Any source</option>
          {sourceOptions.map(option => <option key={option} value={option}>{option}</option>)}
        </select>
      )
    }
    if (field === 'source_type') {
      return (
        <select {...common} value={value} onChange={e => setFilter(field, e.target.value)}>
          <option value="">Any source type</option>
          {sourceTypeOptions.map(option => <option key={option} value={option}>{option}</option>)}
        </select>
      )
    }
    if (field === 'protocol') {
      return (
        <>
          <input
            {...common}
            list="search-protocol-options"
            placeholder={FIELD_PLACEHOLDERS.protocol}
            value={value}
            onChange={e => setFilter(field, e.target.value)}
          />
          <datalist id="search-protocol-options">
            {PROTOCOLS.map(option => <option key={option} value={option} />)}
          </datalist>
        </>
      )
    }
    if (field === 'src_port' || field === 'dst_port' || field === 'http_status') {
      return (
        <input
          {...common}
          type="number"
          inputMode="numeric"
          min={0}
          max={field === 'http_status' ? 599 : 65535}
          placeholder={FIELD_PLACEHOLDERS[field]}
          value={value}
          onChange={e => setFilter(field, e.target.value)}
        />
      )
    }
    return (
      <input
        {...common}
        type="text"
        autoComplete="off"
        placeholder={FIELD_PLACEHOLDERS[field] || `Exact ${label.toLowerCase()}…`}
        value={value}
        onChange={e => setFilter(field, e.target.value)}
      />
    )
  }

  return (
    <div className="space-y-6 animate-slide-in">
      <div className="flex justify-between items-end shrink-0">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2 text-foreground">
            <SearchCode className="text-emerald-400" /> Log Search
          </h1>
          <p className="text-sm text-[hsl(var(--muted-foreground))] mt-0.5">
            Search across normalized events from every source. Filterable fields are
            validated server-side: no free-form query ever reaches the database.
          </p>
        </div>
        <button
          onClick={() => refetch()}
          disabled={isFetching}
          className="btn btn-ghost py-1.5 px-3 border border-[hsl(var(--border))]"
        >
          {isFetching ? <Loader2 size={14} className="animate-spin" /> : <RefreshCcw size={14} />}
          Refresh
        </button>
      </div>

      {/* Barra di ricerca */}
      <div className="card p-5 space-y-4">
        <div className="flex flex-col md:flex-row gap-3">
          <div className="relative flex-1">
            <SearchCode size={16} className="absolute left-3 top-1/2 -translate-y-1/2 text-[hsl(var(--muted-foreground))]" />
            <input
              data-testid="search-input"
              aria-label="Search events"
              className="input pl-9"
              placeholder="Free-text search over the message and indexed fields…"
              value={text}
              onChange={e => { setText(e.target.value); setPage(0) }}
              onKeyDown={e => { if (e.key === 'Enter') refetch() }}
            />
          </div>
          <select
            aria-label="Search time window"
            className="input md:w-40"
            value={hours}
            onChange={e => { setHours(Number(e.target.value)); setPage(0) }}
          >
            <option value={1}>Last hour</option>
            <option value={6}>Last 6 hours</option>
            <option value={24}>Last 24 hours</option>
            <option value={72}>Last 3 days</option>
            <option value={168}>Last 7 days</option>
            <option value={720}>Last 30 days</option>
          </select>
          <select
            aria-label="Sort order"
            className="input md:w-40"
            value={order}
            onChange={e => { setOrder(e.target.value as 'desc' | 'asc'); setPage(0) }}
          >
            <option value="desc">Newest first</option>
            <option value="asc">Oldest first</option>
          </select>
          <select
            aria-label="Results per page"
            className="input md:w-36"
            value={pageSize}
            onChange={e => { setPageSize(Number(e.target.value)); setPage(0) }}
          >
            {PAGE_SIZES.map(size => (
              <option key={size} value={size}>{size} per page</option>
            ))}
          </select>
        </div>

        {/* Filtri per campo: tutti i campi filtrabili del catalogo server */}
        <div>
          <div className="flex flex-wrap items-center gap-2 text-xs uppercase tracking-wider text-[hsl(var(--muted-foreground))] mb-2">
            <Filter size={12} /> Field filters
            <span className="normal-case tracking-normal opacity-80">
              {fields.length} filterable fields{activeEntries.length > 0 ? ` · ${activeEntries.length} active` : ''}
            </span>
            <button
              type="button"
              onClick={() => setShowAllFields(current => !current)}
              className="ml-auto flex items-center gap-1 text-emerald-400 hover:text-emerald-300 normal-case tracking-normal"
              aria-expanded={showAllFields}
            >
              {showAllFields ? `Show main ${CORE_FIELDS.length} fields` : `Show all ${fields.length} fields`}
            </button>
            {hasFilters && (
              <button type="button" onClick={reset} className="flex items-center gap-1 text-emerald-400 hover:text-emerald-300 normal-case tracking-normal">
                <X size={12} /> Clear all
              </button>
            )}
          </div>

          {activeEntries.length > 0 && (
            <div className="mb-3 flex flex-wrap items-center gap-1.5" aria-label="Active filters">
              {activeEntries.map(([field, value]) => (
                <button
                  key={field}
                  type="button"
                  onClick={() => removeFilter(field)}
                  className="flex items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-[11px] text-emerald-200 hover:bg-emerald-500/20"
                  aria-label={`Remove filter ${fieldLabel(field)}: ${value}`}
                >
                  <span className="opacity-75">{fieldLabel(field)}:</span>
                  <span className="font-mono">{value}</span>
                  <X size={11} aria-hidden="true" />
                </button>
              ))}
            </div>
          )}

          <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-4 gap-3">
            {visibleFields.map(({ field }) => (
              <label
                key={field}
                className="block text-[11px] font-medium text-[hsl(var(--muted-foreground))] space-y-1 min-w-0"
                title={descByField[field] || field}
              >
                <span className="block truncate">{fieldLabel(field)}</span>
                {renderFilterControl(field)}
              </label>
            ))}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-[hsl(var(--muted-foreground))]">
          <span><span className="text-foreground font-semibold">{total === null ? '—' : total.toLocaleString()}</span> events found{total === null ? ' (API total not returned — not zero)' : ''}</span>
          {stats && <>
            <span className="flex items-center gap-1"><Database size={12} /> {Object.keys(stats.by_source_type || {}).length} source types</span>
            <span className="flex items-center gap-1"><Activity size={12} /> {stats.events_per_second} eps ({hours}h)</span>
          </>}
          <span className="ml-auto text-[11px]">↑/↓ select an event · Enter expands JSON · Esc closes</span>
        </div>
      </div>

      {isError && items.length > 0 && (
        <StaleBanner detail={staleDetail(dataUpdatedAt)} onRetry={() => refetch()} />
      )}

      {/* Risultati */}
      <div className="card overflow-hidden">
        {isFetching && items.length === 0 ? (
          <div className="py-16 flex items-center justify-center gap-3 text-[hsl(var(--muted-foreground))]">
            <Loader2 size={24} className="animate-spin text-emerald-400" /> Searching…
          </div>
        ) : isError && items.length === 0 ? (
          <div className="p-6">
            <ErrorState message="Search backend unavailable. This is an error, not zero matching events." onRetry={() => refetch()} />
          </div>
        ) : items.length === 0 ? (
          <div className="m-4 border border-dashed border-[hsl(var(--border))] rounded-lg">
            {hasFilters || text.trim() ? (
              <EmptyState title="No events match the filters." hint="Widen the time window or clear a field filter." />
            ) : (
              <EmptyState title="No events in this time window." hint="Try a wider time window or a different search." />
            )}
          </div>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm" data-testid="search-results">
                <thead className="bg-[hsl(var(--secondary))] text-[hsl(var(--muted-foreground))] text-xs uppercase tracking-wider">
                  <tr>
                    <th className="p-3 font-medium w-8"></th>
                    <th className="p-3 font-medium">Timestamp</th>
                    <th className="p-3 font-medium">Severity</th>
                    <th className="p-3 font-medium">Source</th>
                    <th className="p-3 font-medium">Host / User</th>
                    <th className="p-3 font-medium">Network</th>
                    <th className="p-3 font-medium w-full">Message</th>
                  </tr>
                </thead>
                <tbody ref={resultsRef} className="divide-y divide-[hsl(var(--border))]">
                  {items.map((ev, index) => (
                    <Fragment key={ev.id}>
                      <tr
                        {...resultItemProps(index)}
                        onClick={() => setExpanded(expanded === ev.id ? null : ev.id)}
                        aria-selected={expanded === ev.id}
                        className={cn('hover:bg-[hsl(var(--secondary)/50)] transition-colors cursor-pointer', expanded === ev.id && 'bg-[hsl(var(--primary)/0.06)]')}
                      >
                        <td className="p-3 text-[hsl(var(--muted-foreground))]">
                          {expanded === ev.id ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                        </td>
                        <td className="p-3 text-xs text-[hsl(var(--muted-foreground))] font-mono whitespace-nowrap" title={formatTimestampFull(ev.time)}>
                          {ev.time ? new Date(ev.time).toLocaleString() : 'Not collected'}
                        </td>
                        <td className="p-3">
                          <span className={cn(severityClass(ev.severity || 'unknown'), 'px-2 py-0.5 rounded text-[9px] font-bold uppercase tracking-widest border')}>
                            {ev.severity || 'unknown'}
                          </span>
                        </td>
                        <td className="p-3 text-foreground text-xs font-mono whitespace-nowrap">{ev.source || '—'}</td>
                        <td className="p-3 text-xs text-[hsl(var(--muted-foreground))] whitespace-nowrap">
                          {ev.hostname || '—'}{ev.user ? ` · ${ev.user}` : ''}
                        </td>
                        <td className="p-3 text-xs font-mono text-[hsl(var(--muted-foreground))] whitespace-nowrap">
                          {ev.src_ip ? `${ev.src_ip}${ev.src_port ? ':' + ev.src_port : ''}` : '—'}
                          {ev.dst_ip ? <>&nbsp;→&nbsp;{ev.dst_ip}{ev.dst_port ? ':' + ev.dst_port : ''}</> : null}
                        </td>
                        <td className="p-3 text-xs text-[hsl(var(--muted-foreground))] max-w-2xl truncate" title={ev.message || ''}>
                          {ev.message || '—'}
                        </td>
                      </tr>
                      {expanded === ev.id && (
                        <tr className="bg-[hsl(var(--secondary)/40)]">
                          <td colSpan={7} className="p-4">
                            <pre className="bg-[hsl(var(--secondary))] p-3 rounded font-mono text-[11px] max-h-80 overflow-auto text-[hsl(var(--muted-foreground))]">
                              {JSON.stringify(ev, null, 2)}
                            </pre>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  ))}
                </tbody>
              </table>
            </div>

            {/* Paginazione */}
            <div className="flex items-center justify-between p-4 border-t border-[hsl(var(--border))] text-sm">
              <span className="text-[hsl(var(--muted-foreground))]">
                {total === null
                  ? `Page ${page + 1} · ${items.length} events on this page (API total not returned)`
                  : `${page * pageSize + 1}–${Math.min((page + 1) * pageSize, total)} of ${total.toLocaleString()}`}
              </span>
              <div className="flex items-center gap-2">
                <button
                  className="btn btn-ghost py-1.5 px-3 text-xs border border-[hsl(var(--border))] disabled:opacity-40"
                  disabled={page === 0}
                  onClick={() => setPage(p => Math.max(0, p - 1))}
                >
                  Previous
                </button>
                <span className="text-xs text-[hsl(var(--muted-foreground))]">{page + 1} / {pages}</span>
                <button
                  className="btn btn-ghost py-1.5 px-3 text-xs border border-[hsl(var(--border))] disabled:opacity-40"
                  disabled={total === null || page + 1 >= pages}
                  onClick={() => setPage(p => p + 1)}
                >
                  Next
                </button>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  )
}
