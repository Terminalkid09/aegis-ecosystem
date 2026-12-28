import { useMemo, useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { Download, FileText, Loader2, RefreshCcw, ShieldCheck } from 'lucide-react'
import {
  ocsfAPI,
  type OcsfEvent, type OcsfSchema,
} from '@/services/api'
import { asArray, cn, timeAgo } from '@/lib/utils'
import { severityClass } from '@/lib/design-tokens'
import { useRovingList } from '@/hooks/useRovingList'

function errorDetail(error: unknown): string {
  const detail = (error as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail)) {
    return detail
      .map(item => (item as { msg?: string })?.msg || String(item))
      .join(', ')
  }
  return error instanceof Error ? error.message : 'Request failed.'
}

const PREVIEW_LIMIT = 250

export default function OcsfExport() {
  const [severity, setSeverity] = useState('')
  const [unresolvedOnly, setUnresolvedOnly] = useState(false)
  const [limit, setLimit] = useState(100)
  const [selectedIndex, setSelectedIndex] = useState<number | null>(null)
  const [msg, setMsg] = useState('')
  const [error, setError] = useState('')

  const limitValid = Number.isInteger(limit) && limit >= 1 && limit <= 1000

  const queryParams = useMemo(() => {
    const params: { limit?: number; severity?: string; unresolved_only?: boolean } = {}
    if (limitValid) params.limit = limit
    if (severity) params.severity = severity
    if (unresolvedOnly) params.unresolved_only = true
    return params
  }, [limit, limitValid, severity, unresolvedOnly])

  const schemaQuery = useQuery({
    queryKey: ['ocsf-schema'],
    queryFn: () => ocsfAPI.schema().then(r => r.data),
    refetchInterval: 300000,
  })
  const alertsQuery = useQuery({
    queryKey: ['ocsf-alerts', severity, unresolvedOnly, limit],
    queryFn: () => ocsfAPI.alerts(queryParams).then(r => r.data),
    enabled: limitValid,
    refetchInterval: 60000,
  })

  const schema: OcsfSchema | undefined = schemaQuery.data
  const events = asArray<OcsfEvent>(alertsQuery.data?.events)
  const previewEvents = events.slice(0, PREVIEW_LIMIT)
  const selectedEvent = selectedIndex != null ? previewEvents[selectedIndex] ?? null : null

  const download = useMutation({
    mutationFn: () => {
      if (!limitValid) throw new Error('Limit must be between 1 and 1000.')
      return ocsfAPI.downloadAlerts(queryParams)
    },
    onMutate: () => { setError(''); setMsg('') },
    onSuccess: (res) => {
      const blob = res.data instanceof Blob
        ? res.data
        : new Blob(
          [typeof res.data === 'string' ? res.data : JSON.stringify(res.data ?? '')],
          { type: 'application/x-ndjson' },
        )
      const url = URL.createObjectURL(blob)
      const anchor = document.createElement('a')
      anchor.href = url
      anchor.download = 'aegis-alerts.ocsf.ndjson'
      document.body.appendChild(anchor)
      anchor.click()
      anchor.remove()
      window.setTimeout(() => URL.revokeObjectURL(url), 1000)
      setMsg(`Downloaded ${events.length} OCSF events as NDJSON.`)
    },
    onError: (err: unknown) => setError(errorDetail(err)),
  })

  const { containerRef, getItemProps } = useRovingList<HTMLTableSectionElement>({
    count: previewEvents.length,
    onActivate: index => setSelectedIndex(current => current === index ? null : index),
    onEscape: () => setSelectedIndex(null),
  })

  function refresh() {
    schemaQuery.refetch()
    if (limitValid) alertsQuery.refetch()
  }

  const refreshing = schemaQuery.isFetching || alertsQuery.isFetching
  const product = schema?.product
  const productLabel = [product?.vendor_name, product?.name, product?.version].filter(Boolean).join(' · ')

  return (
    <div data-testid="ocsf-page" className="space-y-6 animate-slide-in">
      <div className="flex flex-col md:flex-row justify-between items-start md:items-end gap-4">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2 text-foreground">
            <FileText className="text-cyan-400" /> OCSF Export
          </h1>
          <p className="text-sm text-[hsl(var(--muted-foreground))] mt-0.5">
            Export Aegis alerts as OCSF Detection Findings (JSON preview or NDJSON download) for external SIEMs.
          </p>
        </div>
        <button
          type="button"
          onClick={refresh}
          disabled={refreshing}
          className="btn btn-ghost py-1.5 px-3 border border-[hsl(var(--border))]"
        >
          <RefreshCcw size={14} className={refreshing ? 'animate-spin' : undefined} /> Refresh
        </button>
      </div>

      {msg && (
        <div role="status" className="rounded-lg border border-emerald-500/25 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-200">
          {msg}
        </div>
      )}
      {error && (
        <div role="alert" className="rounded-lg border border-red-500/25 bg-red-500/10 px-4 py-3 text-sm text-red-300">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <div className="card p-5 space-y-4" data-testid="ocsf-schema">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-sm font-bold text-foreground flex items-center gap-2">
              <ShieldCheck size={15} className="text-cyan-400" /> Schema mapping
            </h2>
            <span className="text-[10px] font-mono text-cyan-400">
              {schema?.ocsf_version ? `OCSF ${schema.ocsf_version}` : '—'}
            </span>
          </div>
          {schemaQuery.isLoading ? (
            <p className="text-sm text-[hsl(var(--muted-foreground))] italic">Loading schema…</p>
          ) : schemaQuery.isError ? (
            <p role="alert" className="text-sm text-red-300">{errorDetail(schemaQuery.error)}</p>
          ) : (
            <>
              <p className="text-xs text-slate-300">
                Product: <span className="text-foreground">{productLabel || 'Aegis'}</span>
              </p>
              <div className="space-y-2">
                {(schema?.mappings ?? []).map((mapping, index) => (
                  <div key={`${mapping.target_class_uid}-${index}`} className="rounded-lg border border-[hsl(var(--border))] bg-[hsl(var(--secondary))] p-3 space-y-1">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-foreground">
                        {mapping.target_class_name}{' '}
                        <span className="font-mono text-cyan-400">({mapping.target_class_uid})</span>
                      </span>
                      <span className="text-[10px] uppercase tracking-widest text-[hsl(var(--muted-foreground))]">
                        {mapping.source}
                      </span>
                    </div>
                    <p className="text-[11px] text-[hsl(var(--muted-foreground))]">{mapping.target_category}</p>
                    <p className="text-[11px] font-mono text-slate-300 break-words">
                      {(mapping.fields ?? []).join(' · ')}
                    </p>
                  </div>
                ))}
              </div>
              {(schema?.endpoints && Object.keys(schema.endpoints).length > 0) && (
                <div className="space-y-1">
                  <p className="text-[10px] font-semibold uppercase tracking-widest text-[hsl(var(--muted-foreground))]">Endpoints</p>
                  {Object.entries(schema.endpoints).map(([name, path]) => (
                    <p key={name} className="text-[11px] font-mono text-slate-300 break-all">
                      <span className="text-cyan-400">{name}:</span> {path}
                    </p>
                  ))}
                </div>
              )}
              {schema?.notes && (
                <p className="text-[11px] text-[hsl(var(--muted-foreground))]">{schema.notes}</p>
              )}
            </>
          )}
        </div>

        <div className="xl:col-span-2 card p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-bold text-foreground flex items-center gap-2">
              <FileText size={15} className="text-cyan-400" /> Export controls
            </h2>
            <span className="text-[10px] uppercase tracking-widest text-[hsl(var(--muted-foreground))]">
              Detection Finding · class 2004
            </span>
          </div>
          <div className="grid sm:grid-cols-3 gap-3">
            <label className="block text-xs font-semibold uppercase tracking-widest text-[hsl(var(--muted-foreground))]">
              Severity
              <select
                data-testid="ocsf-severity"
                className="input mt-1 w-full normal-case tracking-normal font-normal"
                value={severity}
                onChange={event => { setSeverity(event.target.value); setSelectedIndex(null) }}
              >
                <option value="">All severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="info">Info</option>
              </select>
            </label>
            <label className="block text-xs font-semibold uppercase tracking-widest text-[hsl(var(--muted-foreground))]">
              Limit (1–1000)
              <input
                data-testid="ocsf-limit"
                className={cn('input mt-1 w-full normal-case tracking-normal font-normal', !limitValid && 'border-red-500/60')}
                type="number"
                min={1}
                max={1000}
                value={limit}
                onChange={event => { setLimit(Number(event.target.value)); setSelectedIndex(null) }}
              />
            </label>
            <label className="flex items-center gap-2 self-end pb-2 text-xs text-slate-300">
              <input
                data-testid="ocsf-unresolved"
                type="checkbox"
                checked={unresolvedOnly}
                onChange={event => { setUnresolvedOnly(event.target.checked); setSelectedIndex(null) }}
              />
              Unresolved alerts only
            </label>
          </div>
          {!limitValid && (
            <p role="alert" className="text-xs text-red-300">Limit must be an integer between 1 and 1000.</p>
          )}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <p className="text-[11px] text-[hsl(var(--muted-foreground))] max-w-xl">
              The JSON preview loads at most 1000 events. The NDJSON download uses the same filters and one OCSF
              event per line. Unmapped Aegis fields stay under <code className="font-mono">unmapped.aegis</code>.
            </p>
            <button
              type="button"
              data-testid="ocsf-download"
              className="btn btn-primary py-1.5 px-3 text-xs"
              disabled={!limitValid || download.isPending}
              onClick={() => download.mutate()}
            >
              {download.isPending ? <Loader2 className="animate-spin" size={13} /> : <Download size={13} />}
              Download NDJSON
            </button>
          </div>
          {alertsQuery.isError ? (
            <p role="alert" className="text-sm text-red-300">{errorDetail(alertsQuery.error)}</p>
          ) : (
            <p className="text-xs text-[hsl(var(--muted-foreground))]">
              {alertsQuery.isLoading
                ? 'Loading events…'
                : `Preview: ${events.length} ${events.length === 1 ? 'event' : 'events'} from /api/v1/ocsf/alerts.`}
            </p>
          )}
        </div>
      </div>

      {selectedEvent && (
        <div key={selectedIndex ?? 'detail'} data-testid="ocsf-event-detail" className="card p-4 border-cyan-500/30 bg-cyan-500/5 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-bold uppercase tracking-widest text-cyan-300">Selected OCSF event</span>
            <span className="text-[11px] font-mono text-[hsl(var(--muted-foreground))]">
              {selectedEvent.finding_info?.uid ? `alert #${selectedEvent.finding_info.uid}` : '—'}
            </span>
          </div>
          <pre className="max-h-80 overflow-auto rounded bg-[hsl(var(--secondary))] p-3 text-[11px] font-mono text-slate-200 whitespace-pre-wrap break-words">
            {JSON.stringify(selectedEvent, null, 2)}
          </pre>
        </div>
      )}

      <div className="card overflow-hidden">
        <div className="px-4 py-3 border-b border-[hsl(var(--border))] flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-bold text-foreground flex items-center gap-2">
            <FileText size={15} className="text-cyan-400" /> Event preview
            <span className="text-xs font-normal text-[hsl(var(--muted-foreground))]">({previewEvents.length})</span>
          </h2>
          <span className="text-[10px] text-[hsl(var(--muted-foreground))]">
            {events.length > PREVIEW_LIMIT
              ? `showing first ${PREVIEW_LIMIT} of ${events.length} · download NDJSON for all`
              : '↑/↓ select · Enter reads · Esc closes'}
          </span>
        </div>
        {alertsQuery.isLoading ? (
          <p className="p-8 text-center text-sm text-[hsl(var(--muted-foreground))] italic">Loading OCSF events…</p>
        ) : alertsQuery.isError ? (
          <p role="alert" className="p-6 text-sm text-red-300">{errorDetail(alertsQuery.error)}</p>
        ) : !limitValid ? (
          <p className="p-8 text-center text-sm text-[hsl(var(--muted-foreground))] italic">Fix the limit to load events.</p>
        ) : previewEvents.length === 0 ? (
          <p className="p-8 text-center text-sm text-[hsl(var(--muted-foreground))] italic">No alerts match these filters.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs" data-testid="ocsf-events">
              <thead className="bg-[hsl(var(--secondary))] text-[hsl(var(--muted-foreground))] uppercase tracking-widest text-[10px]">
                <tr>
                  <th className="text-left px-4 py-2 font-bold">Time</th>
                  <th className="text-left px-4 py-2 font-bold">Class</th>
                  <th className="text-left px-4 py-2 font-bold">Severity</th>
                  <th className="text-left px-4 py-2 font-bold">Finding</th>
                  <th className="text-left px-4 py-2 font-bold">Status</th>
                  <th className="text-left px-4 py-2 font-bold">Device</th>
                </tr>
              </thead>
              <tbody ref={containerRef}>
                {previewEvents.map((event, index) => (
                  <tr
                    key={`${event.finding_info?.uid || 'event'}-${index}`}
                    {...getItemProps(index)}
                    onClick={() => setSelectedIndex(current => current === index ? null : index)}
                    aria-selected={selectedIndex === index}
                    className={cn(
                      'border-t border-[hsl(var(--border))] cursor-pointer hover:bg-[hsl(var(--secondary)/0.4)]',
                      selectedIndex === index && 'bg-[hsl(var(--primary)/0.08)]',
                    )}
                  >
                    <td className="px-4 py-2.5 font-mono text-[hsl(var(--muted-foreground))] whitespace-nowrap">
                      {event.time_dt ? timeAgo(event.time_dt) : '—'}
                    </td>
                    <td className="px-4 py-2.5 text-slate-300 whitespace-nowrap">
                      <span className="font-mono text-cyan-400">{event.class_uid ?? '—'}</span>{' '}
                      {event.class_name || '—'}
                    </td>
                    <td className="px-4 py-2.5 whitespace-nowrap">
                      <span className={cn(severityClass(event.severity || 'info'), 'text-[9px] font-bold uppercase tracking-widest px-1.5 py-0.5 rounded border')}>
                        {event.severity || '—'}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 text-slate-200 max-w-[360px] truncate" title={event.finding_info?.title || ''}>
                      {event.finding_info?.title || '—'}
                    </td>
                    <td className="px-4 py-2.5 text-slate-400 whitespace-nowrap">{event.status || '—'}</td>
                    <td className="px-4 py-2.5 font-mono text-slate-300 whitespace-nowrap">
                      {event.unmapped?.aegis?.hostname || event.unmapped?.aegis?.agent_id || '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  )
}
