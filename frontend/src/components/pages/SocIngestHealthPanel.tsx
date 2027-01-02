import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { AlertTriangle, Camera, CheckCircle2, Loader2, Settings2, Trash2 } from 'lucide-react'
import { socAPI, type SocIngestHealthItem } from '@/services/api'
import { cn } from '@/lib/utils'
import { apiErrorMessage } from '@/lib/apiError'
import { formatTimestampFull } from '@/lib/alertQuality'
import { useRovingList } from '@/hooks/useRovingList'
import { EmptyState, ErrorState, LoadingState } from '@/components/common/PageState'
import { PermissionGate } from '@/components/common/PermissionGate'

const STATE_STYLE: Record<string, { label: string; className: string }> = {
  healthy: { label: 'healthy', className: 'badge-ok' },
  stale: { label: 'stale', className: 'severity-badge-medium' },
  degraded: { label: 'degraded', className: 'badge-critical' },
  no_data: { label: 'no data', className: 'severity-badge-medium' },
  disabled: { label: 'disabled', className: 'severity-badge-low' },
}

const SLO_STYLE: Record<string, { label: string; className: string }> = {
  not_configured: { label: 'not configured', className: 'severity-badge-low' },
  disabled: { label: 'disabled', className: 'severity-badge-low' },
  ok: { label: 'ok', className: 'badge-ok' },
  breach: { label: 'breach', className: 'badge-critical' },
}

function stateStyle(state: string) {
  return STATE_STYLE[state] ?? { label: state || 'unknown', className: 'severity-badge-low' }
}

function sloStyle(status?: string) {
  return SLO_STYLE[status || 'not_configured'] ?? { label: status || 'unknown', className: 'severity-badge-low' }
}

function fmtLag(value?: number | null) {
  if (value === null || value === undefined) return '—'
  if (value < 60) return `${value}s`
  if (value < 3600) return `${Math.floor(value / 60)}m ${value % 60}s`
  if (value < 86400) return `${Math.floor(value / 3600)}h ${Math.floor((value % 3600) / 60)}m`
  return `${Math.floor(value / 86400)}d ${Math.floor((value % 86400) / 3600)}h`
}

type SloForm = {
  enabled: boolean
  stale_after_seconds: string
  min_recent_events: string
  max_invalid_ratio: string
}

function formFromItem(item: SocIngestHealthItem): SloForm {
  return {
    enabled: item.slo?.enabled ?? true,
    stale_after_seconds: item.slo?.stale_after_seconds != null ? String(item.slo.stale_after_seconds) : '',
    min_recent_events: item.slo?.min_recent_events != null ? String(item.slo.min_recent_events) : '0',
    max_invalid_ratio: item.slo?.max_invalid_ratio != null ? String(item.slo.max_invalid_ratio) : '',
  }
}

export function SocIngestHealthPanel() {
  const qc = useQueryClient()
  const [selectedName, setSelectedName] = useState<string | null>(null)
  const [sloForm, setSloForm] = useState<SloForm>({
    enabled: true,
    stale_after_seconds: '',
    min_recent_events: '0',
    max_invalid_ratio: '',
  })
  const [sloError, setSloError] = useState<string | null>(null)
  const [snapshotMessage, setSnapshotMessage] = useState<string | null>(null)

  const healthQuery = useQuery({
    queryKey: ['soc-ingest-health'],
    queryFn: () => socAPI.ingestHealth().then(r => r.data),
    refetchInterval: 30000,
  })
  const historyQuery = useQuery({
    queryKey: ['soc-ingest-health-history'],
    queryFn: () => socAPI.ingestHealthHistory({ hours: 24, limit: 50 }).then(r => r.data),
  })

  const health = healthQuery.data
  const items = useMemo(() => health?.items ?? [], [health])
  const selected = items.find(item => item.name === selectedName) ?? null

  const invalidate = () => {
    qc.invalidateQueries({ queryKey: ['soc-ingest-health'] })
    qc.invalidateQueries({ queryKey: ['soc-ingest-health-history'] })
    qc.invalidateQueries({ queryKey: ['soc-ingest-slo'] })
  }

  const putSlo = useMutation({
    mutationFn: ({ sourceName, payload }: { sourceName: string; payload: Parameters<typeof socAPI.putIngestSlo>[1] }) =>
      socAPI.putIngestSlo(sourceName, payload).then(r => r.data),
    onSuccess: () => {
      setSloError(null)
      invalidate()
    },
    onError: (error: unknown) => setSloError(apiErrorMessage(error) || 'SLO update failed'),
  })

  const deleteSlo = useMutation({
    mutationFn: (sourceName: string) => socAPI.deleteIngestSlo(sourceName),
    onSuccess: () => {
      setSloError(null)
      invalidate()
    },
    onError: (error: unknown) => setSloError(apiErrorMessage(error) || 'SLO removal failed'),
  })

  const snapshot = useMutation({
    mutationFn: () => socAPI.captureIngestSnapshot().then(r => r.data),
    onSuccess: (result: any) => {
      setSnapshotMessage(
        `Snapshot captured at ${formatTimestampFull(result?.captured_at)} · ${Number(result?.snapshot_count ?? 0).toLocaleString()} source row(s) · overall ${String(result?.overall ?? 'unknown')}`,
      )
      invalidate()
    },
    onError: (error: unknown) => setSnapshotMessage(apiErrorMessage(error) || 'Snapshot capture failed'),
  })

  const { containerRef, getItemProps } = useRovingList<HTMLTableSectionElement>({
    count: items.length,
    onActivate: (index) => {
      const item = items[index]
      if (!item) return
      setSelectedName(current => current === item.name ? null : item.name)
      setSloForm(formFromItem(item))
      setSloError(null)
    },
    onEscape: () => setSelectedName(null),
  })

  const selectItem = (item: SocIngestHealthItem) => {
    setSelectedName(item.name)
    setSloForm(formFromItem(item))
    setSloError(null)
  }

  const submitSlo = () => {
    if (!selected) return
    setSloError(null)
    const staleRaw = sloForm.stale_after_seconds.trim()
    const minRaw = sloForm.min_recent_events.trim()
    const ratioRaw = sloForm.max_invalid_ratio.trim()
    const stale = staleRaw === '' ? undefined : Number(staleRaw)
    const min = minRaw === '' ? 0 : Number(minRaw)
    const ratio = ratioRaw === '' ? null : Number(ratioRaw)
    if (stale !== undefined && (!Number.isFinite(stale) || stale < 60 || stale > 604800)) {
      setSloError('stale_after_seconds must be an integer between 60 and 604800 (or left empty).')
      return
    }
    if (!Number.isFinite(min) || min < 0 || min > 1000000) {
      setSloError('min_recent_events must be an integer between 0 and 1000000.')
      return
    }
    if (ratio !== null && (!Number.isFinite(ratio) || ratio < 0 || ratio > 1)) {
      setSloError('max_invalid_ratio must be between 0 and 1 (or left empty).')
      return
    }
    putSlo.mutate({
      sourceName: selected.name,
      payload: {
        enabled: sloForm.enabled,
        ...(stale !== undefined ? { stale_after_seconds: stale } : {}),
        min_recent_events: min,
        ...(ratio !== null ? { max_invalid_ratio: ratio } : {}),
      },
    })
  }

  const summary = health?.summary
  const historyItems = historyQuery.data?.items ?? []
  const droppedSemantics = health?.dropped_semantics || 'rejected_invalid_lines_not_stored'

  return (
    <section className="card p-5 space-y-4" aria-labelledby="ingest-health-heading" data-testid="ingest-health-panel">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 id="ingest-health-heading" className="font-semibold text-foreground flex items-center gap-2">
            <CheckCircle2 size={16} className="text-emerald-400" /> Ingest health &amp; SLO
          </h2>
          <p className="text-xs text-[hsl(var(--muted-foreground))] mt-1">
            Per-source freshness, lag, rejected invalid lines and SLO compliance.
            {' '}Dropped counts are rejected invalid lines that were not stored.
          </p>
        </div>
        <PermissionGate perms={['triage']} mode="disable">
          <button
            type="button"
            className="btn btn-primary py-1.5 px-3 text-xs"
            onClick={() => snapshot.mutate()}
            disabled={snapshot.isPending}
          >
            {snapshot.isPending ? <Loader2 size={14} className="animate-spin" /> : <Camera size={14} />}
            Capture snapshot
          </button>
        </PermissionGate>
      </div>

      {healthQuery.isLoading ? (
        <LoadingState label="Loading ingest health…" />
      ) : healthQuery.isError ? (
        <ErrorState
          message={`Ingest health unavailable: ${apiErrorMessage(healthQuery.error) || 'the endpoint did not respond'}`}
          onRetry={() => healthQuery.refetch()}
        />
      ) : items.length === 0 ? (
        <EmptyState
          title="No registered log sources"
          hint="Register a source above to track its freshness, dropped lines and SLO compliance."
        />
      ) : (
        <>
          <div className="flex flex-wrap items-center gap-2 text-[11px] text-[hsl(var(--muted-foreground))]">
            <span className="badge severity-badge-low font-mono" title="Overall ingest state reported by the API">
              overall: {health?.overall ?? 'unknown'}
            </span>
            {summary && (
              <>
                <span>registered: <strong className="text-foreground">{summary.registered ?? 0}</strong></span>
                <span>enabled: <strong className="text-foreground">{summary.enabled ?? 0}</strong></span>
                <span>unregistered recent: <strong className="text-foreground">{summary.unregistered_recent ?? 0}</strong></span>
                <span>
                  stale after: <strong className="text-foreground">{fmtLag(health?.stale_after_seconds)}</strong>
                  {' '}· lookback: <strong className="text-foreground">{fmtLag(health?.lookback_seconds)}</strong>
                </span>
              </>
            )}
            {health?.generated_at && <span className="ml-auto font-mono">generated {formatTimestampFull(health.generated_at)}</span>}
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs" aria-label="Ingest health per log source">
              <thead>
                <tr className="border-b border-[hsl(var(--border))] text-[10px] uppercase tracking-wider text-[hsl(var(--muted-foreground))]">
                  <th className="p-3 font-medium">Source</th>
                  <th className="p-3 font-medium">State</th>
                  <th className="p-3 font-medium">Last event / lag</th>
                  <th className="p-3 font-medium">Recent events</th>
                  <th className="p-3 font-medium">Events dropped</th>
                  <th className="p-3 font-medium">SLO</th>
                  <th className="p-3 font-medium">Actions</th>
                </tr>
              </thead>
              <tbody ref={containerRef} className="divide-y divide-[hsl(var(--border))]">
                {items.map((item, index) => {
                  const state = stateStyle(item.state)
                  const slo = sloStyle(item.slo_status)
                  const isSelected = selectedName === item.name
                  return (
                    <tr
                      key={item.name}
                      {...getItemProps(index)}
                      aria-selected={isSelected}
                      onClick={() => selectItem(item)}
                      className={cn(
                        'hover:bg-[hsl(var(--secondary)/50)] transition-colors cursor-pointer align-top',
                        isSelected && 'bg-[hsl(var(--primary)/0.08)]',
                      )}
                    >
                      <td className="p-3">
                        <div className="font-medium text-foreground">{item.name}</div>
                        <div className="text-[10px] text-[hsl(var(--muted-foreground))]">
                          {item.source_type} · parser {item.parser} · {item.enabled ? 'enabled' : 'disabled'}
                        </div>
                      </td>
                      <td className="p-3">
                        <span
                          className={cn('badge', state.className)}
                          title={item.last_error ? `Last error: ${item.last_error}` : undefined}
                          data-testid={`ingest-state-${item.name}`}
                        >
                          {state.label}
                        </span>
                      </td>
                      <td className="p-3 font-mono text-[11px] text-[hsl(var(--muted-foreground))]">
                        <div>{item.last_event_at ? formatTimestampFull(item.last_event_at) : 'No event timestamp'}</div>
                        <div>lag {fmtLag(item.lag_seconds ?? item.age_seconds)}</div>
                      </td>
                      <td className="p-3 font-mono text-foreground">
                        {Number(item.recent_events ?? 0).toLocaleString()}
                        <div className="text-[10px] text-[hsl(var(--muted-foreground))]">
                          total {Number(item.events_total ?? 0).toLocaleString()}
                        </div>
                      </td>
                      <td className="p-3 font-mono text-foreground">
                        {Number(item.events_dropped ?? item.events_invalid ?? 0).toLocaleString()}
                        <div className="text-[10px] text-[hsl(var(--muted-foreground))]">
                          rejected invalid lines, not stored
                        </div>
                      </td>
                      <td className="p-3">
                        <span className={cn('badge', slo.className)} data-testid={`ingest-slo-${item.name}`}>
                          {slo.label}
                        </span>
                        {(item.slo_breaches?.length ?? 0) > 0 && (
                          <div className="mt-1 text-[10px] text-red-400 font-mono">
                            breaches: {item.slo_breaches!.join(', ')}
                          </div>
                        )}
                      </td>
                      <td className="p-3">
                        <button
                          type="button"
                          className="btn btn-ghost py-1 px-2 text-[11px]"
                          onClick={(event) => {
                            event.stopPropagation()
                            selectItem(item)
                          }}
                        >
                          <Settings2 size={12} /> Configure
                        </button>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>

          <p className="text-[11px] text-[hsl(var(--muted-foreground))]">
            <code className="font-mono">{droppedSemantics}</code>: events_dropped counts rejected invalid lines; they are not stored.
          </p>
        </>
      )}

      {selected && (
        <div className="rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--background))] p-4 space-y-3" data-testid="ingest-slo-editor">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-foreground">SLO for {selected.name}</h3>
            <span className="text-[11px] text-[hsl(var(--muted-foreground))]">
              Current SLO status: {sloStyle(selected.slo_status).label}
            </span>
          </div>
          {sloError && (
            <div role="alert" className="text-xs text-red-400">{sloError}</div>
          )}
          <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
            <label className="flex items-center gap-2 text-foreground">
              <input
                type="checkbox"
                checked={sloForm.enabled}
                onChange={event => setSloForm(form => ({ ...form, enabled: event.target.checked }))}
                aria-label={`Enable SLO for ${selected.name}`}
              />
              SLO enabled
            </label>
            <label className="flex flex-col gap-1 text-[hsl(var(--muted-foreground))]">
              Stale after (seconds)
              <input
                className="input"
                type="number"
                min={60}
                max={604800}
                placeholder="API default"
                aria-label={`Stale after seconds for ${selected.name}`}
                value={sloForm.stale_after_seconds}
                onChange={event => setSloForm(form => ({ ...form, stale_after_seconds: event.target.value }))}
              />
            </label>
            <label className="flex flex-col gap-1 text-[hsl(var(--muted-foreground))]">
              Min recent events
              <input
                className="input"
                type="number"
                min={0}
                max={1000000}
                aria-label={`Minimum recent events for ${selected.name}`}
                value={sloForm.min_recent_events}
                onChange={event => setSloForm(form => ({ ...form, min_recent_events: event.target.value }))}
              />
            </label>
            <label className="flex flex-col gap-1 text-[hsl(var(--muted-foreground))]">
              Max invalid ratio (0–1)
              <input
                className="input"
                type="number"
                min={0}
                max={1}
                step={0.01}
                placeholder="No limit"
                aria-label={`Maximum invalid ratio for ${selected.name}`}
                value={sloForm.max_invalid_ratio}
                onChange={event => setSloForm(form => ({ ...form, max_invalid_ratio: event.target.value }))}
              />
            </label>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <PermissionGate perms={['triage']} mode="disable">
              <button
                type="button"
                className="btn btn-primary py-1.5 px-3 text-xs"
                onClick={submitSlo}
                disabled={putSlo.isPending}
              >
                {putSlo.isPending ? <Loader2 size={14} className="animate-spin" /> : <CheckCircle2 size={14} />}
                Save SLO
              </button>
            </PermissionGate>
            {selected.slo && (
              <PermissionGate perms={['triage']} mode="disable">
                <button
                  type="button"
                  className="btn btn-danger py-1.5 px-3 text-xs"
                  onClick={() => deleteSlo.mutate(selected.name)}
                  disabled={deleteSlo.isPending}
                >
                  {deleteSlo.isPending ? <Loader2 size={14} className="animate-spin" /> : <Trash2 size={14} />}
                  Remove SLO
                </button>
              </PermissionGate>
            )}
            <button
              type="button"
              className="btn btn-ghost py-1.5 px-3 text-xs"
              onClick={() => setSelectedName(null)}
            >
              Close
            </button>
          </div>
        </div>
      )}

      <div className="space-y-2" data-testid="ingest-health-history">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-foreground">Snapshot history (24h)</h3>
          {snapshotMessage && (
            <span role="status" className="text-xs text-[hsl(var(--muted-foreground))]">{snapshotMessage}</span>
          )}
        </div>
        {historyQuery.isLoading ? (
          <LoadingState label="Loading snapshot history…" />
        ) : historyQuery.isError ? (
          <ErrorState
            message={`Snapshot history unavailable: ${apiErrorMessage(historyQuery.error) || 'the endpoint did not respond'}`}
            onRetry={() => historyQuery.refetch()}
          />
        ) : historyItems.length === 0 ? (
          <p className="text-xs text-[hsl(var(--muted-foreground))]" data-testid="ingest-history-empty">
            No snapshots recorded. History is populated only by explicit snapshots; it does not mutate ingest data.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs" aria-label="Ingest health snapshot history">
              <thead>
                <tr className="border-b border-[hsl(var(--border))] text-[10px] uppercase tracking-wider text-[hsl(var(--muted-foreground))]">
                  <th className="p-2 font-medium">Captured</th>
                  <th className="p-2 font-medium">Source</th>
                  <th className="p-2 font-medium">State</th>
                  <th className="p-2 font-medium">Lag</th>
                  <th className="p-2 font-medium">Recent</th>
                  <th className="p-2 font-medium">Dropped</th>
                  <th className="p-2 font-medium">SLO</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[hsl(var(--border))]">
                {historyItems.map(row => (
                  <tr key={row.id}>
                    <td className="p-2 font-mono text-[11px] text-[hsl(var(--muted-foreground))]">
                      {row.captured_at ? formatTimestampFull(row.captured_at) : '—'}
                    </td>
                    <td className="p-2 text-foreground">{row.source_name || `#${row.source_id ?? '?'}`}</td>
                    <td className="p-2">
                      <span className={cn('badge', stateStyle(row.state || '').className)}>{stateStyle(row.state || '').label}</span>
                    </td>
                    <td className="p-2 font-mono">{fmtLag(row.lag_seconds ?? row.age_seconds)}</td>
                    <td className="p-2 font-mono">{Number(row.recent_events ?? 0).toLocaleString()}</td>
                    <td className="p-2 font-mono">{Number(row.events_dropped ?? row.events_invalid ?? 0).toLocaleString()}</td>
                    <td className="p-2">
                      <span className={cn('badge', sloStyle(row.slo_status).className)}>{sloStyle(row.slo_status).label}</span>
                      {(row.breaches?.length ?? 0) > 0 && (
                        <span className="ml-1 text-[10px] text-red-400 font-mono">{row.breaches!.join(', ')}</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {historyQuery.data?.note && (
          <p className="text-[11px] text-[hsl(var(--muted-foreground))] flex items-center gap-1">
            <AlertTriangle size={12} aria-hidden="true" /> {historyQuery.data.note}
          </p>
        )}
      </div>
    </section>
  )
}
