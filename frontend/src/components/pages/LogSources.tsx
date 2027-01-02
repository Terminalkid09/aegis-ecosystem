import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Database, Loader2, RefreshCcw, Plus, ShieldCheck, Activity,
  FlaskConical, AlertTriangle, CheckCircle2,
} from 'lucide-react'
import { siemAPI } from '@/services/api'
import { cn } from '@/lib/utils'
import { severityClass } from '@/lib/design-tokens'
import { useRovingList } from '@/hooks/useRovingList'
import { formatTimestampFull } from '@/lib/alertQuality'
import { ErrorState, LoadingState } from '@/components/common/PageState'
import { SocIngestHealthPanel } from '@/components/pages/SocIngestHealthPanel'

interface SourceRow {
  id: number
  name: string
  source_type: string
  parser: string
  description: string | null
  enabled: boolean
  events_total: number
  events_invalid: number
  last_event_at: string | null
  last_error: string | null
}

function fmt(value?: string | null) {
  return value ? new Date(value).toLocaleString() : 'never received'
}

/** Freshness/ingestion state from fields the API serves; no event is not "healthy". */
function sourceIngestionState(src: SourceRow): { key: string; label: string; tone: string } {
  if (src.last_error) return { key: 'error', label: 'error recorded', tone: 'text-red-400' }
  if (!src.last_event_at) {
    return {
      key: 'never_received',
      label: src.events_total > 0 ? 'events counted but no event timestamp' : 'never received — not proof of ingestion',
      tone: 'text-amber-300',
    }
  }
  const ageMs = Date.now() - new Date(src.last_event_at).getTime()
  if (Number.isFinite(ageMs) && ageMs > 60 * 60_000) {
    return { key: 'stale', label: 'stale — no event for more than 1 hour', tone: 'text-amber-300' }
  }
  return { key: 'receiving', label: 'recent event received', tone: 'text-emerald-400' }
}

export default function LogSources() {
  const qc = useQueryClient()
  const [newSource, setNewSource] = useState({ name: '', parser: 'auto', description: '' })
  const [testPayload, setTestPayload] = useState({ parser: 'auto', payload: '' })
  const [testResult, setTestResult] = useState<any>(null)
  const [formError, setFormError] = useState<string | null>(null)
  const [selectedId, setSelectedId] = useState<number | null>(null)
  const [sourceSearch, setSourceSearch] = useState('')
  const [sourceTypeFilter, setSourceTypeFilter] = useState('')
  const [sourceStateFilter, setSourceStateFilter] = useState('')

  const { data: sources = [], isLoading, isError, refetch } = useQuery<SourceRow[]>({
    queryKey: ['siem-sources'],
    queryFn: () => siemAPI.getSources().then(r => r.data?.items || []),
    refetchInterval: 20000,
  })

  const { data: catalog } = useQuery({
    queryKey: ['siem-catalog'],
    queryFn: () => siemAPI.getCatalog().then(r => r.data),
    staleTime: 5 * 60_000,
  })

  const { data: stats, isLoading: statsLoading, isError: statsError } = useQuery({
    queryKey: ['siem-stats'],
    queryFn: () => siemAPI.getStats(24).then(r => r.data),
    refetchInterval: 30000,
  })

  const { data: coverage } = useQuery({
    queryKey: ['siem-coverage'],
    queryFn: () => siemAPI.getDetectionCoverage().then(r => r.data),
    staleTime: 60_000,
  })

  const createSource = useMutation({
    mutationFn: () => siemAPI.createSource({
      name: newSource.name.trim(),
      parser: newSource.parser,
      description: newSource.description || undefined,
    }),
    onSuccess: () => {
      setNewSource({ name: '', parser: 'auto', description: '' })
      setFormError(null)
      qc.invalidateQueries({ queryKey: ['siem-sources'] })
    },
    onError: (err: any) => setFormError(err?.response?.data?.detail?.toString() || 'Source creation failed'),
  })

  const testParser = useMutation({
    mutationFn: () => {
      let payload: unknown = testPayload.payload
      // Parse NDJSON/JSON as an object; keep other formats as a raw line.
      try { payload = JSON.parse(testPayload.payload) } catch { /* keep as string */ }
      return siemAPI.testParser({ parser: testPayload.parser, payload }).then(r => r.data)
    },
    onSuccess: data => setTestResult(data),
    onError: (err: any) => setTestResult({ errors: [err?.response?.data?.detail?.toString() || err.message] }),
  })

  const sourceTypeOptions = useMemo(
    () => Array.from(new Set(sources.map(source => source.source_type || 'unknown'))).sort(),
    [sources],
  )
  const filteredSources = useMemo(() => {
    const query = sourceSearch.trim().toLowerCase()
    return sources.filter(source => {
      if (sourceTypeFilter && (source.source_type || 'unknown') !== sourceTypeFilter) return false
      const state = sourceIngestionState(source)
      if (sourceStateFilter === 'error' && state.key !== 'error') return false
      if (sourceStateFilter === 'never_received' && state.key !== 'never_received') return false
      if (sourceStateFilter === 'stale' && state.key !== 'stale') return false
      if (sourceStateFilter === 'receiving' && state.key !== 'receiving') return false
      if (sourceStateFilter === 'partial' && !(source.events_invalid > 0)) return false
      if (query) {
        const haystack = `${source.name} ${source.source_type} ${source.parser} ${source.description || ''} ${source.last_error || ''}`.toLowerCase()
        if (!haystack.includes(query)) return false
      }
      return true
    })
  }, [sources, sourceSearch, sourceTypeFilter, sourceStateFilter])

  const { containerRef: sourcesRef, getItemProps: sourceItemProps } = useRovingList<HTMLTableSectionElement>({
    count: filteredSources.length,
    onActivate: (index) => {
      const source = filteredSources[index]
      if (source) setSelectedId(current => current === source.id ? null : source.id)
    },
    onEscape: () => setSelectedId(null),
  })
  const selectedSource = sources.find(source => source.id === selectedId) ?? null
  const hasSourceFilters = Boolean(sourceSearch.trim() || sourceTypeFilter || sourceStateFilter)

  const statsAvailable = !statsLoading && !statsError && stats != null
  const totalEvents = statsAvailable && typeof stats.total === 'number' ? stats.total : null
  const eps = statsAvailable && typeof stats.events_per_second === 'number' ? stats.events_per_second : null
  const withErrors = sources.filter(s => Boolean(s.last_error)).length
  const neverReceived = sources.filter(s => !s.last_event_at).length
  const partialSources = sources.filter(s => s.events_invalid > 0).length

  return (
    <div className="space-y-6 animate-slide-in">
      <div className="flex justify-between items-end shrink-0">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2 text-foreground">
            <Database className="text-emerald-400" /> Log Sources
          </h1>
          <p className="text-sm text-[hsl(var(--muted-foreground))] mt-0.5">
            Multi-source ingestion: syslog, Windows Event Log, Zeek, Suricata, firewall, proxy.
            Ingest endpoint: <code className="text-emerald-400">POST /api/v1/ingest/&lt;source&gt;</code>
          </p>
        </div>
        <button
          onClick={() => qc.invalidateQueries()}
          className="btn btn-ghost py-1.5 px-3 border border-[hsl(var(--border))]"
        >
          <RefreshCcw size={14} /> Refresh
        </button>
      </div>

      {/* KPI */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="card p-4">
          <div className="flex items-center gap-2 text-xs uppercase tracking-wider text-[hsl(var(--muted-foreground))]">
            <Activity size={14} /> Events 24h
          </div>
          <div className="text-2xl font-bold text-foreground mt-2">{totalEvents === null ? '—' : totalEvents.toLocaleString()}</div>
          <div className="text-xs text-[hsl(var(--muted-foreground))]">
            {eps === null ? 'rate not available (not zero)' : `${eps} avg events/s`}
          </div>
        </div>
        <div className="card p-4">
          <div className="flex items-center gap-2 text-xs uppercase tracking-wider text-[hsl(var(--muted-foreground))]">
            <Database size={14} /> Sources
          </div>
          <div className="text-2xl font-bold text-foreground mt-2">{sources.length}</div>
          <div className="text-xs text-[hsl(var(--muted-foreground))]">
            {withErrors} with errors · {neverReceived} never received · {partialSources} partial (unparsed events). No error does not prove ingestion.
          </div>
        </div>
        <div className="card p-4">
          <div className="flex items-center gap-2 text-xs uppercase tracking-wider text-[hsl(var(--muted-foreground))]">
            <ShieldCheck size={14} /> Active Sigma rules
          </div>
          <div className="text-2xl font-bold text-foreground mt-2">
            {stats?.detection?.sigma_rules ?? '—'}
            <span className="text-sm text-[hsl(var(--muted-foreground))]">/{stats?.detection?.sigma_rules_total ?? '—'}</span>
          </div>
          <div className="text-xs text-[hsl(var(--muted-foreground))]">compilable / loaded</div>
        </div>
        <div className="card p-4">
          <div className="flex items-center gap-2 text-xs uppercase tracking-wider text-[hsl(var(--muted-foreground))]">
            <ShieldCheck size={14} /> Active correlations
          </div>
          <div className="text-2xl font-bold text-foreground mt-2">
            {stats?.detection?.correlation_rules ?? '—'}
            <span className="text-sm text-[hsl(var(--muted-foreground))]">/{stats?.detection?.correlation_rules_total ?? '—'}</span>
          </div>
          <div className="text-xs text-[hsl(var(--muted-foreground))]">threshold + sequence</div>
        </div>
      </div>

      {sources.length > 0 && (
        <div className="card p-4" role="search" aria-label="Filter log sources">
          <div className="flex flex-wrap items-end gap-3">
            <label className="text-[10px] font-semibold uppercase tracking-widest text-[hsl(var(--muted-foreground))]">
              Type
              <select
                data-testid="logsource-filter-type"
                aria-label="Filter log sources by type"
                className="input mt-1 w-full min-w-36 normal-case tracking-normal font-normal text-xs"
                value={sourceTypeFilter}
                onChange={event => setSourceTypeFilter(event.target.value)}
              >
                <option value="">All types</option>
                {sourceTypeOptions.map(option => <option key={option} value={option}>{option}</option>)}
              </select>
            </label>
            <label className="text-[10px] font-semibold uppercase tracking-widest text-[hsl(var(--muted-foreground))]">
              Ingestion state
              <select
                data-testid="logsource-filter-state"
                aria-label="Filter log sources by ingestion state"
                className="input mt-1 w-full min-w-44 normal-case tracking-normal font-normal text-xs"
                value={sourceStateFilter}
                onChange={event => setSourceStateFilter(event.target.value)}
              >
                <option value="">All states</option>
                <option value="receiving">Recent event received</option>
                <option value="stale">Stale (&gt; 1 hour)</option>
                <option value="never_received">Never received</option>
                <option value="error">Error recorded</option>
                <option value="partial">Unparsed events (&gt; 0)</option>
              </select>
            </label>
            <label className="flex-1 min-w-52 text-[10px] font-semibold uppercase tracking-widest text-[hsl(var(--muted-foreground))]">
              Search
              <input
                data-testid="logsource-filter-search"
                aria-label="Search log sources"
                className="input mt-1 w-full normal-case tracking-normal font-normal text-xs"
                placeholder="name, parser, description, error…"
                value={sourceSearch}
                onChange={event => setSourceSearch(event.target.value)}
              />
            </label>
            <span className="text-xs text-[hsl(var(--muted-foreground))]">
              {filteredSources.length}{filteredSources.length !== sources.length ? ` of ${sources.length}` : ''} sources
            </span>
            {hasSourceFilters && (
              <button
                type="button"
                className="btn btn-ghost py-1.5 px-3 text-xs border border-[hsl(var(--border))]"
                onClick={() => { setSourceSearch(''); setSourceTypeFilter(''); setSourceStateFilter('') }}
              >
                Clear filters
              </button>
            )}
          </div>
        </div>
      )}

      {/* Sources table */}
      <div className="card overflow-hidden">
        {isLoading ? (
          <LoadingState label="Loading sources…" />
        ) : isError ? (
          <div className="p-6">
            <ErrorState message="Log sources are unavailable. This is an error, not an empty source list." onRetry={() => refetch()} />
          </div>
        ) : sources.length === 0 ? (
          <div className="py-16 text-center text-[hsl(var(--muted-foreground))] italic border border-dashed border-[hsl(var(--border))] rounded-lg m-4">
            <Database size={32} className="mx-auto mb-3 opacity-20 text-emerald-400" />
            No log sources yet. Point rsyslog, Filebeat or
            <code className="mx-1">scripts/winevent-collector.ps1</code> at the ingestion endpoint.
          </div>
        ) : filteredSources.length === 0 ? (
          <div className="py-12 text-center text-sm text-[hsl(var(--muted-foreground))] italic border border-dashed border-[hsl(var(--border))] rounded-lg m-4">
            No log sources match the filters.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <p className="px-4 pt-3 text-[11px] text-[hsl(var(--muted-foreground))]">↑/↓ select a source · Enter reads its health · Esc closes</p>
            <table className="w-full text-left text-sm" data-testid="log-sources-table">
              <thead className="bg-[hsl(var(--secondary))] text-[hsl(var(--muted-foreground))] text-xs uppercase tracking-wider">
                <tr>
                  <th className="p-4 font-medium">Source</th>
                  <th className="p-4 font-medium">Type</th>
                  <th className="p-4 font-medium">Parser</th>
                  <th className="p-4 font-medium">Events</th>
                  <th className="p-4 font-medium">Unparsed</th>
                  <th className="p-4 font-medium">Last event</th>
                  <th className="p-4 font-medium w-full">Last error</th>
                </tr>
              </thead>
              <tbody ref={sourcesRef} className="divide-y divide-[hsl(var(--border))]">
                {filteredSources.map((src, index) => (
                  <tr
                    key={src.id}
                    {...sourceItemProps(index)}
                    onClick={() => setSelectedId(current => current === src.id ? null : src.id)}
                    aria-selected={selectedId === src.id}
                    className={cn('hover:bg-[hsl(var(--secondary)/50)] transition-colors cursor-pointer', selectedId === src.id && 'bg-[hsl(var(--primary)/0.08)]')}
                  >
                    <td className="p-4 text-foreground font-medium">{src.name}</td>
                    <td className="p-4 text-[hsl(var(--muted-foreground))]">{src.source_type}</td>
                    <td className="p-4 font-mono text-xs text-emerald-400">{src.parser}</td>
                    <td className="p-4 text-foreground">{src.events_total.toLocaleString()}</td>
                    <td className={cn('p-4', src.events_invalid > 0 ? 'text-yellow-400' : 'text-[hsl(var(--muted-foreground))]')}>
                      {src.events_invalid.toLocaleString()}
                    </td>
                    <td className="p-4 text-xs text-[hsl(var(--muted-foreground))] font-mono" title={formatTimestampFull(src.last_event_at)}>
                      {fmt(src.last_event_at)}
                      {(() => {
                        const state = sourceIngestionState(src)
                        return <span data-testid={`source-state-${src.id}`} className={cn('block text-[10px] font-sans', state.tone)}>{state.label}</span>
                      })()}
                    </td>
                    <td className="p-4 text-xs text-red-400 max-w-md truncate" title={src.last_error || ''}>
                      {src.last_error || '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

      <SocIngestHealthPanel />

      {/* Parser catalog and source form */}
      <div className="grid lg:grid-cols-2 gap-4">
        <div className="card p-5 space-y-3">
          <h2 className="font-semibold text-foreground flex items-center gap-2">
            <Plus size={16} className="text-emerald-400" /> Register a source
          </h2>
          <p className="text-xs text-[hsl(var(--muted-foreground))]">
            Registering a source before its logs arrive lets you track its health.
            With <code>auto</code> the parser is chosen from the payload shape.
          </p>
          <div className="grid grid-cols-2 gap-3">
            <input
              className="input"
              placeholder="name (e.g. fw-hq-01)"
              aria-label="New source name"
              value={newSource.name}
              onChange={e => setNewSource(s => ({ ...s, name: e.target.value }))}
            />
            <select
              className="input"
              aria-label="New source parser"
              value={newSource.parser}
              onChange={e => setNewSource(s => ({ ...s, parser: e.target.value }))}
            >
              <option value="auto">auto</option>
              {(catalog?.parsers || []).map((p: any) => (
                <option key={p.name} value={p.name}>{p.name} ({p.source_type})</option>
              ))}
            </select>
          </div>
          <input
            className="input"
            placeholder="description (optional)"
            aria-label="New source description"
            value={newSource.description}
            onChange={e => setNewSource(s => ({ ...s, description: e.target.value }))}
          />
          {formError && <div className="text-xs text-red-400">{formError}</div>}
          <button
            className="btn btn-primary py-2 px-4 text-sm"
            disabled={!newSource.name.trim() || createSource.isPending}
            onClick={() => createSource.mutate()}
          >
            {createSource.isPending ? <Loader2 size={14} className="animate-spin" /> : <Plus size={14} />}
            Add source
          </button>
        </div>

        <div className="card p-5 space-y-3">
          <h2 className="font-semibold text-foreground flex items-center gap-2">
            <FlaskConical size={16} className="text-purple-400" /> Test a parser
          </h2>
          <p className="text-xs text-[hsl(var(--muted-foreground))]">
Nothing is stored: this only validates the format of a new source.
          </p>
          <select
            className="input"
            aria-label="Parser to test"
            value={testPayload.parser}
            onChange={e => setTestPayload(s => ({ ...s, parser: e.target.value }))}
          >
            <option value="auto">auto</option>
            {(catalog?.parsers || []).map((p: any) => (
              <option key={p.name} value={p.name}>{p.name} ({p.source_type})</option>
            ))}
          </select>
          <textarea
            className="input font-mono text-xs h-24"
            placeholder={'<134>1 2026-09-15T12:00:01Z web-01 sshd - Failed password for root from 203.0.113.9 port 51234 ssh2'}
            aria-label="Sample payload to test the parser"
            value={testPayload.payload}
            onChange={e => setTestPayload(s => ({ ...s, payload: e.target.value }))}
          />
          <button
            className="btn btn-ghost py-2 px-4 text-sm border border-[hsl(var(--border))]"
            disabled={!testPayload.payload || testParser.isPending}
            onClick={() => testParser.mutate()}
          >
            {testParser.isPending ? <Loader2 size={14} className="animate-spin" /> : <FlaskConical size={14} />}
            Test parser
          </button>
          {testResult && (
            <div className="text-xs space-y-1">
              <div className="flex items-center gap-2">
                {testResult.events?.length
                  ? <CheckCircle2 size={14} className="text-emerald-400" />
                  : <AlertTriangle size={14} className="text-yellow-400" />}
                <span className="text-foreground">
                  parser: {testResult.parser || 'none'} · events: {testResult.events?.length ?? 0}
                  {testResult.unparsed ? ` · unrecognized: ${testResult.unparsed}` : ''}
                </span>
              </div>
              {testResult.errors?.length > 0 && (
                <div className="text-yellow-400 font-mono">{testResult.errors.join(' | ')}</div>
              )}
              <pre className="bg-[hsl(var(--secondary))] p-2 rounded max-h-40 overflow-auto font-mono text-[10px]">
                {JSON.stringify(testResult.events?.[0] ?? testResult, null, 2)}
              </pre>
            </div>
          )}
        </div>
      </div>

      {/* Detection coverage */}
      <div className="card p-5">
        <h2 className="font-semibold text-foreground flex items-center gap-2 mb-3">
          <ShieldCheck size={16} className="text-emerald-400" /> Detection coverage
        </h2>
        <div className="grid md:grid-cols-3 gap-4 text-sm">
          <div>
            <div className="text-xs uppercase tracking-wider text-[hsl(var(--muted-foreground))] mb-2">Sigma by level</div>
            <div className="flex flex-wrap gap-2">
              {Object.entries(coverage?.sigma?.by_level || {}).map(([level, count]) => (
                <span key={level} className={cn(severityClass(level), 'px-2 py-0.5 rounded text-[10px] font-bold border')}>
                  {level}: {count as number}
                </span>
              ))}
            </div>
          </div>
          <div>
            <div className="text-xs uppercase tracking-wider text-[hsl(var(--muted-foreground))] mb-2">Correlation</div>
            <div className="text-[hsl(var(--muted-foreground))]">
              threshold: {coverage ? (coverage?.correlation?.by_type?.threshold ?? '—') : '—'} · sequence: {coverage ? (coverage?.correlation?.by_type?.sequence ?? '—') : '—'}
            </div>
          </div>
          <div>
            <div className="text-xs uppercase tracking-wider text-[hsl(var(--muted-foreground))] mb-2">MITRE techniques covered</div>
            <div className="text-foreground">
              {coverage
                ? `${(coverage?.sigma?.mitre_techniques?.length || 0) + (coverage?.correlation?.mitre_techniques?.length || 0)} techniques`
                : '—'}
            </div>
          </div>
        </div>
        {((coverage?.sigma?.excluded?.length || 0) + (coverage?.correlation?.excluded?.length || 0)) > 0 && (
          <div className="mt-3 text-xs text-yellow-400">
            Excluded rules (not executable): {[...(coverage?.sigma?.excluded || []), ...(coverage?.correlation?.excluded || [])]
              .map((r: any) => `${r.id} (${(r.reason || []).join(', ')})`).join(' · ')}
          </div>
        )}
      </div>

      {selectedSource && (
        <div data-testid="source-detail" className="card p-4 border-emerald-500/30 bg-emerald-500/5 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-sm font-bold text-foreground">{selectedSource.name}</span>
            <span className="text-[10px] uppercase font-bold text-emerald-400">{selectedSource.source_type} · parser {selectedSource.parser}</span>
          </div>
          <div className="grid md:grid-cols-4 gap-2 text-xs text-[hsl(var(--muted-foreground))]">
            <span>Events: <span className="text-foreground font-mono">{selectedSource.events_total.toLocaleString()}</span></span>
            <span>Unparsed: <span className={selectedSource.events_invalid > 0 ? 'text-yellow-400 font-mono' : 'text-foreground font-mono'}>{selectedSource.events_invalid.toLocaleString()}</span></span>
            <span>Last event: <span className="text-foreground font-mono">{fmt(selectedSource.last_event_at)}</span></span>
            <span>
              Ingestion state:{' '}
              {(() => {
                const state = sourceIngestionState(selectedSource)
                return <span data-testid="source-detail-state" className={state.tone}>{state.label}</span>
              })()}
            </span>
          </div>
          {selectedSource.last_error && <p className="text-xs font-mono text-red-300 break-words">{selectedSource.last_error}</p>}
        </div>
      )}
      </div>
    </div>
  )
}
