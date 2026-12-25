import { useRef, useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { AlertTriangle, CheckCircle2, Trash2, RefreshCw, ChevronDown, ChevronUp, Search } from 'lucide-react'
import { alertsAPI } from '@/services/api'
import { PermissionGate } from '@/components/common/PermissionGate'
import { EmptyState, ErrorState, LoadingState, Pager, PermissionDeniedState, StaleBanner } from '@/components/common/PageState'
import { analystDisposition, correlationInfo, evidenceQuality, formatTimestampFull, rawEvidenceInfo, recommendationInfo, remediationOutcome, sensorHealth, staleDetail, timestampSeparationInfo } from '@/lib/alertQuality'
import { hasAnyPerm } from '@/lib/permissions'
import { cn, severityBadge, timeAgo } from '@/lib/utils'
import { useAppStore } from '@/store/appStore'

type EvidenceRow = [string, string]

function isObject(value: unknown): value is Record<string, any> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function scalarText(value: unknown): string {
  if (value === null || value === undefined || value === '') return ''
  if (typeof value === 'string' || typeof value === 'number') return String(value)
  if (typeof value === 'boolean') return value ? 'yes' : 'no'
  if (Array.isArray(value)) return value.map(scalarText).filter(Boolean).join(', ')
  try {
    return JSON.stringify(value)
  } catch {
    return 'unavailable'
  }
}

function alertDisplayDescription(alert: any): string {
  const raw = String(alert?.description || '')
  // Alert storici (pre-fix) contengono `| Reason: <descrizione> | ... Prevalence={dict}`.
  // La UI mostra la descrizione pulita dalla regola; i dettagli sono in Evidence.
  if (!raw.includes(' | Reason:')) return raw
  const rules = Array.isArray(alert?.evidence?.rules)
    ? alert.evidence.rules.filter(isObject)
    : []
  const fromRules = rules.map((r: any) => scalarText(r.description)).filter(Boolean)
  if (fromRules.length) return fromRules.join(' | ')
  return raw.split(' | Reason:', 1)[0]
}

function alertRuleInfo(alert: any): { ruleId: string; confidence: string } {
  const rules = Array.isArray(alert?.evidence?.rules)
    ? alert.evidence.rules.filter(isObject)
    : []
  const first = rules[0] || {}
  const fromDescription = String(alert?.description || '').match(/Confidence=([a-z]+)/i)
  // Never default missing confidence to "medium": an invented certainty is a
  // false positive risk. Unknown stays unknown until Brain serves it.
  return {
    ruleId: String(first.id || alert?.rule_id || alert?.mitre_technique_id || 'N/A'),
    confidence: String(first.confidence || alert?.confidence || (fromDescription ? fromDescription[1] : 'unknown')),
  }
}

function buildEvidenceRows(alert: any): EvidenceRow[] {
  const ev = isObject(alert?.evidence) ? alert.evidence : null
  if (!ev) return []
  const rows: EvidenceRow[] = []
  const seen = new Set<string>()
  const add = (label: string, value: unknown) => {
    if (seen.has(label)) return
    const text = scalarText(value)
    if (!text) return
    seen.add(label)
    rows.push([label, text])
  }

  const proc = isObject(ev.process) ? ev.process : null
  const identity = isObject(ev.identity) ? ev.identity : null
  const network = isObject(ev.network) ? ev.network : null
  const provenance = isObject(ev.provenance) ? ev.provenance : null
  const prevalence = isObject(ev.prevalence) ? ev.prevalence : null

  // Processo: dall'evidenza strutturata (o forma legacy con process stringa).
  const processName = proc?.name ?? (typeof ev.process === 'string' ? ev.process : null) ?? alert.process_name
  const processPath = proc?.path ?? ev.process_path ?? alert.process_path
  const pid = proc?.pid ?? ev.pid
  const parent = proc?.parent ?? ev.parent_process_name
  const parentPid = proc?.parent_pid ?? ev.parent_pid
  const user = proc?.user ?? ev.user
  const role = proc?.role
  const cmd = proc?.cmdline ?? ev.command_line ?? ev.cmdline
  const hasProcessEvidence = Boolean(
    proc || typeof ev.process === 'string' || ev.command_line || ev.user || ev.pid != null
  )
  if (hasProcessEvidence) {
    if (processName) add('Process', processName)
    if (pid != null) add('Process PID', pid)
    if (parent) add('Parent process', `${parent}${parentPid != null ? ` (PID ${parentPid})` : ''}`)
    if (processPath) add('Process path', processPath)
    add('User', user ? `${user}${role ? ` (${role})` : ''}` : 'Not collected')
    add('Command line', cmd || 'Not collected')
  }

  if (identity || ev.signature || ev.publisher || ev.file_hash) {
    const sig = identity?.signature ?? ev.signature
    const pub = identity?.publisher ?? ev.publisher
    const trusted = identity?.trusted
    if (sig) {
      add('Signature', `${sig}${pub ? ` · ${pub}` : ''}${trusted === true ? ' · trusted' : trusted === false ? ' · not trusted' : ''}`)
    } else if (pub || trusted !== undefined) {
      add('Signature', `${pub || 'publisher unknown'}${trusted === true ? ' · trusted' : trusted === false ? ' · not trusted' : ''}`)
    }
    const hash = identity?.hash ?? ev.file_hash
    if (hash) add('File hash', hash)
  }

  if (provenance) {
    const parts = [
      provenance.provenance ? `provenance=${provenance.provenance}` : '',
      provenance.quality ? `quality=${provenance.quality}` : '',
      provenance.sampling != null ? `sampling=${provenance.sampling}` : '',
    ].filter(Boolean)
    if (parts.length) add('Collection', parts.join(' · '))
  }

  const rules = Array.isArray(ev.rules) ? ev.rules.filter(isObject) : []
  if (rules.length) {
    add('Rules', rules.map((r: any) => {
      const bits = [String(r.id || 'custom')]
      if (r.version) bits.push(`v${r.version}`)
      if (r.severity) bits.push(String(r.severity))
      if (r.confidence) bits.push(`confidence=${r.confidence}`)
      if (r.mitre) bits.push(String(r.mitre))
      return bits.join(' ')
    }).join(' | '))
    const descriptions = rules.map((r: any) => scalarText(r.description)).filter(Boolean)
    if (descriptions.length) add('Rule reason', descriptions.join(' | '))
  }

  if (prevalence) {
    const bits: string[] = []
    if (prevalence.process) bits.push(`process=${prevalence.process}`)
    if (prevalence.seen_count != null) bits.push(`seen=${prevalence.seen_count}`)
    if (prevalence.hash) bits.push(`hash=${prevalence.hash}`)
    if (bits.length) add('Prevalence', bits.join(' · '))
  }

  // Rete: src/dst possono arrivare da eventi connessione o dal blocco network.
  const connections = Array.isArray(network?.connections) ? network.connections : []
  const connText = connections.map((c: any) => {
    if (!isObject(c)) return scalarText(c)
    const host = c.dst_ip || c.dest_ip || c.remote || c.ip || ''
    const port = c.dst_port ?? c.port
    const proto = c.proto || c.protocol || ''
    const state = c.state || c.status || ''
    return `${host}${port !== undefined && port !== null ? `:${port}` : ''}${proto ? ` ${proto}` : ''}${state ? ` (${state})` : ''}`.trim()
  }).filter(Boolean)
  const srcIp = network?.src_ip ?? network?.source_ip ?? ev.src_ip ?? alert.src_ip
  const dstIp = network?.dst_ip ?? network?.dest_ip ?? network?.destination_ip ?? ev.dst_ip ?? ev.dest_ip ?? alert.dst_ip
  const srcPort = network?.src_port ?? ev.src_port ?? alert.src_port
  const dstPort = network?.dst_port ?? ev.dst_port ?? alert.dst_port
  const proto = network?.proto ?? network?.protocol ?? ev.proto
  const direction = network?.direction ?? ev.direction
  const endpoint = ev.ip ?? ev.endpoint ?? ev.remote
  if (srcIp || srcPort != null) add('Source IP / port', `${srcIp || 'unknown'}${srcPort != null ? `:${srcPort}` : ''}`)
  if (dstIp || dstPort != null || endpoint) add('Destination IP / port', `${dstIp || endpoint || 'unknown'}${dstPort != null ? `:${dstPort}` : ''}`)
  if (connText.length) add('Network connections', connText.join(' ; '))
  if (proto) add('Network protocol', proto)
  if (direction) add('Network direction', direction)
  if (ev.connection_count != null) add('Connections in window', ev.connection_count)
  const owners = Array.isArray(ev.processes) ? ev.processes.filter(isObject) : []
  if (owners.length) add('Owning processes', owners.map((o: any) => `${o.name}${o.connections != null ? ` (${o.connections})` : ''}`).join(', '))
  const hasNetwork = Boolean(
    srcIp || dstIp || srcPort != null || dstPort != null || endpoint || connections.length ||
    proto || direction || ev.connection_count != null || owners.length
  )
  if (!hasNetwork) add('Network', 'Not collected for this event (process telemetry only)')

  // Campi legacy di altri rilevatori (anomalie, sensori).
  if (ev.pid != null && !seen.has('Process PID') && !seen.has('PID')) {
    if (!hasProcessEvidence) add('PID', ev.pid)
  }
  if (ev.memory_percent != null || ev.cpu_percent != null) {
    add('Resource usage', [
      ev.memory_percent != null ? `memory ${ev.memory_percent}%` : '',
      ev.cpu_percent != null ? `CPU ${ev.cpu_percent}%` : '',
    ].filter(Boolean).join(' · '))
  }
  if (ev.user && !seen.has('User')) add('User', ev.user)
  if (ev.detail) add('Detail', ev.detail)

  return rows
}

export default function AlertsTable() {
  const qc = useQueryClient()
  const setLiveStats = useAppStore(state => state.setLiveStats)
  const userRole = useAppStore(state => state.user?.role)
  const hasTriagePermission = hasAnyPerm(userRole, 'triage', 'respond')
  const [expandedId, setExpandedId] = useState<number | null>(null)
  const [search, setSearch] = useState('')
  const [filterSeverity, setFilterSeverity] = useState<string>('ALL')
  const [filterResolved, setFilterResolved] = useState<string>('UNRESOLVED')
  const [resolveFeedback, setResolveFeedback] = useState<string | null>(null)
  const [focusedId, setFocusedId] = useState<number | null>(null)
  const [lastResolved, setLastResolved] = useState<{ id: number; resolved: boolean } | null>(null)
  const [page, setPage] = useState(0)
  const rowRefs = useRef<Map<number, HTMLButtonElement>>(new Map())

  const ALERTS_PAGE_SIZE = 50
  const { data: alerts = [], isLoading, isFetching, isError, refetch, dataUpdatedAt } = useQuery({
    queryKey: ['alerts', filterSeverity, filterResolved, page],
    queryFn: () => alertsAPI.getAlerts({
      severity: filterSeverity !== 'ALL' ? filterSeverity : undefined,
      is_resolved: filterResolved === 'RESOLVED' ? true : filterResolved === 'UNRESOLVED' ? false : undefined,
      skip: page * ALERTS_PAGE_SIZE,
      limit: ALERTS_PAGE_SIZE,
    }).then(r => r.data?.items ?? r.data ?? []),
    refetchInterval: 20000,
  })

  const resolveMut = useMutation({
    mutationFn: ({ id, resolved }: { id: number; resolved: boolean }) =>
      alertsAPI.resolveAlert(id, resolved),
    onMutate: async ({ id, resolved }) => {
      await qc.cancelQueries({ queryKey: ['alerts'] })
      const previous = qc.getQueriesData({ queryKey: ['alerts'] })
      qc.setQueriesData({ queryKey: ['alerts'] }, (current: any) => {
        if (!Array.isArray(current)) return current
        if (filterResolved === 'UNRESOLVED' && resolved) {
          return current.filter((alert: any) => alert.id !== id)
        }
        return current.map((alert: any) =>
          alert.id === id ? { ...alert, is_resolved: resolved } : alert
        )
      })
      const live = useAppStore.getState().liveStats
      if (live && resolved && filterResolved === 'UNRESOLVED') {
        setLiveStats({
          ...live,
          unresolved_alerts: Math.max(0, (live.unresolved_alerts ?? 1) - 1),
        })
      }
      return { previous }
    },
    onSuccess: (res, { id, resolved }) => {
      const data = res?.data
      setLastResolved({ id, resolved })
      if (!resolved) {
        setResolveFeedback('Alert re-opened — similar detections can appear again.')
        return
      }
      const days = data?.triage_muted_seconds
        ? Math.round(data.triage_muted_seconds / 86400)
        : 0
      const killed = data?.process_killed
      const parts = ['Marked resolved. Triage state only — remediation is not verified.']
      if (days > 0) parts.push(`Similar alerts muted ~${days} days on this host.`)
      if (killed) parts.push('Kill command queued to the agent.')
      else if (data?.pid) parts.push('No kill (needs respond permission or event type).')
      setResolveFeedback(parts.join(' '))
    },
    onError: (_error, _variables, context) => {
      context?.previous.forEach(([key, data]) => qc.setQueryData(key, data))
    },
    onSettled: () => {
      qc.invalidateQueries({ queryKey: ['alerts'] })
      qc.invalidateQueries({ queryKey: ['stats'] })
    },
  })

  const resolveAllMut = useMutation({
    mutationFn: () => alertsAPI.resolveAll(),
    onMutate: async () => {
      await qc.cancelQueries({ queryKey: ['alerts'] })
      const previous = qc.getQueriesData({ queryKey: ['alerts'] })
      qc.setQueriesData({ queryKey: ['alerts'] }, (current: any) => {
        if (!Array.isArray(current)) return current
        return current.map(alert => ({ ...alert, is_resolved: true }))
      })
      const currentLiveStats = useAppStore.getState().liveStats
      if (currentLiveStats) {
        setLiveStats({ ...currentLiveStats, unresolved_alerts: 0,
          current_critical_alerts: 0, current_high_alerts: 0, current_medium_alerts: 0 })
      }
      return { previous }
    },
    onError: (_error, _variables, context) => {
      context?.previous.forEach(([key, data]) => qc.setQueryData(key, data))
    },
    onSuccess: (res) => {
      const n = res?.data?.resolved
      const detail = res?.data?.detail
      setResolveFeedback(
        typeof detail === 'string' && detail
          ? detail
          : `Resolved ${n ?? 'all'} alerts. Similar patterns muted ~7 days on each host.`
      )
    },
    onSettled: () => {
      qc.invalidateQueries({ queryKey: ['alerts'] })
      qc.invalidateQueries({ queryKey: ['stats'] })
    },
  })

  const deleteAllMut = useMutation({
    mutationFn: () => alertsAPI.deleteAll(),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['alerts'] }),
  })

  const filtered = (alerts as any[]).filter(a => {
    if (!search) return true
    const q = search.toLowerCase()
    return (
      (a.process_name ?? '').toLowerCase().includes(q) ||
      (a.description ?? '').toLowerCase().includes(q) ||
      (a.mitre_tactic_name ?? '').toLowerCase().includes(q)
    )
  })
  const activeId = focusedId !== null && filtered.some(a => a.id === focusedId)
    ? focusedId
    : filtered[0]?.id ?? null

  const SEVERITIES = ['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
  const RESOLVED_FILTERS = [
    { value: 'UNRESOLVED', label: 'Unresolved' },
    { value: 'RESOLVED', label: 'Resolved' },
    { value: 'ALL', label: 'All' },
  ]

  return (
    <div className="space-y-5 animate-slide-in">
      {/* Header */}
      <div className="flex items-end justify-between">
        <div>
          <h1 className="text-2xl font-bold text-foreground flex items-center gap-2">
            <AlertTriangle size={20} className="text-red-400" /> Alerts
          </h1>
          <p className="text-sm text-[hsl(var(--muted-foreground))] mt-0.5">{filtered.length} matching alerts</p>
        </div>
        <div className="flex gap-2">
          <button
            onClick={() => refetch()}
            disabled={isFetching}
            className="btn btn-ghost"
            aria-label="Refresh alerts"
            title="Refresh alerts"
          >
            <RefreshCw size={14} className={isFetching ? 'animate-spin' : undefined} />
          </button>
          <PermissionGate perms={['triage', 'rules']} mode="hide">
            <button
              onClick={() => { if (confirm('Resolve all unresolved alerts?')) resolveAllMut.mutate() }}
              disabled={resolveAllMut.isPending}
              className="btn btn-ghost disabled:opacity-50"
            >
              <CheckCircle2 size={14} className={resolveAllMut.isPending ? 'animate-pulse' : undefined} />
              {resolveAllMut.isPending ? 'Resolving…' : 'Resolve All'}
            </button>
          </PermissionGate>
          <PermissionGate perms={['manage']} mode="hide">
            <button
              onClick={() => { if (confirm('Delete ALL alerts? This is irreversible.')) deleteAllMut.mutate() }}
              className="btn btn-danger"
            >
              <Trash2 size={14} /> Clear
            </button>
          </PermissionGate>
        </div>
      </div>

      {isError && (alerts as unknown[]).length > 0 ? (
        <StaleBanner detail={staleDetail(dataUpdatedAt)} onRetry={() => refetch()} />
      ) : isError ? (
        <ErrorState message="Alerts could not be loaded. Showing the last known data if available." onRetry={() => refetch()} />
      ) : null}
      {!hasTriagePermission && <PermissionDeniedState required="triage or respond" />}
      {(resolveMut.isError || resolveAllMut.isError) && (
        <div className="rounded-lg border border-red-500/20 bg-red-500/5 px-3 py-2 text-xs text-red-300">
          The change could not be saved. The alert state was restored.
        </div>
      )}
      {resolveFeedback && (
        <div role="status" aria-live="polite" className="flex items-center justify-between gap-3 rounded-lg border border-[hsl(var(--severity-ok)/0.35)] bg-[hsl(var(--severity-ok)/0.08)] px-3 py-2 text-xs">
          <span>{resolveFeedback}</span>
          <span className="flex items-center gap-2">
            {lastResolved?.resolved && (
              <button
                type="button"
                onClick={() => resolveMut.mutate({ id: lastResolved.id, resolved: false })}
                className="btn btn-ghost py-1 px-2 text-xs"
              >
                Undo
              </button>
            )}
            <button type="button" onClick={() => setResolveFeedback(null)} className="text-muted-foreground hover:text-foreground">
              Dismiss
            </button>
          </span>
        </div>
      )}

      <p className="text-xs text-muted-foreground">
        Keyboard triage: ↑/↓ select a row · Enter reads the evidence · R resolves/reopens · U undoes the last resolve.
      </p>

      {/* Filters */}
      <div className="card p-4 flex flex-wrap gap-3 items-center">
        <div className="relative flex-1 min-w-48">
          <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-[hsl(var(--muted-foreground))]" />
          <input
            className="input pl-9"
            placeholder="Search by process, description, MITRE…"
            value={search}
            onChange={e => { setSearch(e.target.value); setPage(0) }}
          />
        </div>

        <div className="flex gap-1" role="group" aria-label="Filter by severity">
          {SEVERITIES.map(s => (
            <button
              key={s}
              type="button"
              aria-pressed={filterSeverity === s}
              onClick={() => { setFilterSeverity(s); setPage(0) }}
              className={cn(
                'px-3 py-1 rounded text-xs font-semibold uppercase border transition-all',
                filterSeverity === s
                  ? s === 'ALL' ? 'bg-secondary border-border text-foreground' : cn(severityBadge(s))
                  : 'border-transparent text-muted-foreground hover:border-border'
              )}
            >
              {s}
            </button>
          ))}
        </div>

        <div className="flex gap-1" role="group" aria-label="Filter by resolution">
          {RESOLVED_FILTERS.map(f => (
            <button
              key={f.value}
              type="button"
              aria-pressed={filterResolved === f.value}
              onClick={() => { setFilterResolved(f.value); setPage(0) }}
              className={cn(
                'px-3 py-1 rounded text-xs font-medium border transition-all',
                filterResolved === f.value
                  ? 'bg-secondary border-border text-foreground'
                  : 'border-transparent text-muted-foreground hover:border-border'
              )}
            >
              {f.label}
            </button>
          ))}
        </div>
      </div>

      {/* Table */}
      <div className="card overflow-hidden">
        {isLoading ? (
          <LoadingState label="Loading alerts…" />
        ) : isError && filtered.length === 0 ? (
          <div className="p-6">
            <ErrorState message="Alerts could not be loaded. This is an error, not an empty queue." onRetry={() => refetch()} />
          </div>
        ) : filtered.length === 0 ? (
          <EmptyState title="No alerts matching current filters." hint="Change the severity/resolution filter or clear the search." />
        ) : (
          <div className="divide-y divide-border">
            {filtered.map((alert: any, rowIndex: number) => (
              <div key={alert.id} className="group">
                <div
                  className={cn(
                    'flex items-center gap-2 px-4 py-3 transition-colors hover:bg-secondary',
                    alert.is_resolved && 'opacity-60'
                  )}
                >
                  <button
                    type="button"
                    ref={el => {
                      if (el) rowRefs.current.set(alert.id, el)
                      else rowRefs.current.delete(alert.id)
                    }}
                    aria-expanded={expandedId === alert.id}
                    aria-controls={`alert-detail-${alert.id}`}
                    aria-label={`${alert.process_name || 'Unknown process'} alert ${alert.id}`}
                    tabIndex={activeId === alert.id ? 0 : -1}
                    onClick={() => {
                      setFocusedId(alert.id)
                      setExpandedId(expandedId === alert.id ? null : alert.id)
                    }}
                    onFocus={() => setFocusedId(alert.id)}
                    onKeyDown={(event) => {
                      if (event.key === 'ArrowDown') {
                        event.preventDefault()
                        const next = filtered[rowIndex + 1]
                        if (next) { setFocusedId(next.id); rowRefs.current.get(next.id)?.focus() }
                      } else if (event.key === 'ArrowUp') {
                        event.preventDefault()
                        const prev = filtered[rowIndex - 1]
                        if (prev) { setFocusedId(prev.id); rowRefs.current.get(prev.id)?.focus() }
                      } else if (event.key === 'Home') {
                        event.preventDefault()
                        const first = filtered[0]
                        if (first) { setFocusedId(first.id); rowRefs.current.get(first.id)?.focus() }
                      } else if (event.key === 'End') {
                        event.preventDefault()
                        const last = filtered[filtered.length - 1]
                        if (last) { setFocusedId(last.id); rowRefs.current.get(last.id)?.focus() }
                      } else if (event.key === 'Escape') {
                        setExpandedId(null)
                      } else if (event.key.toLowerCase() === 'r') {
                        event.preventDefault()
                        resolveMut.mutate({ id: alert.id, resolved: !alert.is_resolved })
                      } else if (event.key.toLowerCase() === 'u' && lastResolved?.resolved) {
                        event.preventDefault()
                        resolveMut.mutate({ id: lastResolved.id, resolved: false })
                      }
                    }}
                    className="flex flex-1 min-w-0 items-center gap-3 text-left bg-transparent border-0 p-0 cursor-pointer"
                  >
                    {/* Severity */}
                    <span className={cn('badge shrink-0', severityBadge(alert.severity))}>
                      {alert.severity}
                    </span>

                    {/* Process + description */}
                    <span className="flex-1 min-w-0">
                      <span className="block text-sm font-semibold text-foreground truncate">
                        {alert.process_name || 'Unknown process'}
                      </span>
                      <span className="block text-xs text-muted-foreground truncate">
                        {alertDisplayDescription(alert)}
                      </span>
                    </span>

                    {/* MITRE */}
                    {alert.mitre_technique_id && (
                      <span className="badge badge-info shrink-0 hidden lg:inline-flex">
                        {alert.mitre_technique_id}
                      </span>
                    )}

                    {/* Collection quality: degraded sensors must be visible in triage, not assumed healthy. */}
                    {(() => {
                      const sensor = sensorHealth({
                        sensor_mode: alert.sensor_mode ?? alert.capabilities?.sensor_mode ?? alert.evidence?.provenance?.sensor_mode,
                        provenance: alert.provenance ?? alert.evidence?.provenance?.provenance,
                        quality: alert.quality ?? alert.evidence?.provenance?.quality,
                        status: alert.agent_status,
                      })
                      return (
                        <span
                          className={cn('badge shrink-0 hidden md:inline-flex', sensor.badgeClass)}
                          title={sensor.note}
                          data-testid={`alert-sensor-${alert.id}`}
                        >
                          {sensor.label}
                        </span>
                      )
                    })()}

                    {/* Time */}
                    <span className="text-xs text-muted-foreground shrink-0" title={formatTimestampFull(alert.timestamp)}>
                      {timeAgo(alert.timestamp)}
                    </span>
                  </button>

                  {/* Actions: always visible and reachable by keyboard. */}
                  <div className="flex items-center gap-1 shrink-0">
                    <PermissionGate perms={['triage', 'respond']} mode="disable">
                      <button
                        type="button"
                        onClick={() => resolveMut.mutate({ id: alert.id, resolved: !alert.is_resolved })}
                        className={cn(
                          'p-1.5 rounded text-xs transition-colors border border-transparent',
                          alert.is_resolved
                            ? 'text-muted-foreground hover:text-foreground hover:bg-secondary'
                            : 'severity-text-ok hover:bg-secondary'
                        )}
                        aria-label={alert.is_resolved ? `Reopen alert ${alert.id}` : `Resolve alert ${alert.id}`}
                        title={alert.is_resolved ? 'Re-open' : 'Resolve'}
                      >
                        <CheckCircle2 size={14} aria-hidden="true" />
                      </button>
                    </PermissionGate>
                  </div>
                  {expandedId === alert.id ? <ChevronUp size={14} className="text-muted-foreground shrink-0" aria-hidden="true" /> : <ChevronDown size={14} className="text-muted-foreground shrink-0" aria-hidden="true" />}
                </div>

                {/* Expanded detail */}
                {expandedId === alert.id && (
                  <div
                    id={`alert-detail-${alert.id}`}
                    role="region"
                    aria-label={`Alert ${alert.id} details`}
                    className="px-4 pb-4 bg-secondary border-t border-border animate-fade-in"
                  >
                    <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-4 gap-4 pt-3 text-xs">
                      {[
                        ['Alert ID', alert.id],
                        ['Host', alert.agent_hostname || alert.hostname || 'Unknown (not in API)'],
                        ['Agent ID', alert.agent_id],
                        ['PID', alert.pid ?? 'Not collected'],
                        ['Parent PID', alert.parent_pid ?? 'Not collected'],
                        ['Parent Process', alert.parent_process_name || 'Not collected'],
                        ['Process Path', alert.process_path || 'Not collected'],
                        ['Event Type', alert.event_type || 'Not collected'],
                        ['Rule', alertRuleInfo(alert).ruleId],
                        ['Severity (impact)', alert.severity],
                        ['Confidence (certainty)', alertRuleInfo(alert).confidence],
                        ['Analyst disposition', analystDisposition(alert)],
                        ['Recommendation (API)', recommendationInfo(alert)],
                        ['Remediation (verified)', remediationOutcome(alert)],
                        ['Correlation / dedup', correlationInfo(alert)],
                        ['MITRE Tactic', `${alert.mitre_tactic_id ?? ''} ${alert.mitre_tactic_name ?? ''}`.trim() || 'Not collected'],
                        ['MITRE Technique', `${alert.mitre_technique_id ?? ''} ${alert.mitre_technique_name ?? ''}`.trim() || 'Not collected'],
                        ['Timestamp (local + ISO)', formatTimestampFull(alert.timestamp)],
                        ['Event / received timestamp', timestampSeparationInfo(alert)],
                        ['Raw evidence link / hash', rawEvidenceInfo(alert)],
                        ['Triage status', alert.is_resolved ? 'Resolved (triage only)' : 'Unresolved'],
                      ].map(([k, v]) => (
                        <div key={String(k)}>
                          <p className="text-[hsl(var(--muted-foreground))] uppercase tracking-wider mb-0.5">{k}</p>
                          <p className="text-foreground font-mono break-all">{String(v)}</p>
                        </div>
                      ))}
                    </div>
                    <p className="mt-2 text-[11px] text-[hsl(var(--muted-foreground))]">
                      Severity describes impact if true. Confidence describes certainty. They are not the same field.
                      Resolved is a triage state, not proof that remediation succeeded.
                    </p>
                    {(() => {
                      const quality = evidenceQuality(alert)
                      return quality.warning ? (
                        <div role="status" data-testid="alert-incomplete-evidence" className="mt-2 rounded-md border border-amber-500/25 bg-amber-500/5 px-3 py-2 text-xs text-amber-200">
                          {quality.warning}
                        </div>
                      ) : null
                    })()}
                    {/* Evidenza strutturata: process, identity, network, rules,
                        provenance e prevalence sono resi come testo leggibile.
                        Mai String(oggetto) => [object Object]. */}
                    {(() => {
                      const rows = buildEvidenceRows(alert)
                      if (!rows.length) return null
                      return (
                        <div className="mt-3 pt-3 border-t border-[hsl(var(--border))]">
                          <p className="text-[hsl(var(--muted-foreground))] text-xs uppercase tracking-wider mb-1">Evidence (observations)</p>
                          <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                            {rows.map(([k, v]) => (
                              <div key={k} className="bg-[hsl(var(--background))] rounded p-2">
                                <p className="text-[hsl(var(--muted-foreground))] text-[10px] uppercase tracking-wider mb-0.5">{k}</p>
                                <p className="text-foreground font-mono text-xs break-all">{v}</p>
                              </div>
                            ))}
                          </div>
                        </div>
                      )
                    })()}
                    <div className="mt-3 pt-3 border-t border-[hsl(var(--border))]">
                      <p className="text-[hsl(var(--muted-foreground))] text-xs uppercase tracking-wider mb-1">Rule inference (description)</p>
                      <p className="text-foreground text-xs">{alertDisplayDescription(alert)}</p>
                    </div>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
        {!isLoading && !isError && (
          <div className="border-t border-[hsl(var(--border))]">
            <Pager page={page} pageSize={ALERTS_PAGE_SIZE} itemCount={filtered.length} onPage={setPage} testId="alerts-pager" />
          </div>
        )}
      </div>
    </div>
  )
}
