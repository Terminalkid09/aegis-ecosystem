import { useMemo, useState, type ReactNode } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  AlertTriangle, CheckCircle2, FileText, Loader2, Play, RefreshCw,
  RotateCcw, ShieldAlert, X,
} from 'lucide-react'
import { detectionsAPI, flowsAPI, type FlowRecord, type PolicyDevice, type PolicyRule } from '@/services/api'
import { PermissionGate } from '@/components/common/PermissionGate'
import { Pager } from '@/components/common/PageState'
import { useRovingList } from '@/hooks/useRovingList'
import { DEVICE_BADGE, STATE_BADGE, errorDetail, matchSummary, targetLabel } from '@/lib/policy'
import {
  EMPTY_FLOW_FILTERS, EMPTY_RULE_FILTERS, flowFiltersActive, flowValue, formatFlowBytes,
  isLoopbackIp, isZeroTraffic, matchesFlowFilters, matchesRuleFilters, ruleFiltersActive,
  uniqueOptions,
} from '@/lib/policyDisplay'
import { cn, timeAgo } from '@/lib/utils'

export interface RuleActionsAPI {
  approve: (id: string) => Promise<unknown>
  dryRun: (id: string) => Promise<{ data?: { dry_run?: unknown } }>
  apply: (id: string) => Promise<unknown>
  rollback: (id: string) => Promise<unknown>
  devices: (id: string) => Promise<{ data?: unknown }>
}

interface RuleListSectionProps {
  title: string
  icon: ReactNode
  rules: PolicyRule[]
  isLoading: boolean
  isError: boolean
  isFetching: boolean
  onRetry: () => void
  queryKey: string
  api: RuleActionsAPI
  selectedId: string | null
  onSelect: (id: string | null) => void
  onMessage: (message: string) => void
  emptyText: string
}

export function RuleListSection({
  title, icon, rules, isLoading, isError, isFetching, onRetry,
  queryKey, api, selectedId, onSelect, onMessage, emptyText,
}: RuleListSectionProps) {
  const qc = useQueryClient()
  const [dryRun, setDryRun] = useState<{ ruleId: string; text: string } | null>(null)
  const [filters, setFilters] = useState(EMPTY_RULE_FILTERS)
  const selected = rules.find(rule => rule.id === selectedId) ?? null

  // Guided filters: selectable state/provider options from the loaded rules
  // plus a free-text search, without changing the API contract.
  const stateOptions = useMemo(() => uniqueOptions(rules.map(rule => rule.state)), [rules])
  const providerOptions = useMemo(() => uniqueOptions(rules.map(rule => rule.provider)), [rules])
  const visibleRules = useMemo(
    () => rules.filter(rule => matchesRuleFilters(rule, filters)),
    [rules, filters],
  )
  const filtersOn = ruleFiltersActive(filters)

  const devicesQuery = useQuery({
    queryKey: ['policy-devices', queryKey, selectedId],
    queryFn: () => api.devices(selectedId as string).then(r => (Array.isArray(r.data) ? r.data : []) as PolicyDevice[]),
    enabled: !!selectedId,
  })

  const actionMut = useMutation({
    mutationFn: async ({ kind, id }: { kind: 'approve' | 'apply' | 'rollback'; id: string }) => {
      if (kind === 'approve') return api.approve(id)
      if (kind === 'apply') return api.apply(id)
      return api.rollback(id)
    },
    onSuccess: (_data, variables) => {
      onMessage(`Rule ${variables.id}: ${variables.kind} requested.`)
      qc.invalidateQueries({ queryKey: [queryKey] })
      qc.invalidateQueries({ queryKey: ['policy-devices', queryKey, variables.id] })
    },
    onError: (error: unknown) => onMessage(errorDetail(error) || 'Action failed.'),
  })

  const dryRunMut = useMutation({
    mutationFn: (id: string) => api.dryRun(id).then(r => ({
      ruleId: id,
      text: String(r.data?.dry_run ?? JSON.stringify(r.data ?? {})),
    })),
    onSuccess: data => {
      setDryRun(data)
      onMessage(`Dry-run ready for ${data.ruleId}. Nothing was applied.`)
    },
    onError: (error: unknown) => onMessage(errorDetail(error) || 'Dry-run failed.'),
  })

  const { containerRef, getItemProps } = useRovingList<HTMLTableSectionElement>({
    count: visibleRules.length,
    onActivate: index => {
      const rule = visibleRules[index]
      if (rule) onSelect(selectedId === rule.id ? null : rule.id)
    },
    onEscape: () => onSelect(null),
  })

  return (
    <>
      {selected && (
        <div data-testid="policy-rule-detail" className="card p-4 space-y-3 border-[hsl(var(--primary)/0.3)] bg-[hsl(var(--primary)/0.04)]">
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div>
              <p className="text-xs font-bold uppercase tracking-widest text-[hsl(var(--primary))]">
                {selected.action} {selected.selector}={selected.value}
              </p>
              <p className="text-[11px] font-mono text-muted-foreground">
                {selected.id} · created by {selected.created_by} · {selected.created_at ? timeAgo(selected.created_at) : 'unknown time'}
              </p>
            </div>
            <span className={cn('badge', STATE_BADGE[selected.state] ?? 'severity-badge-low')}>{selected.state}</span>
          </div>
          <p className="text-sm">{selected.reason}</p>
          <div className="grid md:grid-cols-3 gap-2 text-xs text-muted-foreground">
            <span>Provider: {targetLabel(selected)}</span>
            <span>Scope: {selected.scope} · TTL {selected.ttl_s}s · expires {selected.expires_at ? new Date(selected.expires_at).toLocaleString() : 'not applied'}</span>
            <span>Match: {matchSummary(selected) || 'selector only'}</span>
            <span>Approved by: {selected.approved_by || 'not recorded'}</span>
            <span>Applied at: {selected.applied_at ? new Date(selected.applied_at).toLocaleString() : 'not applied'}</span>
            <span>Updated: {selected.updated_at ? new Date(selected.updated_at).toLocaleString() : 'not recorded'}</span>
          </div>
          <p className="text-[11px] text-muted-foreground">Audit: actor, approval, apply and rollback events are recorded by Brain and visible in Audit log.</p>
          {selected.last_error && <p role="alert" className="text-xs severity-text-critical">Last error: {selected.last_error}</p>}
          {selected.incident_id && (
            <p className="text-[11px] text-muted-foreground">
              Incident {selected.incident_id}{selected.ticket_ref ? ` · ticket ${selected.ticket_ref}` : ''}
            </p>
          )}

          <div className="flex flex-wrap gap-2">
            <PermissionGate perms={['rules']}>
              <button type="button" className="btn btn-ghost text-xs" onClick={() => dryRunMut.mutate(selected.id)} disabled={dryRunMut.isPending}>
                {dryRunMut.isPending ? <Loader2 size={12} className="animate-spin" aria-hidden="true" /> : <FileText size={12} aria-hidden="true" />} Dry-run
              </button>
            </PermissionGate>
            {selected.state === 'proposed' && (
              <PermissionGate perms={['manage']}>
                <button type="button" className="btn btn-ghost text-xs" onClick={() => actionMut.mutate({ kind: 'approve', id: selected.id })} disabled={actionMut.isPending}>
                  <CheckCircle2 size={12} aria-hidden="true" /> Approve
                </button>
              </PermissionGate>
            )}
            {(selected.state === 'approved' || selected.state === 'failed') && (
              <PermissionGate perms={['manage']}>
                <button type="button" className="btn btn-primary text-xs" onClick={() => actionMut.mutate({ kind: 'apply', id: selected.id })} disabled={actionMut.isPending}>
                  <Play size={12} aria-hidden="true" /> Apply
                </button>
              </PermissionGate>
            )}
            {['applied', 'delivering', 'failed', 'pending_rollback'].includes(selected.state) && (
              <PermissionGate perms={['manage']}>
                <button type="button" className="btn btn-ghost text-xs severity-text-high" onClick={() => actionMut.mutate({ kind: 'rollback', id: selected.id })} disabled={actionMut.isPending}>
                  <RotateCcw size={12} aria-hidden="true" /> Rollback
                </button>
              </PermissionGate>
            )}
          </div>

          {dryRun && dryRun.ruleId === selected.id && (
            <div className="space-y-1">
              <p className="text-[11px] uppercase tracking-widest text-muted-foreground">Dry-run output (nothing applied)</p>
              <pre data-testid="policy-dry-run-output" className="text-xs bg-[hsl(var(--secondary))] rounded p-3 overflow-x-auto whitespace-pre-wrap">{dryRun.text}</pre>
            </div>
          )}

          <div className="space-y-1">
            <p className="text-[11px] uppercase tracking-widest text-muted-foreground">Device status</p>
            {devicesQuery.isLoading ? (
              <p className="text-xs text-muted-foreground">Loading device status…</p>
            ) : devicesQuery.isError ? (
              <p className="text-xs severity-text-critical">Device status is unavailable.</p>
            ) : (devicesQuery.data ?? []).length === 0 ? (
              <p className="text-xs text-muted-foreground">No device has reported this rule yet.</p>
            ) : (
              <ul className="space-y-1" data-testid="policy-device-list">
                {(devicesQuery.data ?? []).map(device => (
                  <li key={`${device.device_id}-${device.status}`} className="flex flex-wrap items-center gap-2 text-xs">
                    <span className={cn('badge', DEVICE_BADGE[device.status] ?? 'severity-badge-low')}>{device.status}</span>
                    <span className="font-mono" title={device.device_id}>
                      {device.device_label || device.device_id}
                      {device.os_type ? ` · ${device.os_type}` : ''}
                    </span>
                    {device.applied_ruleset_hash && <span className="text-muted-foreground">hash {device.applied_ruleset_hash.slice(0, 12)}…</span>}
                    {device.detail && <span className="text-muted-foreground truncate max-w-md">{device.detail}</span>}
                    {device.confirmed_at && <span className="text-muted-foreground">confirmed {new Date(device.confirmed_at).toLocaleString()}</span>}
                  </li>
                ))}
              </ul>
            )}
          </div>
          <p className="text-[11px] text-muted-foreground">↑/↓ select a rule · Enter opens details · Esc closes. Apply requires approval and is available to admins only.</p>
        </div>
      )}

      <div className="card overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[hsl(var(--border))] p-3">
          <h2 className="font-semibold flex items-center gap-2">{icon} {title}</h2>
          <div className="flex items-center gap-2">
            <span className="text-xs text-muted-foreground">Approval and TTL are mandatory. A rule the device did not apply is shown as pending or failed.</span>
            <button type="button" className="btn btn-ghost" onClick={onRetry} disabled={isFetching} aria-label={`Refresh ${title}`}>
              <RefreshCw size={12} className={isFetching ? 'animate-spin' : undefined} aria-hidden="true" />
            </button>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2 border-b border-[hsl(var(--border))] px-3 py-2" data-testid="policy-rule-filters">
          <select
            className="input text-xs w-36"
            aria-label="Filter by rule state"
            value={filters.state}
            onChange={e => setFilters(prev => ({ ...prev, state: e.target.value }))}
          >
            <option value="">State: all</option>
            {stateOptions.map(state => <option key={state} value={state}>{state}</option>)}
          </select>
          <select
            className="input text-xs w-40"
            aria-label="Filter by provider"
            value={filters.provider}
            onChange={e => setFilters(prev => ({ ...prev, provider: e.target.value }))}
          >
            <option value="">Provider: all</option>
            {providerOptions.map(provider => <option key={provider} value={provider}>{provider}</option>)}
          </select>
          <input
            className="input text-xs w-52"
            aria-label="Search rules by value, reason or id"
            placeholder="value, reason or id"
            value={filters.search}
            onChange={e => setFilters(prev => ({ ...prev, search: e.target.value }))}
          />
          {filtersOn && (
            <button type="button" className="btn btn-ghost text-xs" onClick={() => setFilters(EMPTY_RULE_FILTERS)}>
              <X size={12} aria-hidden="true" /> Clear filters
            </button>
          )}
          <span className="text-[11px] text-muted-foreground" role="status" aria-live="polite">
            {visibleRules.length} of {rules.length} rules{filtersOn ? ' match the filters' : ''}
          </span>
        </div>
        {isLoading ? (
          <div role="status" aria-live="polite" className="p-8 text-center text-muted-foreground">Loading rules…</div>
        ) : isError ? (
          <div role="alert" className="p-8 text-center text-sm severity-text-critical flex items-center justify-center gap-2">
            <AlertTriangle size={16} aria-hidden="true" /> Rules are unavailable. <button type="button" className="btn btn-ghost" onClick={onRetry}>Retry</button>
          </div>
        ) : rules.length === 0 ? (
          <div className="p-10 text-center text-muted-foreground">{emptyText}</div>
        ) : visibleRules.length === 0 ? (
          <div className="p-10 text-center text-muted-foreground">
            No rules match the current filters.{' '}
            <button type="button" className="underline" onClick={() => setFilters(EMPTY_RULE_FILTERS)}>
              Clear filters to see all {rules.length} rules.
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm" data-testid="policy-rules-table">
              <thead className="bg-[hsl(var(--secondary))] text-[10px] uppercase tracking-widest text-muted-foreground">
                <tr>
                  <th className="p-3 text-left">State</th>
                  <th className="p-3 text-left">Rule</th>
                  <th className="p-3 text-left">Provider / target</th>
                  <th className="p-3 text-left">Scope / match</th>
                  <th className="p-3 text-left">TTL / expires</th>
                  <th className="p-3 text-left">Reason</th>
                </tr>
              </thead>
              <tbody ref={containerRef} className="divide-y divide-[hsl(var(--border))]">
                {visibleRules.map((rule, index) => (
                  <tr
                    key={rule.id}
                    {...getItemProps(index)}
                    aria-selected={selectedId === rule.id}
                    onClick={() => onSelect(selectedId === rule.id ? null : rule.id)}
                    className={cn('cursor-pointer hover:bg-secondary/50', selectedId === rule.id && 'bg-[hsl(var(--primary)/0.08)]')}
                  >
                    <td className="p-3"><span className={cn('badge', STATE_BADGE[rule.state] ?? 'severity-badge-low')}>{rule.state}</span></td>
                    <td className="p-3">
                      <p className="font-semibold text-foreground">{rule.action} {rule.selector}</p>
                      <p className="font-mono text-xs text-[hsl(var(--primary))]">{rule.value}</p>
                    </td>
                    <td className="p-3 text-xs">{targetLabel(rule)}</td>
                    <td className="p-3 text-xs text-muted-foreground">{rule.scope}{matchSummary(rule) ? ` · ${matchSummary(rule)}` : ''}</td>
                    <td className="p-3 text-xs">{rule.ttl_s}s{rule.expires_at ? <span className="block text-muted-foreground">{new Date(rule.expires_at).toLocaleString()}</span> : null}</td>
                    <td className="p-3 text-xs text-muted-foreground truncate max-w-xs">{rule.reason}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  )
}

export type FlowAction = 'dst' | 'src' | 'dns' | 'dns_block'

interface ObservedFlowsCardProps {
  mode: 'firewall' | 'dns'
  onUse: (flow: FlowRecord, action: FlowAction) => void
  onCapture?: (flow: FlowRecord) => void
}

const FLOW_PAGE_SIZE = 100

export function ObservedFlowsCard({ mode, onUse, onCapture }: ObservedFlowsCardProps) {
  const [hours, setHours] = useState(24)
  const [src, setSrc] = useState('')
  const [dst, setDst] = useState('')
  const [domainFilter, setDomainFilter] = useState('')
  const [page, setPage] = useState(0)
  // Guided filters (selectable known values + a process search) applied to
  // the records the API returned; the exact-IP server filters above stay as
  // the advanced mode. Missing values stay "unknown" and are not filtered
  // as if they were real values.
  const [guided, setGuided] = useState(EMPTY_FLOW_FILTERS)
  const guidedOn = flowFiltersActive(guided)

  const flowsQuery = useQuery({
    queryKey: ['observed-flows', mode, hours, src, dst, page],
    queryFn: () => flowsAPI.list({
      hours,
      limit: FLOW_PAGE_SIZE,
      offset: page * FLOW_PAGE_SIZE,
      ...(src.trim() ? { src_ip: src.trim() } : {}),
      ...(dst.trim() ? { dst_ip: dst.trim() } : {}),
    }).then(r => {
      const pageFlows = (Array.isArray(r.data?.flows) ? r.data.flows : []) as FlowRecord[]
      return {
        flows: pageFlows,
        total: typeof r.data?.total === 'number' ? r.data.total : pageFlows.length,
      }
    }),
    refetchInterval: 30000,
  })
  const flows = useMemo(() => flowsQuery.data?.flows ?? [], [flowsQuery.data])
  const total = flowsQuery.data?.total ?? flows.length
  const totalPages = Math.max(1, Math.ceil(total / FLOW_PAGE_SIZE))

  // The window or result set can shrink between refreshes: never stay on an
  // empty page past the end of the known total.
  if (flowsQuery.data && page > 0 && page >= totalPages) {
    setPage(totalPages - 1)
  }

  function updateGuided(patch: Partial<typeof EMPTY_FLOW_FILTERS>) {
    setGuided(prev => ({ ...prev, ...patch }))
    setPage(0)
  }

  function clearFlowFilters() {
    setGuided(EMPTY_FLOW_FILTERS)
    setSrc('')
    setDst('')
    setDomainFilter('')
    setPage(0)
  }
  const protoOptions = useMemo(() => uniqueOptions(flows.map(flow => flow.flow_proto)), [flows])
  const directionOptions = useMemo(() => uniqueOptions(flows.map(flow => flow.direction)), [flows])
  const sensorOptions = useMemo(() => uniqueOptions(flows.map(flow => flow.flow_sensor)), [flows])
  const visible = flows.filter(flow => {
    if (!matchesFlowFilters(flow, guided)) return false
    if (mode === 'dns') {
      if (!flow.dns_qname) return false
      const q = domainFilter.trim().toLowerCase()
      if (q && !flow.dns_qname.toLowerCase().includes(q)) return false
    }
    return true
  })
  const anyFlowFilterOn = guidedOn || !!src.trim() || !!dst.trim() || (mode === 'dns' && !!domainFilter.trim())

  function endpointLabel(flow: FlowRecord): string {
    if (flow.agent_hostname) return flow.agent_hostname
    if (flow.exporter) return `exporter ${flow.exporter}`
    if (flow.agent_id) return `agent ${flow.agent_id.length > 12 ? `${flow.agent_id.slice(0, 12)}…` : flow.agent_id}`
    return 'unknown endpoint'
  }

  return (
    <div className="card overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[hsl(var(--border))] p-3">
        <div>
          <h2 className="font-semibold flex items-center gap-2">
            <ShieldAlert size={16} aria-hidden="true" /> {mode === 'dns' ? 'Observed DNS queries from endpoints' : 'Observed flows from endpoints'}
          </h2>
          <p className="text-xs text-muted-foreground">
            {mode === 'dns'
              ? 'DNS qnames attached to NETWORK_FLOW observations (resolver-log or exporter enrichment). Correlation can be heuristic; a qname is not proof of ownership or maliciousness. Pick a query to prefill a DNS rule.'
              : 'NETWORK_FLOW records sent by enrolled agents (and NetFlow exporters): 5-tuple, counters, owning process and DNS qname when available. A DNS name is a resolver observation (heuristic, may be missing), not a verdict.'}
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <select className="input text-xs" aria-label="Flow window hours" value={hours} onChange={e => { setHours(Number(e.target.value)); setPage(0) }}>
            {[1, 6, 24, 72, 168].map(value => <option key={value} value={value}>last {value}h</option>)}
          </select>
          {mode === 'firewall' ? (
            <>
              <input className="input text-xs w-32" aria-label="Filter source IP" placeholder="src IP" value={src} onChange={e => { setSrc(e.target.value); setPage(0) }} />
              <input className="input text-xs w-32" aria-label="Filter destination IP" placeholder="dst IP" value={dst} onChange={e => { setDst(e.target.value); setPage(0) }} />
            </>
          ) : (
            <input className="input text-xs w-44" aria-label="Filter DNS name" placeholder="filter domain" value={domainFilter} onChange={e => setDomainFilter(e.target.value)} />
          )}
          <button type="button" className="btn btn-ghost" onClick={() => flowsQuery.refetch()} disabled={flowsQuery.isFetching}>
            <RefreshCw size={12} className={flowsQuery.isFetching ? 'animate-spin' : undefined} aria-hidden="true" /> Refresh
          </button>
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-2 border-b border-[hsl(var(--border))] px-3 py-2" data-testid="policy-flow-filters">
        <select
          className="input text-xs w-32"
          aria-label="Filter by protocol"
          value={guided.proto}
          onChange={e => updateGuided({ proto: e.target.value })}
        >
          <option value="">Proto: all</option>
          {protoOptions.map(proto => <option key={proto} value={proto}>{proto}</option>)}
        </select>
        <select
          className="input text-xs w-36"
          aria-label="Filter by direction"
          value={guided.direction}
          onChange={e => updateGuided({ direction: e.target.value })}
        >
          <option value="">Direction: all</option>
          {directionOptions.map(direction => <option key={direction} value={direction}>{direction}</option>)}
        </select>
        <select
          className="input text-xs w-36"
          aria-label="Filter by sensor"
          value={guided.sensor}
          onChange={e => updateGuided({ sensor: e.target.value })}
        >
          <option value="">Sensor: all</option>
          {sensorOptions.map(sensor => <option key={sensor} value={sensor}>{sensor}</option>)}
        </select>
        <input
          className="input text-xs w-40"
          aria-label="Filter by owning process"
          placeholder="process contains"
          value={guided.processText}
          onChange={e => updateGuided({ processText: e.target.value })}
        />
        <label className="text-xs text-muted-foreground flex items-center gap-1.5">
          <input
            type="checkbox"
            aria-label="Show loopback flows only"
            checked={guided.loopbackOnly}
            onChange={e => updateGuided({ loopbackOnly: e.target.checked })}
          />
          Loopback only
        </label>
        <label className="text-xs text-muted-foreground flex items-center gap-1.5">
          <input
            type="checkbox"
            aria-label="Show zero-traffic flows only"
            checked={guided.zeroOnly}
            onChange={e => updateGuided({ zeroOnly: e.target.checked })}
          />
          Zero traffic only
        </label>
        {mode === 'firewall' && (
          <label className="text-xs text-muted-foreground flex items-center gap-1.5">
            <input
              type="checkbox"
              aria-label="Show flows with a DNS name only"
              checked={guided.hasDns}
              onChange={e => updateGuided({ hasDns: e.target.checked })}
            />
            With DNS name
          </label>
        )}
        {anyFlowFilterOn && (
          <button
            type="button"
            className="btn btn-ghost text-xs"
            onClick={clearFlowFilters}
          >
            <X size={12} aria-hidden="true" /> Clear filters
          </button>
        )}
        <span className="text-[11px] text-muted-foreground" role="status" aria-live="polite">
          {visible.length} of {flows.length} records{anyFlowFilterOn ? ' match the filters' : ''}
        </span>
      </div>
      {flowsQuery.isLoading ? (
        <div role="status" aria-live="polite" className="p-8 text-center text-muted-foreground">Loading flows…</div>
      ) : flowsQuery.isError ? (
        <div role="alert" className="p-8 text-center text-sm severity-text-critical flex items-center justify-center gap-2">
          <AlertTriangle size={16} aria-hidden="true" /> Flows are unavailable. <button type="button" className="btn btn-ghost" onClick={() => flowsQuery.refetch()}>Retry</button>
        </div>
      ) : flows.length === 0 ? (
        <div className="p-8 text-center text-muted-foreground text-sm">
          {mode === 'dns'
            ? 'No DNS names in this window. DNS names appear when the agent sees a resolver query or a NetFlow exporter provides them.'
            : 'No flows in this window. Start the endpoint/router profile with flows enabled; DNS names appear when the agent sees a resolver query or a NetFlow exporter provides them.'}
        </div>
      ) : visible.length === 0 ? (
        <div className="p-8 text-center text-muted-foreground text-sm">
          No flows match the current filters.{' '}
          <button
            type="button"
            className="underline"
            onClick={clearFlowFilters}
          >
            Clear filters to see all {flows.length} records.
          </button>
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-xs" data-testid={mode === 'dns' ? 'dns-flows-table' : 'policy-flows-table'}>
            <thead className="bg-[hsl(var(--secondary))] text-[10px] uppercase tracking-widest text-muted-foreground">
              <tr>
                <th className="p-3 text-left">Time</th>
                <th className="p-3 text-left">Endpoint / sensor</th>
                <th className="p-3 text-left">Source → destination</th>
                <th className="p-3 text-left">Proto / state</th>
                <th className="p-3 text-left">Bytes / packets</th>
                <th className="p-3 text-left">Process / DNS observation</th>
                <th className="p-3 text-left">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[hsl(var(--border))]">
              {visible.map((flow, index) => {
                const loopback = isLoopbackIp(flow.src_ip) || isLoopbackIp(flow.dst_ip)
                const zero = isZeroTraffic(flow)
                return (
                <tr key={`${flow.id ?? ''}-${flow.agent_id}-${flow.flow_id ?? 'flow'}-${flow.timestamp ?? ''}-${index}`}>
                  <td className="p-3 text-muted-foreground" title={flow.timestamp ?? undefined}>
                    {flow.timestamp ? new Date(flow.timestamp).toLocaleString() : 'unknown time'}
                  </td>
                  <td className="p-3">
                    <span className="block text-foreground">{endpointLabel(flow)}</span>
                    <span className="block text-muted-foreground">
                      sensor: {flowValue(flow.flow_sensor)} · direction: {flowValue(flow.direction)}
                      {flowValue(flow.direction).toLowerCase() === 'unknown' ? ' (ambiguous or not reported — not a certainty)' : ''}
                    </span>
                  </td>
                  <td className="p-3 font-mono">
                    {flowValue(flow.src_ip)}:{typeof flow.src_port === 'number' ? flow.src_port : 'unknown'} → {flowValue(flow.dst_ip)}:{typeof flow.dst_port === 'number' ? flow.dst_port : 'unknown'}
                    <span className="block mt-1 space-x-1">
                      {loopback && <span className="badge severity-badge-low">loopback</span>}
                      {zero && <span className="badge severity-badge-low">zero traffic</span>}
                      {flow.flow_truncated ? <span className="badge severity-badge-low">truncated</span> : null}
                    </span>
                  </td>
                  <td className="p-3">{flowValue(flow.flow_proto)} · {flowValue(flow.flow_state)}</td>
                  <td className="p-3">{formatFlowBytes(flow.flow_bytes)}{typeof flow.flow_packets === 'number' ? ` / ${flow.flow_packets} pkts` : ''}</td>
                  <td className="p-3">
                    <span className="block">{flowValue(flow.owner_process)}</span>
                    {flow.dns_qname && (
                      <span className="block text-[hsl(var(--primary))] font-mono">
                        <span title="DNS qname from resolver-log or exporter enrichment; correlation can be heuristic and is not proof of ownership" data-testid={mode === 'dns' ? 'flow-dns-qname' : undefined}>{flow.dns_qname}</span>
                        <span className="ml-1 font-sans text-[10px] text-muted-foreground">DNS observation (heuristic)</span>
                      </span>
                    )}
                  </td>
                  <td className="p-3">
                    <div className="flex flex-wrap gap-1">
                      {mode === 'firewall' ? (
                        <>
                          <button type="button" className="btn btn-ghost text-[11px] px-2 py-1" title="Prefill a block rule for this destination" onClick={() => onUse(flow, 'dst')}>Dst</button>
                          <button type="button" className="btn btn-ghost text-[11px] px-2 py-1" title="Prefill a block rule for this source" onClick={() => onUse(flow, 'src')}>Src</button>
                        </>
                      ) : (
                        <>
                          <button type="button" className="btn btn-ghost text-[11px] px-2 py-1" title="Prefill a DNS sinkhole rule" onClick={() => onUse(flow, 'dns')}>Sinkhole</button>
                          <button type="button" className="btn btn-ghost text-[11px] px-2 py-1" title="Prefill a DNS NXDOMAIN block rule" onClick={() => onUse(flow, 'dns_block')}>Block</button>
                        </>
                      )}
                      {onCapture && flow.agent_hostname && flow.agent_id && (
                        <button type="button" className="btn btn-ghost text-[11px] px-2 py-1" title="Open Packet Capture with this endpoint selected" onClick={() => onCapture(flow)}>
                          Capture
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
      {!flowsQuery.isLoading && !flowsQuery.isError && flows.length > 0 && (
        <div className="border-t border-[hsl(var(--border))]">
          <Pager
            page={page}
            pageSize={FLOW_PAGE_SIZE}
            itemCount={flows.length}
            total={total}
            onPage={setPage}
            testId={mode === 'dns' ? 'dns-flows-pager' : 'flows-pager'}
          />
        </div>
      )}
      <div className="border-t border-[hsl(var(--border))] px-3 py-2 text-[11px] text-muted-foreground">
        {visible.length !== flows.length
          ? `${visible.length} of ${flows.length} records on this page match the filters · `
          : ''}
        {flows.length} records on this page · page {page + 1} of {totalPages} · {total.toLocaleString()} total (limit {FLOW_PAGE_SIZE} per page). Flows are metadata only: no payload, no TLS content. A flow record is an observation, not a verdict: it does not mean the traffic is malicious. direction=unknown means loopback/ambiguous local endpoints or the source does not report direction (never guessed). DNS names come from resolver-log or exporter enrichment and can be heuristic; missing counters stay unknown, not zero.
      </div>
    </div>
  )
}

export function NetworkCoverageCard({ mode }: { mode: 'firewall' | 'dns' }) {
  const coverageQuery = useQuery({
    queryKey: ['network-coverage'],
    queryFn: () => detectionsAPI.networkCoverage().then(r => r.data),
    refetchInterval: 30000,
  })
  const section = coverageQuery.data?.[mode]
  const activeCapabilities = (section?.capabilities ?? []).filter(cap => cap.available).length

  return (
    <div data-testid={`${mode}-coverage`} className="card p-5 space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 className="font-semibold">
            {mode === 'firewall' ? 'Firewall detection coverage' : 'DNS detection coverage'}
          </h2>
          <p className="text-xs text-muted-foreground">
            Rules generated from the live Sigma, correlation and SentinelX engines, applied to ingested
            {mode === 'firewall' ? ' firewall logs' : ' DNS logs'} and agent NETWORK_FLOW metadata.
          </p>
        </div>
        <button
          type="button"
          className="btn btn-ghost"
          onClick={() => coverageQuery.refetch()}
          disabled={coverageQuery.isFetching}
          aria-label={`Refresh ${mode} coverage`}
        >
          <RefreshCw size={12} className={coverageQuery.isFetching ? 'animate-spin' : undefined} aria-hidden="true" /> Refresh
        </button>
      </div>

      {coverageQuery.isLoading ? (
        <p role="status" className="text-xs text-muted-foreground">Loading detection coverage…</p>
      ) : coverageQuery.isError || !section ? (
        <p role="alert" className="text-xs severity-text-critical">Detection coverage is unavailable.</p>
      ) : (
        <>
          <div className="flex flex-wrap gap-2 text-[11px]">
            <span className="badge severity-badge-low">{section.rule_count} detection rules</span>
            <span className="badge severity-badge-low">{section.techniques.length} MITRE techniques</span>
            <span className="badge severity-badge-low">{activeCapabilities}/{section.capabilities.length} capabilities active</span>
          </div>
          <div className="grid lg:grid-cols-2 gap-4">
            <div className="space-y-2">
              <h3 className="text-[11px] uppercase tracking-widest text-muted-foreground">Detection rules</h3>
              <ul data-testid={`${mode}-coverage-rules`} className="space-y-1.5">
                {section.rules.map(rule => (
                  <li key={`${rule.engine}-${rule.id}`} className="rounded-lg border border-[hsl(var(--border))] bg-[hsl(var(--secondary))] p-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-foreground">{rule.title}</span>
                      <span className="text-[9px] uppercase font-bold text-muted-foreground shrink-0">{rule.engine}</span>
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[10px] text-muted-foreground">
                      <span className="font-mono">{rule.id}</span>
                      {rule.mitre.map(tech => (
                        <span key={tech.id} className="font-mono text-cyan-400" title={tech.name}>{tech.id}</span>
                      ))}
                      {rule.severity && <span className="uppercase">{rule.severity}</span>}
                    </div>
                  </li>
                ))}
              </ul>
            </div>
            <div className="space-y-2">
              <h3 className="text-[11px] uppercase tracking-widest text-muted-foreground">Capabilities</h3>
              <ul data-testid={`${mode}-coverage-capabilities`} className="space-y-1.5">
                {section.capabilities.map(cap => (
                  <li key={cap.id} className="rounded-lg border border-[hsl(var(--border))] p-2">
                    <div className="flex items-start gap-2">
                      {cap.available
                        ? <CheckCircle2 size={13} className="text-emerald-400 mt-0.5 shrink-0" aria-hidden="true" />
                        : <AlertTriangle size={13} className="text-yellow-400 mt-0.5 shrink-0" aria-hidden="true" />}
                      <div className="min-w-0">
                        <p className="text-xs text-foreground">{cap.label}</p>
                        <p className="text-[10px] text-muted-foreground">{cap.detail}</p>
                      </div>
                    </div>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </>
      )}
    </div>
  )
}

export function PageMessage({ message, onDismiss }: { message: string; onDismiss: () => void }) {
  return (
    <div role="status" aria-live="polite" className="rounded-lg border border-[hsl(var(--primary)/0.3)] bg-[hsl(var(--primary)/0.08)] px-4 py-2 text-sm flex items-center justify-between gap-3">
      <span>{message}</span>
      <button type="button" aria-label="Dismiss message" onClick={onDismiss} className="btn btn-ghost px-2 py-1"><X size={12} aria-hidden="true" /></button>
    </div>
  )
}
