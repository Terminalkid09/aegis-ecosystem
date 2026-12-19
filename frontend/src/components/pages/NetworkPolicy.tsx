import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  AlertTriangle, CheckCircle2, FileText, Loader2, Network, Play, Plus,
  RefreshCw, RotateCcw, ShieldAlert, X,
} from 'lucide-react'
import { flowsAPI, policyAPI, type FlowRecord, type PolicyDevice, type PolicyRule } from '@/services/api'
import { PermissionGate } from '@/components/common/PermissionGate'
import { useRovingList } from '@/hooks/useRovingList'
import { cn, timeAgo } from '@/lib/utils'

const ACTIONS = ['block', 'allow', 'sinkhole'] as const
const SELECTORS = ['ip', 'cidr', 'asn', 'domain', 'domain_suffix'] as const
const SCOPES = ['ingress', 'egress', 'both'] as const
const PROVIDERS = ['aegis_agent', 'dns_sinkhole', 'nftables', 'pfsense', 'aws_sg'] as const

const STATE_BADGE: Record<string, string> = {
  proposed: 'severity-badge-low',
  approved: 'severity-badge-medium',
  delivering: 'severity-badge-medium',
  applied: 'badge-ok',
  failed: 'severity-badge-critical',
  pending_rollback: 'severity-badge-high',
  rolled_back: 'severity-badge-info',
  expired: 'severity-badge-info',
}

const DEVICE_BADGE: Record<string, string> = {
  applied: 'badge-ok',
  pending: 'severity-badge-low',
  failed: 'severity-badge-critical',
  pending_rollback: 'severity-badge-high',
  expired: 'severity-badge-info',
}

function errorDetail(error: unknown): string {
  const detail = (error as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail)) return detail.map(item => String((item as { msg?: string })?.msg ?? item)).join('; ')
  if (error instanceof Error) return error.message
  return ''
}

function parsePorts(raw: string): number[] | null {
  const text = raw.trim()
  if (!text) return null
  const parts = text.split(',').map(value => Number(value.trim()))
  if (parts.some(value => !Number.isInteger(value) || value < 1 || value > 65535)) {
    throw new Error('Ports must be comma-separated integers between 1 and 65535')
  }
  return parts
}

function matchSummary(rule: PolicyRule): string {
  const match = rule.match ?? {}
  const parts: string[] = []
  if (match.src_cidr) parts.push(`src ${String(match.src_cidr)}`)
  if (match.dst_cidr) parts.push(`dst ${String(match.dst_cidr)}`)
  if (match.proto) parts.push(String(match.proto))
  if (Array.isArray(match.src_ports) && match.src_ports.length) parts.push(`sport ${match.src_ports.join(',')}`)
  if (Array.isArray(match.dst_ports) && match.dst_ports.length) parts.push(`dport ${match.dst_ports.join(',')}`)
  return parts.join(' · ')
}

type FormState = {
  action: string
  selector: string
  value: string
  scope: string
  provider: string
  target_type: string
  target: string
  src_cidr: string
  dst_cidr: string
  proto: string
  src_ports: string
  dst_ports: string
  ttl_s: number
  reason: string
  incident_id: string
  ticket_ref: string
  force_shared_ip: boolean
}

const EMPTY_FORM: FormState = {
  action: 'block', selector: 'ip', value: '', scope: 'ingress', provider: 'aegis_agent',
  target_type: 'agent', target: '', src_cidr: '', dst_cidr: '', proto: 'any',
  src_ports: '', dst_ports: '', ttl_s: 3600, reason: '', incident_id: '', ticket_ref: '',
  force_shared_ip: false,
}

export default function NetworkPolicy() {
  const qc = useQueryClient()
  const [form, setForm] = useState<FormState>(EMPTY_FORM)
  const [msg, setMsg] = useState('')
  const [formError, setFormError] = useState('')
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [dryRun, setDryRun] = useState<{ ruleId: string; text: string } | null>(null)
  const [flowSrc, setFlowSrc] = useState('')
  const [flowDst, setFlowDst] = useState('')
  const [flowHours, setFlowHours] = useState(24)

  const rulesQuery = useQuery({
    queryKey: ['policy-rules'],
    queryFn: () => policyAPI.listRules().then(r => (Array.isArray(r.data) ? r.data : []) as PolicyRule[]),
    refetchInterval: 15000,
  })
  const rules = useMemo(() => rulesQuery.data ?? [], [rulesQuery.data])
  const selected = rules.find(rule => rule.id === selectedId) ?? null

  const devicesQuery = useQuery({
    queryKey: ['policy-devices', selectedId],
    queryFn: () => policyAPI.devices(selectedId as string).then(r => (Array.isArray(r.data) ? r.data : []) as PolicyDevice[]),
    enabled: !!selectedId,
  })

  const flowsQuery = useQuery({
    queryKey: ['policy-flows', flowHours, flowSrc, flowDst],
    queryFn: () => flowsAPI.list({
      hours: flowHours,
      limit: 100,
      ...(flowSrc.trim() ? { src_ip: flowSrc.trim() } : {}),
      ...(flowDst.trim() ? { dst_ip: flowDst.trim() } : {}),
    }).then(r => (Array.isArray(r.data?.flows) ? r.data.flows : []) as FlowRecord[]),
    refetchInterval: 30000,
  })
  const flows = useMemo(() => flowsQuery.data ?? [], [flowsQuery.data])

  const createMut = useMutation({
    mutationFn: (payload: Record<string, unknown>) => policyAPI.createRule(payload),
    onSuccess: () => {
      setMsg('Rule proposed. It needs admin approval before it can be applied.')
      setFormError('')
      setForm(prev => ({ ...prev, value: '', reason: '', src_cidr: '', dst_cidr: '', src_ports: '', dst_ports: '' }))
      qc.invalidateQueries({ queryKey: ['policy-rules'] })
    },
    onError: (error: unknown) => {
      setMsg('')
      setFormError(errorDetail(error) || 'Could not create the rule.')
    },
  })

  const actionMut = useMutation({
    mutationFn: async ({ kind, id }: { kind: 'approve' | 'apply' | 'rollback'; id: string }) => {
      if (kind === 'approve') return policyAPI.approve(id)
      if (kind === 'apply') return policyAPI.apply(id)
      return policyAPI.rollback(id)
    },
    onSuccess: (_data, variables) => {
      setMsg(`Rule ${variables.id}: ${variables.kind} requested.`)
      qc.invalidateQueries({ queryKey: ['policy-rules'] })
      qc.invalidateQueries({ queryKey: ['policy-devices', variables.id] })
    },
    onError: (error: unknown) => setMsg(errorDetail(error) || 'Action failed.'),
  })

  const dryRunMut = useMutation({
    mutationFn: (id: string) => policyAPI.dryRun(id).then(r => ({ ruleId: id, text: String(r.data?.dry_run ?? JSON.stringify(r.data)) })),
    onSuccess: data => {
      setDryRun(data)
      setMsg(`Dry-run ready for ${data.ruleId}. Nothing was applied.`)
    },
    onError: (error: unknown) => setMsg(errorDetail(error) || 'Dry-run failed.'),
  })

  const { containerRef, getItemProps } = useRovingList<HTMLTableSectionElement>({
    count: rules.length,
    onActivate: index => {
      const rule = rules[index]
      if (rule) setSelectedId(current => current === rule.id ? null : rule.id)
    },
    onEscape: () => setSelectedId(null),
  })

  function changeProvider(provider: string) {
    setForm(prev => {
      if (provider === 'dns_sinkhole') {
        return {
          ...prev, provider, action: 'sinkhole', scope: 'both',
          selector: ['ip', 'cidr', 'asn'].includes(prev.selector) ? 'domain' : prev.selector,
        }
      }
      if (provider === 'aws_sg') {
        return { ...prev, provider, action: 'allow', scope: prev.scope === 'both' ? 'ingress' : prev.scope }
      }
      if (provider === 'aegis_agent' && prev.action === 'sinkhole') {
        return { ...prev, provider, action: 'block', selector: 'ip' }
      }
      return { ...prev, provider }
    })
  }

  function submitRule() {
    try {
      setFormError('')
      const value = form.value.trim()
      const reason = form.reason.trim()
      if (!value) throw new Error('Value is required (for example 192.0.2.10, 10.0.0.0/8 or example.com).')
      if (reason.length < 8) throw new Error('Reason is required and must be at least 8 characters.')
      const ttl = Number(form.ttl_s)
      if (!Number.isInteger(ttl) || ttl < 60 || ttl > 604800) {
        throw new Error('TTL must be an integer between 60 and 604800 seconds.')
      }
      const payload: Record<string, unknown> = {
        action: form.action,
        selector: form.selector,
        value,
        scope: form.scope,
        provider: form.provider,
        ttl_s: ttl,
        reason,
        incident_id: form.incident_id.trim() || null,
        ticket_ref: form.ticket_ref.trim() || null,
        force_shared_ip: form.force_shared_ip,
      }
      if (form.provider === 'aegis_agent') {
        if (!form.target.trim()) throw new Error('An agent or group target is required for provider aegis_agent.')
        payload.target_type = form.target_type
        payload.target = form.target.trim()
      }
      if (form.provider !== 'dns_sinkhole') {
        const match: Record<string, unknown> = {}
        if (form.src_cidr.trim()) match.src_cidr = form.src_cidr.trim()
        if (form.dst_cidr.trim()) match.dst_cidr = form.dst_cidr.trim()
        if (form.proto !== 'any') match.proto = form.proto
        const srcPorts = parsePorts(form.src_ports)
        const dstPorts = parsePorts(form.dst_ports)
        if (srcPorts) match.src_ports = srcPorts
        if (dstPorts) match.dst_ports = dstPorts
        if (Object.keys(match).length) payload.match = match
      }
      createMut.mutate(payload)
    } catch (error: unknown) {
      setFormError(error instanceof Error ? error.message : 'Invalid rule.')
    }
  }

  function prefillFromFlow(flow: FlowRecord, mode: 'dst' | 'src' | 'dns') {
    setMsg('')
    setFormError('')
    if (mode === 'dns') {
      setForm({
        ...EMPTY_FORM, action: 'sinkhole', selector: 'domain', value: flow.dns_qname || '',
        scope: 'both', provider: 'dns_sinkhole', reason: 'DNS sinkhole from observed flow',
      })
      return
    }
    const ip = (mode === 'dst' ? flow.dst_ip : flow.src_ip) ?? ''
    const proto = ['tcp', 'udp', 'icmp'].includes(String(flow.flow_proto)) ? String(flow.flow_proto) : 'any'
    setForm({
      ...EMPTY_FORM,
      action: 'block',
      selector: 'ip',
      value: ip,
      scope: mode === 'dst' ? 'egress' : 'ingress',
      provider: 'aegis_agent',
      proto,
      dst_cidr: mode === 'dst' ? `${flow.dst_ip}/32` : '',
      src_cidr: mode === 'src' ? `${flow.src_ip}/32` : '',
      dst_ports: mode === 'dst' && flow.dst_port ? String(flow.dst_port) : '',
      src_ports: mode === 'src' && flow.src_port ? String(flow.src_port) : '',
      reason: `Block ${mode === 'dst' ? 'destination' : 'source'} from observed flow`,
    })
  }

  return (
    <div className="space-y-5 animate-slide-in">
      <div className="flex flex-col md:flex-row justify-between gap-4">
        <div>
          <h1 className="page-title flex items-center gap-2">
            <ShieldAlert className="text-[hsl(var(--primary))]" aria-hidden="true" /> Firewall &amp; DNS Policy
          </h1>
          <p className="page-subtitle mt-0.5">
            Rules are data: propose, approve, dry-run, apply with a TTL and roll back. Devices report what they applied; agents supply flows and DNS names.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <span className="text-xs text-muted-foreground" role="status" aria-live="polite">
            {rules.length} rules · {rules.filter(rule => rule.state === 'applied').length} applied
          </span>
          <button type="button" onClick={() => { rulesQuery.refetch(); flowsQuery.refetch() }} className="btn btn-ghost" disabled={rulesQuery.isFetching || flowsQuery.isFetching}>
            <RefreshCw size={14} className={rulesQuery.isFetching || flowsQuery.isFetching ? 'animate-spin' : undefined} aria-hidden="true" /> Refresh
          </button>
        </div>
      </div>

      {msg && (
        <div role="status" aria-live="polite" className="rounded-lg border border-[hsl(var(--primary)/0.3)] bg-[hsl(var(--primary)/0.08)] px-4 py-2 text-sm flex items-center justify-between gap-3">
          <span>{msg}</span>
          <button type="button" aria-label="Dismiss message" onClick={() => setMsg('')} className="btn btn-ghost px-2 py-1"><X size={12} aria-hidden="true" /></button>
        </div>
      )}

      <div className="card p-5 space-y-4">
        <div className="flex items-center gap-2">
          <Plus size={16} aria-hidden="true" className="text-[hsl(var(--primary))]" />
          <h2 className="font-semibold">New rule</h2>
        </div>
        <div className="grid md:grid-cols-4 gap-3">
          <label className="text-xs text-muted-foreground space-y-1">
            <span>Action</span>
            <select className="input w-full" aria-label="Action" value={form.action} onChange={e => setForm(prev => ({ ...prev, action: e.target.value }))}>
              {ACTIONS.map(action => <option key={action} value={action}>{action}</option>)}
            </select>
          </label>
          <label className="text-xs text-muted-foreground space-y-1">
            <span>Selector</span>
            <select className="input w-full" aria-label="Selector" value={form.selector} onChange={e => setForm(prev => ({ ...prev, selector: e.target.value }))}>
              {SELECTORS.map(selector => <option key={selector} value={selector}>{selector}</option>)}
            </select>
          </label>
          <label className="text-xs text-muted-foreground space-y-1 md:col-span-2">
            <span>Value</span>
            <input className="input w-full" aria-label="Rule value" placeholder="192.0.2.10 · 10.0.0.0/8 · AS13335 · example.com" value={form.value} onChange={e => setForm(prev => ({ ...prev, value: e.target.value }))} />
          </label>
          <label className="text-xs text-muted-foreground space-y-1">
            <span>Scope</span>
            <select className="input w-full" aria-label="Scope" value={form.scope} onChange={e => setForm(prev => ({ ...prev, scope: e.target.value }))}>
              {SCOPES.map(scope => <option key={scope} value={scope}>{scope}</option>)}
            </select>
          </label>
          <label className="text-xs text-muted-foreground space-y-1">
            <span>Provider</span>
            <select className="input w-full" aria-label="Provider" value={form.provider} onChange={e => changeProvider(e.target.value)}>
              {PROVIDERS.map(provider => <option key={provider} value={provider}>{provider}</option>)}
            </select>
          </label>
          <label className="text-xs text-muted-foreground space-y-1">
            <span>TTL seconds (60–604800)</span>
            <input className="input w-full" aria-label="TTL seconds" type="number" min={60} max={604800} value={form.ttl_s} onChange={e => setForm(prev => ({ ...prev, ttl_s: Number(e.target.value) }))} />
          </label>
          <label className="text-xs text-muted-foreground space-y-1">
            <span>Ticket / incident (optional)</span>
            <input className="input w-full" aria-label="Ticket reference" placeholder="INC-1234" value={form.ticket_ref} onChange={e => setForm(prev => ({ ...prev, ticket_ref: e.target.value }))} />
          </label>
        </div>

        {form.provider === 'aegis_agent' && (
          <div className="grid md:grid-cols-4 gap-3">
            <label className="text-xs text-muted-foreground space-y-1">
              <span>Target type</span>
              <select className="input w-full" aria-label="Target type" value={form.target_type} onChange={e => setForm(prev => ({ ...prev, target_type: e.target.value }))}>
                <option value="agent">agent</option>
                <option value="group">group</option>
              </select>
            </label>
            <label className="text-xs text-muted-foreground space-y-1 md:col-span-3">
              <span>Target (agent UUID, hostname or group)</span>
              <input className="input w-full" aria-label="Target agent or group" placeholder="pc-01 or endpoint group" value={form.target} onChange={e => setForm(prev => ({ ...prev, target: e.target.value }))} />
            </label>
          </div>
        )}

        {form.provider !== 'dns_sinkhole' && (
          <div className="grid md:grid-cols-5 gap-3">
            <label className="text-xs text-muted-foreground space-y-1">
              <span>Source CIDR (match)</span>
              <input className="input w-full" aria-label="Source CIDR" placeholder="10.0.0.5/32" value={form.src_cidr} onChange={e => setForm(prev => ({ ...prev, src_cidr: e.target.value }))} />
            </label>
            <label className="text-xs text-muted-foreground space-y-1">
              <span>Destination CIDR (match)</span>
              <input className="input w-full" aria-label="Destination CIDR" placeholder="203.0.113.0/24" value={form.dst_cidr} onChange={e => setForm(prev => ({ ...prev, dst_cidr: e.target.value }))} />
            </label>
            <label className="text-xs text-muted-foreground space-y-1">
              <span>Protocol</span>
              <select className="input w-full" aria-label="Protocol" value={form.proto} onChange={e => setForm(prev => ({ ...prev, proto: e.target.value }))}>
                {['any', 'tcp', 'udp', 'icmp'].map(proto => <option key={proto} value={proto}>{proto}</option>)}
              </select>
            </label>
            <label className="text-xs text-muted-foreground space-y-1">
              <span>Source ports</span>
              <input className="input w-full" aria-label="Source ports" placeholder="1024, 8443" value={form.src_ports} onChange={e => setForm(prev => ({ ...prev, src_ports: e.target.value }))} />
            </label>
            <label className="text-xs text-muted-foreground space-y-1">
              <span>Destination ports</span>
              <input className="input w-full" aria-label="Destination ports" placeholder="443, 53" value={form.dst_ports} onChange={e => setForm(prev => ({ ...prev, dst_ports: e.target.value }))} />
            </label>
          </div>
        )}
        {form.provider === 'dns_sinkhole' && (
          <p className="text-xs text-muted-foreground">DNS sinkhole writes one dnsmasq snippet per rule for a domain or domain_suffix. It uses action sinkhole and scope both.</p>
        )}
        {form.provider === 'aws_sg' && (
          <p className="text-xs text-muted-foreground">AWS security groups are allow-only: use action allow with ingress or egress and explicit CIDRs/ports.</p>
        )}

        <div className="grid md:grid-cols-3 gap-3">
          <label className="text-xs text-muted-foreground space-y-1 md:col-span-2">
            <span>Reason (min 8 characters)</span>
            <input className="input w-full" aria-label="Reason" placeholder="Block command-and-control address from incident INC-1234" value={form.reason} onChange={e => setForm(prev => ({ ...prev, reason: e.target.value }))} />
          </label>
          <label className="text-xs text-muted-foreground space-y-1">
            <span>Incident ID (optional)</span>
            <input className="input w-full" aria-label="Incident ID" placeholder="INC-1234" value={form.incident_id} onChange={e => setForm(prev => ({ ...prev, incident_id: e.target.value }))} />
          </label>
        </div>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <label className="text-xs text-muted-foreground flex items-center gap-2">
            <input type="checkbox" aria-label="Override shared infrastructure refusal" checked={form.force_shared_ip} onChange={e => setForm(prev => ({ ...prev, force_shared_ip: e.target.checked }))} />
            Override shared/CDN refusal (audited)
          </label>
          <PermissionGate perms={['rules']}>
            <button type="button" className="btn btn-primary" onClick={submitRule} disabled={createMut.isPending}>
              {createMut.isPending ? <Loader2 size={14} className="animate-spin" aria-hidden="true" /> : <Plus size={14} aria-hidden="true" />} Propose rule
            </button>
          </PermissionGate>
        </div>
        {formError && <p role="alert" className="text-xs severity-text-critical">{formError}</p>}
      </div>

      {selected && (
        <div data-testid="policy-rule-detail" className="card p-4 space-y-3 border-[hsl(var(--primary)/0.3)] bg-[hsl(var(--primary)/0.04)]">
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div>
              <p className="text-xs font-bold uppercase tracking-widest text-[hsl(var(--primary))]">
                {selected.action} {selected.selector}={selected.value}
              </p>
              <p className="text-[11px] font-mono text-muted-foreground">{selected.id} · created by {selected.created_by} · {selected.created_at ? timeAgo(selected.created_at) : 'unknown time'}</p>
            </div>
            <span className={cn('badge', STATE_BADGE[selected.state] ?? 'severity-badge-low')}>{selected.state}</span>
          </div>
          <p className="text-sm">{selected.reason}</p>
          <div className="grid md:grid-cols-3 gap-2 text-xs text-muted-foreground">
            <span>Provider: {selected.provider}{selected.target ? ` → ${selected.target_type || 'target'}:${selected.target}` : ''}</span>
            <span>Scope: {selected.scope} · TTL {selected.ttl_s}s · expires {selected.expires_at ? new Date(selected.expires_at).toLocaleString() : 'not applied'}</span>
            <span>Match: {matchSummary(selected) || 'selector only'}</span>
          </div>
          {selected.last_error && <p role="alert" className="text-xs severity-text-critical">Last error: {selected.last_error}</p>}

          <div className="flex flex-wrap gap-2">
            <button type="button" className="btn btn-ghost text-xs" onClick={() => dryRunMut.mutate(selected.id)} disabled={dryRunMut.isPending}>
              {dryRunMut.isPending ? <Loader2 size={12} className="animate-spin" aria-hidden="true" /> : <FileText size={12} aria-hidden="true" />} Dry-run
            </button>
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
                    <span className="font-mono">{device.device_id}</span>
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
          <h2 className="font-semibold flex items-center gap-2"><Network size={16} aria-hidden="true" /> Rules</h2>
          <span className="text-xs text-muted-foreground">Approval and TTL are mandatory. A rule the device did not apply is shown as pending or failed.</span>
        </div>
        {rulesQuery.isLoading ? (
          <div role="status" aria-live="polite" className="p-8 text-center text-muted-foreground">Loading rules…</div>
        ) : rulesQuery.isError ? (
          <div role="alert" className="p-8 text-center text-sm severity-text-critical flex items-center justify-center gap-2">
            <AlertTriangle size={16} aria-hidden="true" /> Rules are unavailable. <button type="button" className="btn btn-ghost" onClick={() => rulesQuery.refetch()}>Retry</button>
          </div>
        ) : rules.length === 0 ? (
          <div className="p-10 text-center text-muted-foreground">No policy rules yet. Propose one above.</div>
        ) : (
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
              {rules.map((rule, index) => (
                <tr
                  key={rule.id}
                  {...getItemProps(index)}
                  aria-selected={selectedId === rule.id}
                  onClick={() => setSelectedId(current => current === rule.id ? null : rule.id)}
                  className={cn('cursor-pointer hover:bg-secondary/50', selectedId === rule.id && 'bg-[hsl(var(--primary)/0.08)]')}
                >
                  <td className="p-3"><span className={cn('badge', STATE_BADGE[rule.state] ?? 'severity-badge-low')}>{rule.state}</span></td>
                  <td className="p-3">
                    <p className="font-semibold text-foreground">{rule.action} {rule.selector}</p>
                    <p className="font-mono text-xs text-[hsl(var(--primary))]">{rule.value}</p>
                  </td>
                  <td className="p-3 text-xs">{rule.provider}{rule.target ? ` → ${rule.target}` : ''}</td>
                  <td className="p-3 text-xs text-muted-foreground">{rule.scope}{matchSummary(rule) ? ` · ${matchSummary(rule)}` : ''}</td>
                  <td className="p-3 text-xs">{rule.ttl_s}s{rule.expires_at ? <span className="block text-muted-foreground">{new Date(rule.expires_at).toLocaleString()}</span> : null}</td>
                  <td className="p-3 text-xs text-muted-foreground truncate max-w-xs">{rule.reason}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <div className="card overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[hsl(var(--border))] p-3">
          <div>
            <h2 className="font-semibold flex items-center gap-2"><ShieldAlert size={16} aria-hidden="true" /> Flows &amp; DNS from agents</h2>
            <p className="text-xs text-muted-foreground">NETWORK_FLOW records sent by enrolled agents (and NetFlow exporters): 5-tuple, counters, owning process and DNS qname when available.</p>
          </div>
          <div className="flex flex-wrap gap-2">
            <select className="input text-xs" aria-label="Flow window hours" value={flowHours} onChange={e => setFlowHours(Number(e.target.value))}>
              {[1, 6, 24, 72, 168].map(hours => <option key={hours} value={hours}>last {hours}h</option>)}
            </select>
            <input className="input text-xs w-32" aria-label="Filter source IP" placeholder="src IP" value={flowSrc} onChange={e => setFlowSrc(e.target.value)} />
            <input className="input text-xs w-32" aria-label="Filter destination IP" placeholder="dst IP" value={flowDst} onChange={e => setFlowDst(e.target.value)} />
            <button type="button" className="btn btn-ghost" onClick={() => flowsQuery.refetch()} disabled={flowsQuery.isFetching}>
              <RefreshCw size={12} className={flowsQuery.isFetching ? 'animate-spin' : undefined} aria-hidden="true" /> Refresh
            </button>
          </div>
        </div>
        {flowsQuery.isLoading ? (
          <div role="status" aria-live="polite" className="p-8 text-center text-muted-foreground">Loading flows…</div>
        ) : flowsQuery.isError ? (
          <div role="alert" className="p-8 text-center text-sm severity-text-critical flex items-center justify-center gap-2">
            <AlertTriangle size={16} aria-hidden="true" /> Flows are unavailable. <button type="button" className="btn btn-ghost" onClick={() => flowsQuery.refetch()}>Retry</button>
          </div>
        ) : flows.length === 0 ? (
          <div className="p-8 text-center text-muted-foreground text-sm">
            No flows in this window. Start the endpoint/router profile with flows enabled; DNS names appear when the agent sees a resolver query or a NetFlow exporter provides them.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs" data-testid="policy-flows-table">
              <thead className="bg-[hsl(var(--secondary))] text-[10px] uppercase tracking-widest text-muted-foreground">
                <tr>
                  <th className="p-3 text-left">Time</th>
                  <th className="p-3 text-left">Sensor / direction</th>
                  <th className="p-3 text-left">Source → destination</th>
                  <th className="p-3 text-left">Proto / state</th>
                  <th className="p-3 text-left">Bytes / packets</th>
                  <th className="p-3 text-left">Process / DNS</th>
                  <th className="p-3 text-left">Use in rule</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[hsl(var(--border))]">
                {flows.map(flow => (
                  <tr key={`${flow.agent_id}-${flow.flow_id ?? flow.id}-${flow.timestamp}`}>
                    <td className="p-3 text-muted-foreground">{flow.timestamp ? new Date(flow.timestamp).toLocaleString() : '—'}</td>
                    <td className="p-3">{flow.flow_sensor || 'unknown'} · {flow.direction || 'unknown'}</td>
                    <td className="p-3 font-mono">
                      {flow.src_ip}:{flow.src_port ?? '*'} → {flow.dst_ip}:{flow.dst_port ?? '*'}
                      {flow.flow_truncated ? <span className="ml-1 badge severity-badge-low">truncated</span> : null}
                    </td>
                    <td className="p-3">{flow.flow_proto || '—'} · {flow.flow_state || '—'}</td>
                    <td className="p-3">{flow.flow_bytes ?? 0} / {flow.flow_packets ?? 0}</td>
                    <td className="p-3">
                      <span className="block">{flow.owner_process || 'unknown process'}</span>
                      {flow.dns_qname && <span className="block text-[hsl(var(--primary))] font-mono">{flow.dns_qname}</span>}
                    </td>
                    <td className="p-3">
                      <div className="flex flex-wrap gap-1">
                        <button type="button" className="btn btn-ghost text-[11px] px-2 py-1" title="Prefill a block rule for this destination" onClick={() => prefillFromFlow(flow, 'dst')}>Dst</button>
                        <button type="button" className="btn btn-ghost text-[11px] px-2 py-1" title="Prefill a block rule for this source" onClick={() => prefillFromFlow(flow, 'src')}>Src</button>
                        {flow.dns_qname && (
                          <button type="button" className="btn btn-ghost text-[11px] px-2 py-1" title="Prefill a DNS sinkhole rule" onClick={() => prefillFromFlow(flow, 'dns')}>DNS</button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="border-t border-[hsl(var(--border))] px-3 py-2 text-[11px] text-muted-foreground">
          {flows.length} records shown (limit 100). Flows are metadata only: no payload, no TLS content.
        </div>
      </div>
    </div>
  )
}
