import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Loader2, Network, Plus, RefreshCw, ShieldAlert } from 'lucide-react'
import { firewallAPI, type FirewallTarget, type FlowRecord, type PolicyRule } from '@/services/api'
import { PermissionGate } from '@/components/common/PermissionGate'
import { useAppStore } from '@/store/appStore'
import { errorDetail, parsePorts } from '@/lib/policy'
import { NetworkCoverageCard, ObservedFlowsCard, PageMessage, RuleListSection } from './policyShared'

const ACTIONS = ['block', 'allow'] as const
const SELECTORS = ['ip', 'cidr', 'asn'] as const
const SCOPES = ['ingress', 'egress', 'both'] as const
const PROVIDERS = [
  { value: 'aegis_agent', label: 'Endpoint agent (aegis_agent)' },
  { value: 'nftables', label: 'Brain host nftables' },
  { value: 'pfsense', label: 'pfSense API' },
  { value: 'aws_sg', label: 'AWS security group' },
] as const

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

function cidrForIp(ip: string): string {
  return ip.includes(':') ? `${ip}/128` : `${ip}/32`
}

function agentOptionLabel(agent: FirewallTarget): string {
  const name = agent.hostname?.trim() || `unnamed endpoint (${agent.agent_id.slice(0, 8)}…)`
  const details = [agent.os_type || 'unknown OS']
  if (agent.group) details.push(`group ${agent.group}`)
  if (agent.ip_address) details.push(agent.ip_address)
  if (agent.is_demo) details.push('demo')
  return `${name} · ${details.join(' · ')}`
}

export default function FirewallPolicy() {
  const qc = useQueryClient()
  const setCurrentPage = useAppStore(s => s.setCurrentPage)
  const setCaptureAgentId = useAppStore(s => s.setCaptureAgentId)
  const [form, setForm] = useState<FormState>(EMPTY_FORM)
  const [targetFallback, setTargetFallback] = useState('')
  const [msg, setMsg] = useState('')
  const [formError, setFormError] = useState('')
  const [selectedId, setSelectedId] = useState<string | null>(null)

  const rulesQuery = useQuery({
    queryKey: ['firewall-rules'],
    queryFn: () => firewallAPI.listRules().then(r => (Array.isArray(r.data) ? r.data : []) as PolicyRule[]),
    refetchInterval: 15000,
  })
  const rules = useMemo(() => rulesQuery.data ?? [], [rulesQuery.data])

  const targetsQuery = useQuery({
    queryKey: ['firewall-targets'],
    queryFn: () => firewallAPI.targets().then(r => r.data),
    refetchInterval: 30000,
  })
  const agents = useMemo(() => targetsQuery.data?.agents ?? [], [targetsQuery.data])
  const groups = targetsQuery.data?.groups ?? []

  const createMut = useMutation({
    mutationFn: (payload: Record<string, unknown>) => firewallAPI.createRule(payload),
    onSuccess: () => {
      setMsg('Firewall rule proposed. It needs admin approval before it can be applied.')
      setFormError('')
      setForm(prev => ({
        ...prev, value: '', reason: '', src_cidr: '', dst_cidr: '', src_ports: '', dst_ports: '',
        incident_id: '', ticket_ref: '',
      }))
      qc.invalidateQueries({ queryKey: ['firewall-rules'] })
    },
    onError: (error: unknown) => {
      setMsg('')
      setFormError(errorDetail(error) || 'Could not create the rule.')
    },
  })

  function changeProvider(provider: string) {
    setFormError('')
    setForm(prev => {
      if (provider === 'aws_sg') {
        return { ...prev, provider, action: 'allow', scope: prev.scope === 'both' ? 'ingress' : prev.scope }
      }
      return { ...prev, provider }
    })
  }

  function changeTargetType(targetType: string) {
    setTargetFallback('')
    setForm(prev => ({ ...prev, target_type: targetType, target: '' }))
  }

  function submitRule() {
    try {
      setFormError('')
      const value = form.value.trim()
      const reason = form.reason.trim()
      if (!value) throw new Error('Value is required (for example 192.0.2.10, 10.0.0.0/8 or AS13335).')
      if (reason.length < 8) throw new Error('Reason is required and must be at least 8 characters.')
      const ttl = Number(form.ttl_s)
      if (!Number.isInteger(ttl) || ttl < 60 || ttl > 604800) {
        throw new Error('TTL must be an integer between 60 and 604800 seconds.')
      }
      if (form.provider === 'aegis_agent' && !form.target.trim()) {
        throw new Error('Select an enrolled endpoint or a group for provider aegis_agent.')
      }
      if (form.provider === 'aws_sg' && form.scope === 'both') {
        throw new Error('AWS security groups accept ingress or egress scope only.')
      }
      if (form.scope === 'both' && ['ip', 'cidr'].includes(form.selector) && !form.src_cidr.trim() && !form.dst_cidr.trim()) {
        throw new Error('Scope both needs an explicit source CIDR or destination CIDR match.')
      }
      const action = form.provider === 'aws_sg' ? 'allow' : form.action
      const payload: Record<string, unknown> = {
        action,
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
        payload.target_type = form.target_type
        payload.target = form.target.trim()
      }
      const match: Record<string, unknown> = {}
      if (form.src_cidr.trim()) match.src_cidr = form.src_cidr.trim()
      if (form.dst_cidr.trim()) match.dst_cidr = form.dst_cidr.trim()
      if (form.proto !== 'any') match.proto = form.proto
      const srcPorts = parsePorts(form.src_ports)
      const dstPorts = parsePorts(form.dst_ports)
      if (srcPorts) match.src_ports = srcPorts
      if (dstPorts) match.dst_ports = dstPorts
      if (Object.keys(match).length) payload.match = match
      createMut.mutate(payload)
    } catch (error: unknown) {
      setFormError(error instanceof Error ? error.message : 'Invalid rule.')
    }
  }

  function prefillFromFlow(flow: FlowRecord, kind: 'dst' | 'src') {
    const ip = (kind === 'dst' ? flow.dst_ip : flow.src_ip) ?? ''
    if (!ip) {
      setFormError('This flow has no IP address to block.')
      return
    }
    setMsg('')
    setFormError('')
    const proto = ['tcp', 'udp', 'icmp'].includes(String(flow.flow_proto)) ? String(flow.flow_proto) : 'any'
    const targetId = flow.agent_id || ''
    setForm({
      ...EMPTY_FORM,
      action: 'block',
      selector: 'ip',
      value: ip,
      scope: kind === 'dst' ? 'egress' : 'ingress',
      provider: 'aegis_agent',
      target_type: 'agent',
      target: targetId,
      proto,
      dst_cidr: kind === 'dst' ? cidrForIp(ip) : '',
      src_cidr: kind === 'src' ? cidrForIp(ip) : '',
      dst_ports: kind === 'dst' && flow.dst_port ? String(flow.dst_port) : '',
      src_ports: kind === 'src' && flow.src_port ? String(flow.src_port) : '',
      reason: `Block ${kind === 'dst' ? 'destination' : 'source'} from observed flow on ${flow.agent_hostname || flow.agent_id || 'endpoint'}`,
    })
    setTargetFallback(flow.agent_hostname || (targetId ? `agent ${targetId.slice(0, 8)}…` : ''))
  }

  function openCapture(flow: FlowRecord) {
    if (!flow.agent_id) return
    setCaptureAgentId(flow.agent_id)
    setCurrentPage('capture')
  }

  const targetOptions = form.target_type === 'agent'
    ? agents.map(agent => ({ value: agent.agent_id, label: agentOptionLabel(agent) }))
    : groups.map(group => ({ value: group, label: `group ${group}` }))
  const showTargetFallback = !!form.target && !targetOptions.some(option => option.value === form.target)
  const scopes = SCOPES.filter(scope => !(form.provider === 'aws_sg' && scope === 'both'))

  return (
    <div data-testid="firewall-page" className="space-y-5 animate-slide-in">
      <div className="flex flex-col md:flex-row justify-between gap-4">
        <div>
          <h1 className="page-title flex items-center gap-2">
            <ShieldAlert className="text-[hsl(var(--primary))]" aria-hidden="true" /> Firewall Policy
          </h1>
          <p className="page-subtitle mt-0.5">
            Block or allow IP/CIDR/ASN traffic on enrolled endpoints, the Brain host, pfSense and AWS security groups.
            Endpoint targets show the enrolled hostname, OS and group.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <span className="text-xs text-muted-foreground" role="status" aria-live="polite">
            {rules.length} rules · {rules.filter(rule => rule.state === 'applied').length} applied
          </span>
          <button
            type="button"
            onClick={() => { rulesQuery.refetch(); targetsQuery.refetch() }}
            className="btn btn-ghost"
            disabled={rulesQuery.isFetching || targetsQuery.isFetching}
          >
            <RefreshCw size={14} className={rulesQuery.isFetching || targetsQuery.isFetching ? 'animate-spin' : undefined} aria-hidden="true" /> Refresh
          </button>
        </div>
      </div>

      {msg && <PageMessage message={msg} onDismiss={() => setMsg('')} />}

      <div className="card p-5 space-y-4" data-testid="firewall-rule-form">
        <div className="flex items-center gap-2">
          <Plus size={16} aria-hidden="true" className="text-[hsl(var(--primary))]" />
          <h2 className="font-semibold">New firewall rule</h2>
        </div>
        <div className="grid md:grid-cols-4 gap-3">
          <label className="text-xs text-muted-foreground space-y-1">
            <span>Action</span>
            <select
              className="input w-full"
              aria-label="Action"
              value={form.provider === 'aws_sg' ? 'allow' : form.action}
              disabled={form.provider === 'aws_sg'}
              onChange={e => setForm(prev => ({ ...prev, action: e.target.value }))}
            >
              {(form.provider === 'aws_sg' ? ['allow'] : ACTIONS).map(action => (
                <option key={action} value={action}>{action}</option>
              ))}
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
            <input
              className="input w-full"
              aria-label="Rule value"
              placeholder="192.0.2.10 · 10.0.0.0/8 · AS13335"
              value={form.value}
              onChange={e => setForm(prev => ({ ...prev, value: e.target.value }))}
            />
          </label>
          <label className="text-xs text-muted-foreground space-y-1">
            <span>Scope</span>
            <select
              className="input w-full"
              aria-label="Scope"
              value={scopes.includes(form.scope as typeof SCOPES[number]) ? form.scope : scopes[0]}
              onChange={e => setForm(prev => ({ ...prev, scope: e.target.value }))}
            >
              {scopes.map(scope => <option key={scope} value={scope}>{scope}</option>)}
            </select>
          </label>
          <label className="text-xs text-muted-foreground space-y-1">
            <span>Provider</span>
            <select className="input w-full" aria-label="Provider" value={form.provider} onChange={e => changeProvider(e.target.value)}>
              {PROVIDERS.map(provider => <option key={provider.value} value={provider.value}>{provider.label}</option>)}
            </select>
          </label>
          <label className="text-xs text-muted-foreground space-y-1">
            <span>TTL seconds (60–604800)</span>
            <input
              className="input w-full"
              aria-label="TTL seconds"
              type="number"
              min={60}
              max={604800}
              value={form.ttl_s}
              onChange={e => setForm(prev => ({ ...prev, ttl_s: Number(e.target.value) }))}
            />
          </label>
          <label className="text-xs text-muted-foreground space-y-1">
            <span>Ticket reference (optional)</span>
            <input
              className="input w-full"
              aria-label="Ticket reference"
              placeholder="INC-1234"
              value={form.ticket_ref}
              onChange={e => setForm(prev => ({ ...prev, ticket_ref: e.target.value }))}
            />
          </label>
        </div>

        {form.provider === 'aegis_agent' && (
          <div className="grid md:grid-cols-4 gap-3">
            <label className="text-xs text-muted-foreground space-y-1">
              <span>Target type</span>
              <select className="input w-full" aria-label="Target type" value={form.target_type} onChange={e => changeTargetType(e.target.value)}>
                <option value="agent">Endpoint</option>
                <option value="group">Group</option>
              </select>
            </label>
            <label className="text-xs text-muted-foreground space-y-1 md:col-span-3">
              <span>{form.target_type === 'agent' ? 'Target endpoint (hostname · OS · group · IP)' : 'Target group'}</span>
              <select
                className="input w-full"
                aria-label="Target endpoint or group"
                value={form.target}
                onChange={e => { setForm(prev => ({ ...prev, target: e.target.value })); setTargetFallback('') }}
              >
                <option value="">{form.target_type === 'agent' ? 'Select an enrolled endpoint…' : 'Select a group…'}</option>
                {showTargetFallback && form.target && (
                  <option value={form.target}>
                    {targetFallback || (form.target_type === 'group' ? `group ${form.target}` : `endpoint ${form.target.slice(0, 8)}…`)}
                  </option>
                )}
                {targetOptions.map(option => <option key={option.value} value={option.value}>{option.label}</option>)}
              </select>
              {targetsQuery.isLoading && <span className="block text-[11px]">Loading endpoints…</span>}
              {targetsQuery.isError && (
                <span className="block text-[11px] severity-text-critical">
                  Endpoint list unavailable. <button type="button" className="underline" onClick={() => targetsQuery.refetch()}>Retry</button>
                </span>
              )}
              {!targetsQuery.isLoading && !targetsQuery.isError && form.target_type === 'group' && groups.length === 0 && (
                <span className="block text-[11px]">No agent groups configured in agent metadata.</span>
              )}
            </label>
          </div>
        )}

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
        {form.provider === 'aws_sg' && (
          <p className="text-xs text-muted-foreground">
            AWS security groups are allow-only: use action allow with ingress or egress and explicit CIDRs/ports.
          </p>
        )}
        {form.provider === 'aegis_agent' && (
          <p className="text-xs text-muted-foreground">
            Endpoint rules are delivered through the authenticated command channel. Linux uses nftables; Windows accepts inbound scope only.
          </p>
        )}

        <div className="grid md:grid-cols-3 gap-3">
          <label className="text-xs text-muted-foreground space-y-1 md:col-span-2">
            <span>Reason (min 8 characters)</span>
            <input
              className="input w-full"
              aria-label="Reason"
              placeholder="Block command-and-control address from incident INC-1234"
              value={form.reason}
              onChange={e => setForm(prev => ({ ...prev, reason: e.target.value }))}
            />
          </label>
          <label className="text-xs text-muted-foreground space-y-1">
            <span>Incident ID (optional)</span>
            <input
              className="input w-full"
              aria-label="Incident ID"
              placeholder="INC-1234"
              value={form.incident_id}
              onChange={e => setForm(prev => ({ ...prev, incident_id: e.target.value }))}
            />
          </label>
        </div>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <label className="text-xs text-muted-foreground flex items-center gap-2">
            <input
              type="checkbox"
              aria-label="Override shared infrastructure refusal"
              checked={form.force_shared_ip}
              onChange={e => setForm(prev => ({ ...prev, force_shared_ip: e.target.checked }))}
            />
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

      <RuleListSection
        title="Firewall rules"
        icon={<Network size={16} aria-hidden="true" />}
        rules={rules}
        isLoading={rulesQuery.isLoading}
        isError={rulesQuery.isError}
        isFetching={rulesQuery.isFetching}
        onRetry={() => { rulesQuery.refetch(); targetsQuery.refetch() }}
        queryKey="firewall-rules"
        api={firewallAPI}
        selectedId={selectedId}
        onSelect={setSelectedId}
        onMessage={setMsg}
        emptyText="No firewall rules yet. Propose one above."
      />

      <NetworkCoverageCard mode="firewall" />

      <ObservedFlowsCard
        mode="firewall"
        onUse={(flow, action) => {
          if (action === 'dst' || action === 'src') prefillFromFlow(flow, action)
        }}
        onCapture={openCapture}
      />
    </div>
  )
}
