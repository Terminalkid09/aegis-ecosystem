import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Globe, Loader2, Plus, RefreshCw, ShieldAlert } from 'lucide-react'
import { dnsAPI, type FlowRecord, type PolicyRule } from '@/services/api'
import { PermissionGate } from '@/components/common/PermissionGate'
import { useAppStore } from '@/store/appStore'
import { errorDetail } from '@/lib/policy'
import { NetworkCoverageCard, ObservedFlowsCard, PageMessage, RuleListSection } from './policyShared'

type DnsForm = {
  action: 'sinkhole' | 'block'
  selector: 'domain' | 'domain_suffix'
  value: string
  ttl_s: number
  reason: string
  incident_id: string
  ticket_ref: string
}

const EMPTY_FORM: DnsForm = {
  action: 'sinkhole', selector: 'domain', value: '', ttl_s: 3600,
  reason: '', incident_id: '', ticket_ref: '',
}

export default function DnsPolicy() {
  const qc = useQueryClient()
  const setCurrentPage = useAppStore(s => s.setCurrentPage)
  const setCaptureAgentId = useAppStore(s => s.setCaptureAgentId)
  const [form, setForm] = useState<DnsForm>(EMPTY_FORM)
  const [msg, setMsg] = useState('')
  const [formError, setFormError] = useState('')
  const [selectedId, setSelectedId] = useState<string | null>(null)

  const rulesQuery = useQuery({
    queryKey: ['dns-rules'],
    queryFn: () => dnsAPI.listRules().then(r => (Array.isArray(r.data) ? r.data : []) as PolicyRule[]),
    refetchInterval: 15000,
  })
  const rules = useMemo(() => rulesQuery.data ?? [], [rulesQuery.data])

  const createMut = useMutation({
    mutationFn: (payload: Record<string, unknown>) => dnsAPI.createRule(payload),
    onSuccess: () => {
      setMsg('DNS rule proposed. It needs admin approval before it can be applied.')
      setFormError('')
      setForm(prev => ({
        ...prev, value: '', reason: '', incident_id: '', ticket_ref: '',
      }))
      qc.invalidateQueries({ queryKey: ['dns-rules'] })
    },
    onError: (error: unknown) => {
      setMsg('')
      setFormError(errorDetail(error) || 'Could not create the DNS rule.')
    },
  })

  function submitRule() {
    try {
      setFormError('')
      const value = form.value.trim().toLowerCase()
      const reason = form.reason.trim()
      if (!value) throw new Error('Domain is required (for example ads.example or malware.example).')
      if (reason.length < 8) throw new Error('Reason is required and must be at least 8 characters.')
      const ttl = Number(form.ttl_s)
      if (!Number.isInteger(ttl) || ttl < 60 || ttl > 604800) {
        throw new Error('TTL must be an integer between 60 and 604800 seconds.')
      }
      createMut.mutate({
        action: form.action,
        selector: form.selector,
        value,
        scope: 'both',
        provider: 'dns_sinkhole',
        ttl_s: ttl,
        reason,
        incident_id: form.incident_id.trim() || null,
        ticket_ref: form.ticket_ref.trim() || null,
      })
    } catch (error: unknown) {
      setFormError(error instanceof Error ? error.message : 'Invalid DNS rule.')
    }
  }

  function prefillFromDomain(qname: string, action: 'sinkhole' | 'block') {
    if (!qname) return
    setMsg('')
    setFormError('')
    setForm(prev => ({
      ...EMPTY_FORM,
      action,
      selector: 'domain',
      value: qname,
      ttl_s: prev.ttl_s,
      reason: `${action === 'block' ? 'Block' : 'Sinkhole'} ${qname} from observed DNS query`,
    }))
  }

  function openCapture(flow: FlowRecord) {
    if (!flow.agent_id) return
    setCaptureAgentId(flow.agent_id)
    setCurrentPage('capture')
  }

  return (
    <div data-testid="dns-page" className="space-y-5 animate-slide-in">
      <div className="flex flex-col md:flex-row justify-between gap-4">
        <div>
          <h1 className="page-title flex items-center gap-2">
            <Globe className="text-[hsl(var(--primary))]" aria-hidden="true" /> DNS Policy
          </h1>
          <p className="page-subtitle mt-0.5">
            Sinkhole or NXDOMAIN-block domains on the Aegis resolver. Rules follow the same propose, approve,
            dry-run, apply with TTL and rollback flow as firewall rules.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <span className="text-xs text-muted-foreground" role="status" aria-live="polite">
            {rules.length} rules · {rules.filter(rule => rule.state === 'applied').length} applied
          </span>
          <button type="button" onClick={() => rulesQuery.refetch()} className="btn btn-ghost" disabled={rulesQuery.isFetching}>
            <RefreshCw size={14} className={rulesQuery.isFetching ? 'animate-spin' : undefined} aria-hidden="true" /> Refresh
          </button>
        </div>
      </div>

      {msg && <PageMessage message={msg} onDismiss={() => setMsg('')} />}

      <div className="card p-5 space-y-4" data-testid="dns-rule-form">
        <div className="flex items-center gap-2">
          <Plus size={16} aria-hidden="true" className="text-[hsl(var(--primary))]" />
          <h2 className="font-semibold">New DNS rule</h2>
        </div>
        <div className="grid md:grid-cols-4 gap-3">
          <label className="text-xs text-muted-foreground space-y-1">
            <span>Action</span>
            <select
              className="input w-full"
              aria-label="DNS action"
              value={form.action}
              onChange={e => setForm(prev => ({ ...prev, action: e.target.value as DnsForm['action'] }))}
            >
              <option value="sinkhole">Sinkhole (0.0.0.0 / ::)</option>
              <option value="block">Block (NXDOMAIN)</option>
            </select>
          </label>
          <label className="text-xs text-muted-foreground space-y-1">
            <span>Selector</span>
            <select
              className="input w-full"
              aria-label="DNS selector"
              value={form.selector}
              onChange={e => setForm(prev => ({ ...prev, selector: e.target.value as DnsForm['selector'] }))}
            >
              <option value="domain">domain</option>
              <option value="domain_suffix">domain_suffix</option>
            </select>
          </label>
          <label className="text-xs text-muted-foreground space-y-1 md:col-span-2">
            <span>Domain</span>
            <input
              className="input w-full"
              aria-label="Domain"
              placeholder="ads.example or malware.example"
              value={form.value}
              onChange={e => setForm(prev => ({ ...prev, value: e.target.value }))}
            />
          </label>
        </div>
        <p className="text-xs text-muted-foreground">
          Sinkhole answers 0.0.0.0 / :: (dnsmasq <code>address=/domain/…</code>). Block answers NXDOMAIN for the domain
          and its subdomains (dnsmasq <code>local=/domain/</code>). Both use provider <code>dns_sinkhole</code> and scope both.
        </p>
        <div className="grid md:grid-cols-4 gap-3">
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
          <label className="text-xs text-muted-foreground space-y-1 md:col-span-2">
            <span>Reason (min 8 characters)</span>
            <input
              className="input w-full"
              aria-label="Reason"
              placeholder="Sinkhole malware domain from incident INC-1234"
              value={form.reason}
              onChange={e => setForm(prev => ({ ...prev, reason: e.target.value }))}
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
          <label className="text-xs text-muted-foreground space-y-1 md:col-span-2">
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
          <p className="text-[11px] text-muted-foreground">Rules are data: nothing is written to dnsmasq until an admin approves and applies them.</p>
          <PermissionGate perms={['rules']}>
            <button type="button" className="btn btn-primary" onClick={submitRule} disabled={createMut.isPending}>
              {createMut.isPending ? <Loader2 size={14} className="animate-spin" aria-hidden="true" /> : <Plus size={14} aria-hidden="true" />} Propose DNS rule
            </button>
          </PermissionGate>
        </div>
        {formError && <p role="alert" className="text-xs severity-text-critical">{formError}</p>}
      </div>

      <RuleListSection
        title="DNS rules"
        icon={<ShieldAlert size={16} aria-hidden="true" />}
        rules={rules}
        isLoading={rulesQuery.isLoading}
        isError={rulesQuery.isError}
        isFetching={rulesQuery.isFetching}
        onRetry={() => rulesQuery.refetch()}
        queryKey="dns-rules"
        api={dnsAPI}
        selectedId={selectedId}
        onSelect={setSelectedId}
        onMessage={setMsg}
        emptyText="No DNS rules yet. Propose one above."
      />

      <NetworkCoverageCard mode="dns" />

      <ObservedFlowsCard
        mode="dns"
        onUse={(flow, action) => {
          if (action === 'dns') prefillFromDomain(flow.dns_qname || '', 'sinkhole')
          if (action === 'dns_block') prefillFromDomain(flow.dns_qname || '', 'block')
        }}
        onCapture={openCapture}
      />
    </div>
  )
}
