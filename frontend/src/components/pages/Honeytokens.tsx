import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  KeyRound, Loader2, Plus, RefreshCcw, Send, ClipboardList, Trash2, ShieldAlert, ShieldCheck,
} from 'lucide-react'
import {
  honeytokenAPI, statsAPI,
  type HoneytokenFile, type HoneytokenIncident,
} from '@/services/api'
import { asArray, cn, timeAgo } from '@/lib/utils'
import { severityClass } from '@/lib/design-tokens'
import { PermissionGate } from '@/components/common/PermissionGate'
import { useRovingList } from '@/hooks/useRovingList'

type AgentRow = {
  agent_id: string
  hostname?: string | null
  ip_address?: string | null
  os_type?: string | null
  status?: string | null
  is_demo?: boolean
}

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

function stateBadge(state: string): string {
  if (state === 'active') return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
  if (state === 'lost') return 'border-red-500/30 bg-red-500/10 text-red-300'
  return 'border-[hsl(var(--border))] bg-[hsl(var(--secondary))] text-[hsl(var(--muted-foreground))]'
}

export default function Honeytokens() {
  const qc = useQueryClient()
  const [selectedAgentId, setSelectedAgentId] = useState('')
  const [profileChoice, setProfileChoice] = useState<'windows' | 'linux' | null>(null)
  const [modeChoice, setModeChoice] = useState<'defense' | 'lab'>('defense')
  const [selectedFileId, setSelectedFileId] = useState<string | null>(null)
  const [msg, setMsg] = useState('')
  const [error, setError] = useState('')

  const agentsQuery = useQuery({
    queryKey: ['agents'],
    queryFn: () => statsAPI.getAgents().then(r => asArray<AgentRow>(r.data)),
    refetchInterval: 30000,
  })
  const agents = useMemo(
    () => (agentsQuery.data ?? []).filter(agent => !agent.is_demo),
    [agentsQuery.data],
  )

  const effectiveAgentId = selectedAgentId || agents[0]?.agent_id || ''
  const effectiveAgent = agents.find(agent => agent.agent_id === effectiveAgentId)
  const autoProfile: 'windows' | 'linux' = (effectiveAgent?.os_type || '').toLowerCase().includes('win') ? 'windows' : 'linux'
  const profile = profileChoice ?? autoProfile

  const filesQuery = useQuery({
    queryKey: ['honeytoken-files', effectiveAgentId],
    queryFn: () => honeytokenAPI.listFiles({ agent_id: effectiveAgentId }).then(r => asArray<HoneytokenFile>(r.data)),
    enabled: !!effectiveAgentId,
    refetchInterval: 30000,
  })
  const incidentsQuery = useQuery({
    queryKey: ['honeytoken-incidents', effectiveAgentId],
    queryFn: () => honeytokenAPI.listIncidents({ agent_id: effectiveAgentId }).then(r => asArray<HoneytokenIncident>(r.data)),
    enabled: !!effectiveAgentId,
    refetchInterval: 30000,
  })

  const files = filesQuery.data ?? []
  const incidents = incidentsQuery.data ?? []
  const activeFiles = files.filter(file => file.state === 'active' || file.state === 'lost')
  const selectedFile = files.find(file => file.canary_id === selectedFileId) ?? null

  function invalidateAll() {
    qc.invalidateQueries({ queryKey: ['honeytoken-files'] })
    qc.invalidateQueries({ queryKey: ['honeytoken-incidents'] })
  }

  const generate = useMutation({
    mutationFn: () => honeytokenAPI.generate(effectiveAgentId, profile, modeChoice),
    onMutate: () => { setError(''); setMsg('') },
    onSuccess: (res) => {
      const rows = asArray<HoneytokenFile>(res.data)
      setMsg(`Decoy set ready: ${rows.length} files for this endpoint (existing canaries are kept).`)
      qc.invalidateQueries({ queryKey: ['honeytoken-files'] })
    },
    onError: (err: unknown) => setError(errorDetail(err)),
  })

  const distribute = useMutation({
    mutationFn: () => honeytokenAPI.distribute(effectiveAgentId),
    onMutate: () => { setError(''); setMsg('') },
    onSuccess: (res) => {
      const count = res.data?.count ?? 0
      setMsg(`Queued DECOY_INSTALL for ${count} decoy ${count === 1 ? 'file' : 'files'} on this endpoint.`)
    },
    onError: (err: unknown) => setError(errorDetail(err)),
  })

  const inventory = useMutation({
    mutationFn: () => honeytokenAPI.requestInventory(effectiveAgentId),
    onMutate: () => { setError(''); setMsg('') },
    onSuccess: (res) => {
      const count = res.data?.count ?? 0
      setMsg(`Queued DECOY_INVENTORY for ${count} decoy ${count === 1 ? 'file' : 'files'}.`)
    },
    onError: (err: unknown) => setError(errorDetail(err)),
  })

  const retire = useMutation({
    mutationFn: (canaryId: string) => honeytokenAPI.retire(canaryId),
    onMutate: () => { setError(''); setMsg('') },
    onSuccess: (res) => {
      const canaryId = res.data?.canary_id ?? retire.variables ?? ''
      setMsg(`Retired ${canaryId}. Decoy removal is queued when the endpoint queue is available.`)
      invalidateAll()
    },
    onError: (err: unknown) => setError(errorDetail(err)),
  })

  const contain = useMutation({
    mutationFn: (incidentId: number) => honeytokenAPI.containIncident(incidentId),
    onMutate: () => { setError(''); setMsg('') },
    onSuccess: (res, incidentId) => {
      const status = res.data?.containment_status || 'updated'
      setMsg(`Incident #${incidentId}: containment status is ${status}.`)
      invalidateAll()
    },
    onError: (err: unknown) => setError(errorDetail(err)),
  })

  const { containerRef, getItemProps } = useRovingList<HTMLTableSectionElement>({
    count: files.length,
    onActivate: index => {
      const file = files[index]
      if (file) setSelectedFileId(current => current === file.canary_id ? null : file.canary_id)
    },
    onEscape: () => setSelectedFileId(null),
  })

  function changeAgent(agentId: string) {
    setSelectedAgentId(agentId)
    setProfileChoice(null)
    setSelectedFileId(null)
    setMsg('')
    setError('')
  }

  function refresh() {
    qc.invalidateQueries({ queryKey: ['agents'] })
    if (effectiveAgentId) invalidateAll()
  }

  const refreshing = agentsQuery.isFetching || filesQuery.isFetching || incidentsQuery.isFetching

  return (
    <div data-testid="honeytoken-page" className="space-y-6 animate-slide-in">
      <div className="flex flex-col md:flex-row justify-between items-start md:items-end gap-4">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2 text-foreground">
            <KeyRound className="text-cyan-400" /> Honeytokens
          </h1>
          <p className="text-sm text-[hsl(var(--muted-foreground))] mt-0.5">
            Decoy credentials per endpoint. The defense profile writes realistic files with no visible marker;
            the lab profile keeps obvious markers for training. Access hits create alerts and governed
            containment proposals; containment requires an analyst or admin role.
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

      <div className="card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="font-semibold text-foreground">Endpoint decoy set</h2>
          <span className="text-[10px] uppercase tracking-widest text-[hsl(var(--muted-foreground))]">
            generation is idempotent · canaries are never re-issued after retire
          </span>
        </div>

        {agentsQuery.isLoading ? (
          <p className="text-sm text-[hsl(var(--muted-foreground))] italic">Loading endpoints…</p>
        ) : agentsQuery.isError ? (
          <p role="alert" className="text-sm text-red-300">Could not load enrolled endpoints.</p>
        ) : agents.length === 0 ? (
          <p className="rounded-lg border border-amber-500/25 bg-amber-500/10 p-3 text-sm text-amber-200">
            No enrolled endpoints. Enroll an agent before generating or distributing decoys.
          </p>
        ) : (
          <>
            <div className="grid md:grid-cols-4 gap-3 items-end">
              <label className="block text-xs font-semibold uppercase tracking-widest text-[hsl(var(--muted-foreground))]">
                Endpoint
                <select
                  data-testid="honeytoken-agent"
                  className="input mt-1 w-full normal-case tracking-normal font-normal"
                  value={effectiveAgentId}
                  onChange={event => changeAgent(event.target.value)}
                >
                  {agents.map(agent => (
                    <option key={agent.agent_id} value={agent.agent_id}>
                      {agent.hostname || agent.agent_id} · {agent.os_type || 'unknown OS'} · {agent.status || 'unknown'}
                    </option>
                  ))}
                </select>
              </label>
              <label className="block text-xs font-semibold uppercase tracking-widest text-[hsl(var(--muted-foreground))]">
                Decoy profile
                <select
                  data-testid="honeytoken-profile"
                  className="input mt-1 w-full normal-case tracking-normal font-normal"
                  value={profile}
                  onChange={event => setProfileChoice(event.target.value === 'windows' ? 'windows' : 'linux')}
                >
                  <option value="windows">Windows (%USERPROFILE% paths)</option>
                  <option value="linux">Linux (home paths)</option>
                </select>
              </label>
              <label className="block text-xs font-semibold uppercase tracking-widest text-[hsl(var(--muted-foreground))]">
                Content mode
                <select
                  data-testid="honeytoken-mode"
                  className="input mt-1 w-full normal-case tracking-normal font-normal"
                  value={modeChoice}
                  onChange={event => setModeChoice(event.target.value === 'lab' ? 'lab' : 'defense')}
                >
                  <option value="defense">Defense (realistic, no marker)</option>
                  <option value="lab">Lab (visible marker, test only)</option>
                </select>
              </label>
              <div className="flex flex-wrap items-center gap-2">
                <PermissionGate perms={['triage']} reason="Requires analyst or admin role">
                  <button
                    type="button"
                    data-testid="honeytoken-generate"
                    className="btn btn-primary py-1.5 px-3 text-xs"
                    disabled={!effectiveAgentId || generate.isPending}
                    onClick={() => generate.mutate()}
                  >
                    {generate.isPending ? <Loader2 className="animate-spin" size={13} /> : <Plus size={13} />}
                    Generate decoys
                  </button>
                </PermissionGate>
                <PermissionGate perms={['triage']} reason="Requires analyst or admin role">
                  <button
                    type="button"
                    data-testid="honeytoken-distribute"
                    className="btn btn-ghost py-1.5 px-3 text-xs border border-[hsl(var(--border))]"
                    disabled={!effectiveAgentId || activeFiles.length === 0 || distribute.isPending}
                    title={activeFiles.length === 0 ? 'Generate or restore decoys first' : 'Queue DECOY_INSTALL on the endpoint'}
                    onClick={() => distribute.mutate()}
                  >
                    {distribute.isPending ? <Loader2 className="animate-spin" size={13} /> : <Send size={13} />}
                    Distribute
                  </button>
                </PermissionGate>
                <PermissionGate perms={['triage']} reason="Requires analyst or admin role">
                  <button
                    type="button"
                    data-testid="honeytoken-inventory"
                    className="btn btn-ghost py-1.5 px-3 text-xs border border-[hsl(var(--border))]"
                    disabled={!effectiveAgentId || activeFiles.length === 0 || inventory.isPending}
                    title={activeFiles.length === 0 ? 'No active decoys to inventory' : 'Queue DECOY_INVENTORY on the endpoint'}
                    onClick={() => inventory.mutate()}
                  >
                    {inventory.isPending ? <Loader2 className="animate-spin" size={13} /> : <ClipboardList size={13} />}
                    Request inventory
                  </button>
                </PermissionGate>
              </div>
            </div>
            <p className="text-[11px] text-[hsl(var(--muted-foreground))]">
              Generate creates the fixed five-file decoy set for the chosen OS profile and content mode.
              Defense content uses the organization domain and realistic file syntax with no visible canary
              marker; the agent verifies ownership by manifest and SHA-256. Existing canaries are kept.
              Distribute installs all active or lost decoys; inventory asks the agent to reconcile files that
              are missing or modified.
            </p>
          </>
        )}
      </div>

      {selectedFile && (
        <div key={selectedFile.canary_id} data-testid="honeytoken-file-detail" className="card p-4 border-cyan-500/30 bg-cyan-500/5 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-bold uppercase tracking-widest text-cyan-300">Selected decoy</span>
            <span className="text-[11px] font-mono text-[hsl(var(--muted-foreground))]">{selectedFile.canary_id}</span>
          </div>
          <p className="text-sm font-mono text-foreground break-all">{selectedFile.path}</p>
          <p className="text-[11px] text-[hsl(var(--muted-foreground))]">
            Kind: {selectedFile.kind} · Mode: {selectedFile.mode ?? 'defense'} · State: {selectedFile.state} ·
            Mechanism: {selectedFile.mechanism} · Decoy user: {selectedFile.decoy_username}
          </p>
          <p className="text-[11px] font-mono text-slate-300 break-all">SHA-256: {selectedFile.sha256}</p>
          <p className="text-[11px] text-[hsl(var(--muted-foreground))]">
            Created: {selectedFile.created_at ? timeAgo(selectedFile.created_at) : '—'} ·
            Updated: {selectedFile.updated_at ? timeAgo(selectedFile.updated_at) : '—'}
          </p>
        </div>
      )}

      <div className="card overflow-hidden">
        <div className="px-4 py-3 border-b border-[hsl(var(--border))] flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-bold text-foreground flex items-center gap-2">
            <KeyRound size={15} className="text-cyan-400" /> Decoy registry
            <span className="text-xs font-normal text-[hsl(var(--muted-foreground))]">({files.length})</span>
          </h2>
          <span className="text-[10px] text-[hsl(var(--muted-foreground))]">↑/↓ select · Enter reads · Esc closes</span>
        </div>
        {filesQuery.isLoading ? (
          <p className="p-8 text-center text-sm text-[hsl(var(--muted-foreground))] italic">Loading decoys…</p>
        ) : filesQuery.isError ? (
          <p role="alert" className="p-6 text-sm text-red-300">{errorDetail(filesQuery.error)}</p>
        ) : !effectiveAgentId ? (
          <p className="p-8 text-center text-sm text-[hsl(var(--muted-foreground))] italic">Select an endpoint to view its decoy set.</p>
        ) : files.length === 0 ? (
          <p className="p-8 text-center text-sm text-[hsl(var(--muted-foreground))] italic">
            No decoys generated for this endpoint yet.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs" data-testid="honeytoken-files">
              <thead className="bg-[hsl(var(--secondary))] text-[hsl(var(--muted-foreground))] uppercase tracking-widest text-[10px]">
                <tr>
                  <th className="text-left px-4 py-2 font-bold">Path</th>
                  <th className="text-left px-4 py-2 font-bold">Kind</th>
                  <th className="text-left px-4 py-2 font-bold">State</th>
                  <th className="text-left px-4 py-2 font-bold">Mechanism</th>
                  <th className="text-right px-4 py-2 font-bold">Action</th>
                </tr>
              </thead>
              <tbody ref={containerRef}>
                {files.map((file, index) => (
                  <tr
                    key={file.canary_id}
                    {...getItemProps(index)}
                    onClick={() => setSelectedFileId(current => current === file.canary_id ? null : file.canary_id)}
                    aria-selected={selectedFileId === file.canary_id}
                    className={cn(
                      'border-t border-[hsl(var(--border))] cursor-pointer hover:bg-[hsl(var(--secondary)/0.4)]',
                      selectedFileId === file.canary_id && 'bg-[hsl(var(--primary)/0.08)]',
                    )}
                  >
                    <td className="px-4 py-2.5 font-mono text-slate-200 break-all">{file.path}</td>
                    <td className="px-4 py-2.5 text-slate-300 whitespace-nowrap">{file.kind}</td>
                    <td className="px-4 py-2.5 whitespace-nowrap">
                      <span className={cn('text-[9px] font-bold uppercase tracking-widest px-1.5 py-0.5 rounded border', stateBadge(file.state))}>
                        {file.state}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 text-slate-400 whitespace-nowrap">{file.mechanism}</td>
                    <td className="px-4 py-2.5 text-right whitespace-nowrap">
                      <PermissionGate perms={['triage']} reason="Requires analyst or admin role">
                        <button
                          type="button"
                          className="btn btn-ghost py-1 px-2 text-[11px]"
                          aria-label={`Retire ${file.path}`}
                          disabled={file.state === 'retired' || (retire.isPending && retire.variables === file.canary_id)}
                          onClick={event => {
                            event.stopPropagation()
                            retire.mutate(file.canary_id)
                          }}
                        >
                          {retire.isPending && retire.variables === file.canary_id
                            ? <Loader2 className="animate-spin" size={12} />
                            : <Trash2 size={12} />}
                          Retire
                        </button>
                      </PermissionGate>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="card p-5 space-y-3" data-testid="honeytoken-incidents">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-bold text-foreground flex items-center gap-2">
            <ShieldAlert size={15} className="text-orange-400" /> Access incidents
            <span className="text-xs font-normal text-[hsl(var(--muted-foreground))]">({incidents.length})</span>
          </h2>
          <span className="text-[10px] uppercase tracking-widest text-[hsl(var(--muted-foreground))]">
            scanner annotations create no proposal
          </span>
        </div>
        {incidentsQuery.isLoading ? (
          <p className="py-6 text-center text-sm text-[hsl(var(--muted-foreground))] italic">Loading incidents…</p>
        ) : incidentsQuery.isError ? (
          <p role="alert" className="text-sm text-red-300">{errorDetail(incidentsQuery.error)}</p>
        ) : !effectiveAgentId ? (
          <p className="py-4 text-center text-sm text-[hsl(var(--muted-foreground))] italic">Select an endpoint to view its incidents.</p>
        ) : incidents.length === 0 ? (
          <p className="py-4 text-center text-sm text-[hsl(var(--muted-foreground))] italic">No honeytoken incidents for this endpoint.</p>
        ) : (
          <div className="space-y-3">
            {incidents.map(incident => {
              const proposal = incident.proposal || null
              const canContain = !incident.scanner && !incident.policy_rule_id && proposal?.applyable === true
              const disabledReason = incident.scanner
                ? 'Scanner annotation: no containment proposal'
                : incident.policy_rule_id
                  ? `Containment already applied (${incident.policy_rule_id})`
                  : proposal?.applyable === false
                    ? (proposal.reason || 'Proposal is not applyable')
                    : undefined
              return (
                <div key={incident.id} className="rounded-lg border border-[hsl(var(--border))] bg-[hsl(var(--secondary))] p-4 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-xs font-mono text-cyan-400">Incident #{incident.id}</span>
                      <span className={cn(severityClass(incident.severity || 'info'), 'text-[9px] font-bold uppercase tracking-widest px-1.5 py-0.5 rounded border')}>
                        {incident.severity || 'info'}
                      </span>
                      {incident.scanner && (
                        <span className="text-[9px] font-bold uppercase tracking-widest px-1.5 py-0.5 rounded border border-[hsl(var(--border))] text-[hsl(var(--muted-foreground))]">
                          scanner annotation
                        </span>
                      )}
                      {incident.containment_status && (
                        <span className="text-[9px] font-bold uppercase tracking-widest px-1.5 py-0.5 rounded border border-amber-500/30 bg-amber-500/10 text-amber-300">
                          containment: {incident.containment_status}
                        </span>
                      )}
                    </div>
                    <span className="text-[10px] font-mono text-[hsl(var(--muted-foreground))]">
                      {incident.created_at ? timeAgo(incident.created_at) : '—'}
                    </span>
                  </div>
                  <div className="grid md:grid-cols-2 gap-x-4 gap-y-1 text-xs text-slate-300">
                    <p><span className="text-[hsl(var(--muted-foreground))]">Decoy:</span> <span className="font-mono break-all">{incident.decoy_path || '—'}</span></p>
                    <p><span className="text-[hsl(var(--muted-foreground))]">Canary:</span> <span className="font-mono">{incident.canary_id}</span></p>
                    <p><span className="text-[hsl(var(--muted-foreground))]">Process:</span> <span className="font-mono">{incident.access_process || '—'}</span></p>
                    <p><span className="text-[hsl(var(--muted-foreground))]">Mechanism:</span> {incident.access_mechanism || '—'}</p>
                  </div>
                  {proposal ? (
                    <div className="rounded border border-[hsl(var(--border))] bg-[hsl(var(--card))] p-2.5 text-xs text-slate-300 space-y-1">
                      <p><span className="text-[hsl(var(--muted-foreground))]">Proposed effect:</span> {proposal.effect || '—'}</p>
                      {proposal.applyable === false && proposal.reason && (
                        <p className="text-amber-300">Not applyable: {proposal.reason}</p>
                      )}
                      {proposal.last_error && <p className="text-red-300">Last error: {proposal.last_error}</p>}
                      {incident.policy_rule_id && (
                        <p className="font-mono text-[11px]">Policy rule: {incident.policy_rule_id}</p>
                      )}
                    </div>
                  ) : (
                    <p className="text-xs text-[hsl(var(--muted-foreground))] italic">
                      {incident.scanner ? 'Scanner read only; no containment proposal was created.' : 'No containment proposal stored.'}
                    </p>
                  )}
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-[10px] font-mono text-[hsl(var(--muted-foreground))]">
                      {incident.alert_id ? `Alert #${incident.alert_id}` : 'No linked alert'}
                    </span>
                    <div className="flex items-center gap-2">
                      {incident.policy_rule_id && (
                        <span className="text-[10px] font-mono text-emerald-300">Contained via {incident.policy_rule_id}</span>
                      )}
                      <PermissionGate perms={['triage']} reason="Requires analyst or admin role">
                        <button
                          type="button"
                          data-testid={`honeytoken-contain-${incident.id}`}
                          className="btn btn-danger py-1.5 px-3 text-xs"
                          disabled={!canContain || (contain.isPending && contain.variables === incident.id)}
                          title={disabledReason}
                          onClick={() => contain.mutate(incident.id)}
                        >
                          {contain.isPending && contain.variables === incident.id
                            ? <Loader2 className="animate-spin" size={13} />
                            : <ShieldCheck size={13} />}
                          Contain host
                        </button>
                      </PermissionGate>
                    </div>
                  </div>
                </div>
              )
            })}
          </div>
        )}
      </div>
    </div>
  )
}
