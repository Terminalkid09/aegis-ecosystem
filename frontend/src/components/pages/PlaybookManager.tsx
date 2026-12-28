import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Play, Trash2, Plus, Activity, BookOpen, AlertCircle, XCircle, Clock, CheckCircle2 } from 'lucide-react'
import { alertsAPI, playbookAPI, type PlaybookExecutionAction, type PlaybookExecutionRecord } from '@/services/api'
import { PermissionGate } from '@/components/common/PermissionGate'
import { cn } from '@/lib/utils'
import { useRovingList } from '@/hooks/useRovingList'
import { useAppStore } from '@/store/appStore'
import {
  canDecideApproval,
  executionStatusInfo,
  formatTimestampFull,
  remediationStatusInfo,
  remediationVerificationFields,
} from '@/lib/alertQuality'
import { apiErrorMessage } from '@/lib/apiError'

const ACTION_TYPES = ['webhook', 'block_ip', 'kill_process', 'isolate_host']

type FormAction = {
  action_type: string
  target: string
  params: string
  order: number
  autonomy: 'recommended' | 'auto'
}

function emptyForm() {
  return {
    name: '',
    description: '',
    trigger_severity: '',
    trigger_event_type: '',
    trigger_process_name: '',
    is_active: true,
    actions: [{ action_type: 'webhook', target: '', params: '{}', order: 0, autonomy: 'recommended' }] as FormAction[],
  }
}

function actorText(actor: unknown): string {
  if (!actor || typeof actor !== 'object') return 'not recorded'
  const a = actor as { id?: number | null; username?: string | null; role?: string | null }
  const bits = [
    a.username ? String(a.username) : '',
    a.role ? `(${String(a.role)})` : '',
    a.id !== undefined && a.id !== null ? `id=${String(a.id)}` : '',
  ].filter(Boolean)
  return bits.join(' ') || 'not recorded'
}

function reasonText(value: unknown): string {
  if (Array.isArray(value)) return value.map(String).join(', ')
  if (typeof value === 'string' && value.trim()) return value
  return ''
}

function statusToneClass(tone: string): string {
  if (tone === 'verified') return 'text-emerald-400'
  if (tone === 'attested') return 'text-violet-300'
  if (tone === 'rejected' || tone === 'failed') return 'text-red-400'
  if (tone === 'completed') return 'text-sky-300'
  if (tone === 'pending' || tone === 'queued') return 'text-amber-300'
  return 'text-[hsl(var(--muted-foreground))]'
}

function StatusIcon({ tone }: { tone: string }) {
  if (tone === 'verified') return <CheckCircle2 size={12} className="text-emerald-400" aria-hidden="true" />
  if (tone === 'rejected' || tone === 'failed') return <XCircle size={12} className="text-red-400" aria-hidden="true" />
  if (tone === 'pending' || tone === 'queued') return <Clock size={12} className="text-amber-300" aria-hidden="true" />
  if (tone === 'completed') return <Activity size={12} className="text-sky-300" aria-hidden="true" />
  return <AlertCircle size={12} className="text-[hsl(var(--muted-foreground))]" aria-hidden="true" />
}

export default function PlaybookManager() {
  const qc = useQueryClient()
  const userRole = useAppStore(state => state.user?.role)
  const [showForm, setShowForm] = useState(false)
  const [formError, setFormError] = useState('')
  const [selectedExecutionId, setSelectedExecutionId] = useState<number | null>(null)
  const [approvalReason, setApprovalReason] = useState('')
  const [approvalError, setApprovalError] = useState<string | null>(null)
  const [approvalNotice, setApprovalNotice] = useState<string | null>(null)
  const [form, setForm] = useState(emptyForm)

  const { data: playbooks = [], isLoading: loadingPlaybooks } = useQuery({
    queryKey: ['playbooks'],
    queryFn: () => playbookAPI.getPlaybooks().then(r => r.data || []),
  })

  const { data: executions = [], isLoading: loadingExecutions } = useQuery({
    queryKey: ['playbook-executions'],
    queryFn: () => playbookAPI.getExecutions({ limit: 20 }).then(r => r.data || []),
    refetchInterval: 4000,
  })

  const createMut = useMutation({
    mutationFn: (payload: any) => playbookAPI.createPlaybook(payload),
    onSuccess: () => {
      setShowForm(false)
      setFormError('')
      setForm(emptyForm())
      qc.invalidateQueries({ queryKey: ['playbooks'] })
    },
    onError: (err: unknown) => {
      setFormError(apiErrorMessage(err))
    },
  })

  const deleteMut = useMutation({
    mutationFn: (id: number) => playbookAPI.deletePlaybook(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['playbooks'] }),
  })

  const approvalMut = useMutation({
    mutationFn: ({ executionId, decision }: { executionId: number; decision: 'approved' | 'rejected' }) => {
      const reason = approvalReason.trim()
      return playbookAPI.decideExecution(executionId, reason ? { decision, reason } : { decision })
    },
    onSuccess: (res) => {
      const saved = res.data
      const info = executionStatusInfo(saved.status)
      setApprovalError(null)
      setApprovalReason('')
      if (saved.status === 'rejected') {
        setApprovalNotice(`Execution #${saved.id} rejected: no actions executed. The proposal was not run.`)
      } else {
        setApprovalNotice(
          `Execution #${saved.id} decision recorded: status=${saved.status} (${info.label}). `
          + 'Execution completed is not a verified remediation outcome; the alert stays unresolved until an operator attestation (or technical verification) satisfies resolution after an execution ACK.',
        )
      }
      qc.invalidateQueries({ queryKey: ['playbook-executions'] })
      qc.invalidateQueries({ queryKey: ['playbooks'] })
      if (typeof saved.alert_id === 'number') qc.invalidateQueries({ queryKey: ['alert-detail', saved.alert_id] })
    },
    onError: (err: unknown) => {
      setApprovalNotice(null)
      setApprovalError(apiErrorMessage(err))
    },
  })

  const handleCreate = () => {
    try {
      setFormError('')
      const payload = {
        ...form,
        actions: form.actions.map((a) => ({
          ...a,
          params: JSON.parse(a.params || '{}'),
        })),
      }
      createMut.mutate(payload)
    } catch {
      setFormError('Invalid JSON in params field')
    }
  }

  const handleDelete = (id: number) => {
    if (confirm('Delete this playbook?')) deleteMut.mutate(id)
  }

  const toggleExecution = (id: number) => {
    setSelectedExecutionId(current => current === id ? null : id)
    setApprovalError(null)
    setApprovalNotice(null)
    setApprovalReason('')
  }

  const { containerRef: executionsRef, getItemProps: executionItemProps } = useRovingList<HTMLDivElement>({
    count: executions.length,
    onActivate: (index) => {
      const execution = executions[index] as PlaybookExecutionRecord | undefined
      const id = execution?.id
      if (typeof id === 'number') toggleExecution(id)
    },
    onEscape: () => {
      setSelectedExecutionId(null)
      setApprovalError(null)
      setApprovalNotice(null)
      setApprovalReason('')
    },
  })

  const selectedExecution = executions.find(execution => execution.id === selectedExecutionId)
  const selectedAlertId = typeof selectedExecution?.alert_id === 'number' ? selectedExecution.alert_id : null
  const hasResult = selectedExecution?.result !== undefined && selectedExecution?.result !== null
  const { data: selectedAlert } = useQuery({
    queryKey: ['alert-detail', selectedAlertId],
    queryFn: () => alertsAPI.getAlert(selectedAlertId as number).then(r => r.data),
    enabled: selectedAlertId !== null && hasResult,
    refetchInterval: selectedAlertId !== null && hasResult ? 10000 : false,
  })

  const approval = selectedExecution?.approval || selectedExecution?.result?.approval || null
  const requiredApprover = approval?.required_approver || null
  const approvalDecision = approval?.decision || (selectedExecution?.status === 'pending_approval' ? 'pending' : null)
  const awaitingDecision = selectedExecution?.status === 'pending_approval' && approvalDecision === 'pending'
  const canDecide = canDecideApproval(userRole, requiredApprover)
  const roleReason = requiredApprover
    ? `Approval disabled: required role ${requiredApprover}${requiredApprover === 'admin' ? ' (admin only)' : ' or admin'}; your role is ${userRole || 'unknown'}.`
    : `Approval disabled: required role not reported by API; your role is ${userRole || 'unknown'}.`
  const resultActions: PlaybookExecutionAction[] = Array.isArray(selectedExecution?.result?.actions)
    ? selectedExecution!.result!.actions!
    : []
  const selectedStatusInfo = selectedExecution ? executionStatusInfo(selectedExecution.status) : null
  const selectedAlertRemediations = Array.isArray(selectedAlert?.remediations) ? selectedAlert.remediations : null

  return (
    <div className="space-y-6 animate-slide-in">
      <div className="flex justify-between items-end shrink-0">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2 text-foreground">
            <BookOpen className="text-purple-400" /> SOAR Playbooks
          </h1>
          <p className="text-sm text-[hsl(var(--muted-foreground))] mt-0.5">
            Automated incident response and remediation. Recommended actions are proposals; high-risk actions wait for approval, and execution completed is not a verified remediation outcome.
          </p>
        </div>
        <PermissionGate perms={['rules']}>
          <button
            onClick={() => setShowForm(!showForm)}
            className={cn("btn btn-primary px-4 py-2", showForm ? "bg-[hsl(var(--secondary))] hover:bg-[hsl(var(--secondary)/0.8)] border-[hsl(var(--border))]" : "bg-purple-600 hover:bg-purple-500 border-purple-500 shadow-purple-500/20 text-foreground")}
          >
            {showForm ? 'Cancel' : <><Plus size={16} /> New Playbook</>}
          </button>
        </PermissionGate>
      </div>

      {showForm && (
        <div className="card p-6 animate-fade-in shadow-xl">
          <h3 className="text-sm font-black uppercase tracking-widest text-cyan-400 mb-5">Create Playbook</h3>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="space-y-1">
              <label className="text-[10px] font-bold text-[hsl(var(--muted-foreground))] uppercase tracking-widest">Name</label>
              <input aria-label="Playbook name" className="input" placeholder="Block Malicious IP" value={form.name} onChange={(e) => setForm({...form, name: e.target.value})} />
            </div>
            <div className="space-y-1">
              <label className="text-[10px] font-bold text-[hsl(var(--muted-foreground))] uppercase tracking-widest">Severity Trigger</label>
              <input aria-label="Playbook severity trigger" className="input" placeholder="HIGH, CRITICAL" value={form.trigger_severity} onChange={(e) => setForm({...form, trigger_severity: e.target.value})} />
            </div>
            <div className="space-y-1 md:col-span-2">
              <label className="text-[10px] font-bold text-[hsl(var(--muted-foreground))] uppercase tracking-widest">Description</label>
              <input aria-label="Playbook description" className="input" placeholder="Blocks IP addresses on firewall..." value={form.description} onChange={(e) => setForm({...form, description: e.target.value})} />
            </div>
            <div className="space-y-1">
              <label className="text-[10px] font-bold text-[hsl(var(--muted-foreground))] uppercase tracking-widest">Event Type Trigger</label>
              <input aria-label="Playbook event type trigger" className="input" placeholder="custom_rule, network_conn" value={form.trigger_event_type} onChange={(e) => setForm({...form, trigger_event_type: e.target.value})} />
            </div>
            <div className="space-y-1">
              <label className="text-[10px] font-bold text-[hsl(var(--muted-foreground))] uppercase tracking-widest">Process Trigger</label>
              <input aria-label="Playbook process trigger" className="input" placeholder="cmd.exe, powershell.exe" value={form.trigger_process_name} onChange={(e) => setForm({...form, trigger_process_name: e.target.value})} />
            </div>
          </div>

          <div className="mt-6 border-t border-[hsl(var(--border))] pt-4">
            <div className="flex items-center justify-between mb-3">
              <label className="text-[10px] font-bold text-[hsl(var(--muted-foreground))] uppercase tracking-widest">Actions Sequence</label>
              <button onClick={() => setForm({...form, actions: [...form.actions, { action_type: 'webhook', target: '', params: '{}', order: form.actions.length, autonomy: 'recommended' }]})} className="text-[10px] text-cyan-400 uppercase font-bold hover:text-cyan-300 transition-colors">+ Add Action</button>
            </div>
            <p data-testid="playbook-autonomy-hint" className="mb-3 text-[11px] text-[hsl(var(--muted-foreground))]">
              <span className="font-mono text-amber-300">recommended</span> (default): proposal only, approval required before any action runs.{' '}
              <span className="font-mono text-cyan-300">auto</span>: explicit opt-in; Brain allows it only for low/medium reversible actions, otherwise the server returns 422.
            </p>

            <div className="space-y-3">
              {form.actions.map((a, i) => (
                <div key={i} className="flex flex-wrap md:flex-nowrap gap-2 items-start bg-[hsl(var(--secondary))] p-3 rounded-lg border border-[hsl(var(--border))]">
                  <span className="flex items-center justify-center w-6 h-6 rounded-full bg-[hsl(var(--background))] border border-[hsl(var(--border))] text-xs font-mono text-[hsl(var(--muted-foreground))] shrink-0 mt-1">{i + 1}</span>
                  <div className="flex-1 space-y-2 min-w-[200px]">
                    <select aria-label={`Action ${i + 1} type`} className="input text-xs" value={a.action_type} onChange={(e) => {
                      const newActions = [...form.actions]; newActions[i].action_type = e.target.value; setForm({...form, actions: newActions})
                    }}>
                      {ACTION_TYPES.map((t) => <option key={t} value={t}>{t.replace('_', ' ')}</option>)}
                    </select>
                    <input aria-label={`Action ${i + 1} target`} className="input text-xs" placeholder="Target (URL, IP, etc)" value={a.target} onChange={(e) => {
                      const newActions = [...form.actions]; newActions[i].target = e.target.value; setForm({...form, actions: newActions})
                    }} />
                    <select aria-label={`Action ${i + 1} autonomy`} className="input text-xs" value={a.autonomy} onChange={(e) => {
                      const newActions = [...form.actions]; newActions[i].autonomy = e.target.value as 'recommended' | 'auto'; setForm({...form, actions: newActions})
                    }}>
                      <option value="recommended">recommended — requires approval</option>
                      <option value="auto">auto — opt-in if eligible</option>
                    </select>
                  </div>
                  <div className="flex-1 min-w-[200px]">
                    <textarea aria-label={`Action ${i + 1} params JSON`} className="input text-xs h-[88px] font-mono resize-none" placeholder='{"key": "value"}' value={a.params} onChange={(e) => {
                      const newActions = [...form.actions]; newActions[i].params = e.target.value; setForm({...form, actions: newActions})
                    }} />
                  </div>
                  {form.actions.length > 1 && (
                    <button onClick={() => {
                      const newActions = form.actions.filter((_, idx) => idx !== i)
                      setForm({...form, actions: newActions.map((act, idx) => ({...act, order: idx}))})
                    }} className="p-2 text-[hsl(var(--muted-foreground))] hover:text-red-400 transition-colors mt-1">
                      <Trash2 size={16} />
                    </button>
                  )}
                </div>
              ))}
            </div>
          </div>

          {formError && <p role="alert" data-testid="playbook-create-error" className="mt-4 text-xs text-red-300">{formError}</p>}
          <button onClick={handleCreate} disabled={createMut.isPending} className="btn btn-primary bg-cyan-600 hover:bg-cyan-500 w-full mt-6 py-2.5 shadow-cyan-500/20">
            {createMut.isPending ? 'Creating...' : 'Deploy Playbook'}
          </button>
        </div>
      )}

      <div className="space-y-6">
        <div className="card p-5">
          <h3 className="text-xs font-bold uppercase tracking-widest text-[hsl(var(--muted-foreground))] mb-1 flex items-center gap-2">
            <Activity size={14} className="text-purple-400" /> Recent Executions
          </h3>
          <p className="text-[10px] text-[hsl(var(--muted-foreground))] mb-4">↑/↓ select an execution · Enter reads proposal, approval, execution and verified outcome · Esc closes</p>
          {selectedExecution && (
            <div key="detail" data-testid="playbook-execution-detail" className="mb-3 rounded-lg border border-purple-500/30 bg-purple-500/5 p-3 text-xs space-y-3">
              <div className="font-mono text-foreground">Execution #{selectedExecution.id} · Playbook #{selectedExecution.playbook_id ?? '—'}</div>
              <div className="text-[hsl(var(--muted-foreground))]">
                Status: <span className="font-bold uppercase text-foreground">{selectedExecution.status || 'unknown'}</span>
                {selectedStatusInfo && <span className={cn('ml-2 font-semibold', statusToneClass(selectedStatusInfo.tone))}>{selectedStatusInfo.label}</span>}
                {selectedExecution.alert_id ? ` · Alert #${selectedExecution.alert_id}` : ''}
              </div>
              <div className="text-[hsl(var(--muted-foreground))]">
                Triggered by: <span className="font-mono text-foreground">{selectedExecution.triggered_by === null || selectedExecution.triggered_by === undefined ? 'system' : `user:${selectedExecution.triggered_by}`}</span>
              </div>

              <section data-testid="playbook-execution-approval" className="rounded border border-[hsl(var(--border))] bg-[hsl(var(--background))] p-2 space-y-1">
                <div className="text-[10px] font-bold uppercase tracking-widest text-cyan-300">Approval (decision)</div>
                {approval ? (
                  <>
                    <div>Decision: <span className="font-mono text-foreground">{approval.decision || 'pending'}</span>
                      {approval.decision === 'pending' && <span className="ml-1 text-amber-300">— waiting for a decision; no action executed</span>}
                      {approval.decision === 'rejected' && <span className="ml-1 text-red-300">— proposal rejected; no action executed</span>}
                    </div>
                    <div data-testid="playbook-required-role">Required role: <span className="font-mono text-foreground">{requiredApprover || 'not reported by API'}</span>{requiredApprover === 'analyst' ? ' (admin always allowed)' : requiredApprover === 'admin' ? ' (admin only)' : ''}</div>
                    <div>Requested by: <span className="font-mono text-foreground">{actorText(approval.requested_by)}</span>{approval.requested_at ? ` · ${formatTimestampFull(approval.requested_at)}` : ''}</div>
                    <div>Decided by: <span className="font-mono text-foreground">{approval.actor ? actorText(approval.actor) : 'not decided yet'}</span>{approval.decided_at ? ` · ${formatTimestampFull(approval.decided_at)}` : ''}</div>
                    <div data-testid="playbook-approval-reason-display">Reason: <span className="font-mono text-foreground">{approval.reason || 'not provided'}</span></div>
                  </>
                ) : (
                  <p className="text-[hsl(var(--muted-foreground))]">No approval metadata in API for this execution (legacy or not gated).</p>
                )}

                {awaitingDecision && (
                  <div data-testid="playbook-approval-controls" className="mt-2 rounded border border-amber-500/25 bg-amber-500/5 p-2 space-y-2">
                    <p data-testid="playbook-approval-role-note" className="text-[11px] text-[hsl(var(--muted-foreground))]">
                      Your role: <span className="font-mono text-foreground">{userRole || 'unknown'}</span>
                      {canDecide ? ' — allowed to decide.' : ` — ${roleReason}`}
                    </p>
                    <label className="block text-[10px] uppercase tracking-wider text-[hsl(var(--muted-foreground))]">
                      Approval reason (optional, max 500)
                      <textarea
                        aria-label="Execution approval reason"
                        value={approvalReason}
                        onChange={e => setApprovalReason(e.target.value)}
                        maxLength={500}
                        rows={2}
                        placeholder="Why this decision is justified"
                        className="input mt-0.5 block w-full py-1 text-xs"
                      />
                    </label>
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        data-testid="playbook-approve-button"
                        aria-label={`Approve execution #${selectedExecution.id}`}
                        disabled={!canDecide || approvalMut.isPending}
                        title={canDecide ? 'Approve and execute the action sequence (outcome still needs operator attestation or technical verification after ACK)' : roleReason}
                        onClick={() => approvalMut.mutate({ executionId: selectedExecution.id, decision: 'approved' })}
                        className="btn btn-primary py-1 px-2 text-xs"
                      >
                        {approvalMut.isPending ? 'Saving...' : 'Approve'}
                      </button>
                      <button
                        type="button"
                        data-testid="playbook-reject-button"
                        aria-label={`Reject execution #${selectedExecution.id}`}
                        disabled={!canDecide || approvalMut.isPending}
                        title={canDecide ? 'Reject the proposal; execute nothing' : roleReason}
                        onClick={() => approvalMut.mutate({ executionId: selectedExecution.id, decision: 'rejected' })}
                        className="btn btn-ghost py-1 px-2 text-xs border border-[hsl(var(--border))]"
                      >
                        Reject
                      </button>
                      {!canDecide && <span className="text-[11px] text-amber-300" data-testid="playbook-approval-disabled-reason">{roleReason}</span>}
                    </div>
                  </div>
                )}
                {approval && !awaitingDecision && (
                  <p className="text-[11px] text-[hsl(var(--muted-foreground))]">
                    Decision controls are closed: execution is {selectedExecution.status || 'unknown'}; a different decision returns 409.
                  </p>
                )}
              </section>

              <section data-testid="playbook-execution-proposal" className="rounded border border-[hsl(var(--border))] bg-[hsl(var(--background))] p-2 space-y-1">
                <div className="text-[10px] font-bold uppercase tracking-widest text-cyan-300">
                  {awaitingDecision || selectedExecution.status === 'rejected' || selectedExecution.status === 'dry_run'
                    ? 'Proposal / action metadata (not executed)'
                    : 'Action results (execution — not verified outcome by itself)'}
                </div>
                {resultActions.length === 0 ? (
                  <p className="text-[hsl(var(--muted-foreground))]">No action results or proposal metadata in API for this execution.</p>
                ) : (
                  <ul className="space-y-1">
                    {resultActions.map((a: PlaybookExecutionAction, idx: number) => {
                      const executed = typeof a.status === 'string' && a.status.length > 0
                      const actionInfo = executed ? remediationStatusInfo(a.status) : null
                      return (
                        <li key={`${a.id ?? idx}-${a.action_type || idx}`} className="rounded border border-[hsl(var(--border))] p-1.5 space-y-0.5">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-mono text-foreground">{a.action_type || 'action'}</span>
                            <span className="text-[hsl(var(--muted-foreground))]">→ {a.target || 'no target'}</span>
                            {a.autonomy && <span className="font-mono text-[10px] text-amber-300">autonomy={a.autonomy}</span>}
                            {a.risk && <span className="font-mono text-[10px]">risk={a.risk}</span>}
                            {typeof a.reversible === 'boolean' && <span className="font-mono text-[10px]">reversible={String(a.reversible)}</span>}
                            {a.approver && <span className="font-mono text-[10px]">approver={a.approver}</span>}
                            {typeof a.auto_eligible === 'boolean' && <span className="font-mono text-[10px]">auto_eligible={String(a.auto_eligible)}</span>}
                          </div>
                          {!executed && (
                            <div className="text-[11px] text-[hsl(var(--muted-foreground))]">
                              decision={a.decision || 'pending'}{a.reason ? ` · reason=${a.reason}` : ''}
                              {selectedExecution.status === 'pending_approval' || selectedExecution.status === 'rejected' ? ' — proposal only, no command sent' : ''}
                            </div>
                          )}
                          {executed && actionInfo && (
                            <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                              <span className={cn('font-semibold', statusToneClass(actionInfo.tone))}>{actionInfo.label}</span>
                              <span className={cn('badge', actionInfo.verified ? 'badge-ok' : actionInfo.attested ? 'badge-info' : 'severity-badge-medium')}>
                                {actionInfo.verified ? 'Technically verified' : actionInfo.attested ? 'Operator-attested' : 'Not verified'}
                              </span>
                              <span className="font-mono text-muted-foreground">status={a.status}</span>
                              {a.output && <span className="text-muted-foreground">output={a.output}</span>}
                              {a.command && <span className="font-mono text-muted-foreground">command={a.command}</span>}
                              {a.delivery_id && <span className="font-mono text-muted-foreground">delivery_id={a.delivery_id}</span>}
                            </div>
                          )}
                        </li>
                      )
                    })}
                  </ul>
                )}
                {selectedExecution.status === 'completed' && (
                  <p className="text-[11px] text-amber-300">
                    Execution completed only means the playbook sequence ran. A queued command is not a verified remediation outcome.
                  </p>
                )}
                {reasonText(selectedExecution.result?.reason) && awaitingDecision && (
                  <p className="text-[11px] text-[hsl(var(--muted-foreground))]">Gate reason: <span className="font-mono">{reasonText(selectedExecution.result?.reason)}</span></p>
                )}
              </section>

              <section data-testid="playbook-execution-outcome" className="rounded border border-[hsl(var(--border))] bg-[hsl(var(--background))] p-2 space-y-1">
                <div className="text-[10px] font-bold uppercase tracking-widest text-cyan-300">Remediation resolution (technical verification vs operator attestation — separate from execution status)</div>
                <p className="text-[11px] text-[hsl(var(--muted-foreground))]">
                  An agent execution ACK is not a resolution. Brain accepts resolve only when resolution_satisfied=true on every remediation: technical verification (verified=true, basis=independent_technical) or operator attestation (attested=true, basis=operator_attestation). Operator attestation is recorded from the alert with target-bound evidence; it is not a device-side check. This page never resolves the alert.
                </p>
                {selectedAlertRemediations === null ? (
                  <p className="text-[hsl(var(--muted-foreground))]">
                    {selectedAlertId ? 'Alert remediation detail not loaded — outcome not verified.' : 'No alert linked — no verified remediation outcome.'}
                  </p>
                ) : selectedAlertRemediations.length === 0 ? (
                  <p className="text-[hsl(var(--muted-foreground))]">No remediation actions recorded — outcome not verified.</p>
                ) : (
                  <ul className="space-y-1">
                    {selectedAlertRemediations.map((r: any, idx: number) => {
                      const fields = remediationVerificationFields(r)
                      const info = remediationStatusInfo(r)
                      return (
                        <li key={r.id ?? idx} className="flex flex-wrap items-center gap-1.5">
                          <span className="font-mono text-foreground">{r.action || 'action'} → {r.target || 'no target'}</span>
                          <span className={cn('badge', fields.verified ? 'badge-ok' : fields.attested ? 'badge-info' : 'severity-badge-medium')}>
                            {fields.verified ? 'Technically verified' : fields.attested ? 'Operator-attested' : 'Not verified'}
                          </span>
                          <span className="font-mono text-muted-foreground">status={r.status || 'unknown'}</span>
                          <span className={cn('text-[11px] font-semibold', statusToneClass(info.tone))}>{info.label}</span>
                          <span className="w-full font-mono text-[11px] text-muted-foreground">
                            verified={String(fields.verified)} · attested={String(fields.attested)} · resolution_satisfied={String(fields.resolutionSatisfied)} · verification_basis={fields.verificationBasis || 'none'}
                          </span>
                          {r.details && <span className="w-full text-[11px] text-muted-foreground">{r.details}</span>}
                        </li>
                      )
                    })}
                  </ul>
                )}
              </section>

              {approvalNotice && <p role="status" data-testid="playbook-approval-notice" className="text-xs text-[hsl(var(--severity-ok))]">{approvalNotice}</p>}
              {approvalError && <p role="alert" data-testid="playbook-approval-error" className="text-xs text-red-300">Approval decision failed: {approvalError}</p>}
            </div>
          )}

          {loadingExecutions ? (
            <div className="py-10 text-center text-[hsl(var(--muted-foreground))] italic">Loading executions...</div>
          ) : executions.length === 0 ? (
            <div className="py-10 text-center text-[hsl(var(--muted-foreground))] italic border border-dashed border-[hsl(var(--border))] rounded-lg">No executions yet.</div>
          ) : (
            <div key="list" ref={executionsRef} className="space-y-2 max-h-[360px] overflow-y-auto pr-2" data-testid="playbook-executions">
              {executions.map((e, index) => {
                const info = executionStatusInfo(e.status)
                const rowApproval = e.approval || e.result?.approval || null
                return (
                  <div
                    key={e.id}
                    {...executionItemProps(index)}
                    role="button"
                    data-testid={`playbook-execution-row-${e.id}`}
                    data-alert-id={typeof e.alert_id === 'number' ? e.alert_id : undefined}
                    onClick={() => toggleExecution(e.id)}
                    aria-selected={selectedExecutionId === e.id}
                    className={cn('flex flex-col gap-2 bg-[hsl(var(--secondary))] border border-[hsl(var(--border))] rounded-lg p-3 cursor-pointer', selectedExecutionId === e.id && 'border-purple-500/40 bg-[hsl(var(--primary)/0.06)]')}
                  >
                    <div className="flex justify-between items-start gap-2">
                      <div className="font-mono text-xs text-foreground">Playbook #{e.playbook_id}</div>
                      <div className="text-right">
                        <div className="flex items-center justify-end gap-1.5">
                          <StatusIcon tone={info.tone} />
                          <span className={cn('uppercase text-[9px] font-bold tracking-widest', statusToneClass(info.tone))}>{e.status || 'unknown'}</span>
                        </div>
                        <div data-testid={`playbook-execution-label-${e.id}`} className={cn('text-[10px]', statusToneClass(info.tone))}>{info.label}</div>
                      </div>
                    </div>
                    {e.alert_id && <div className="text-[10px] text-[hsl(var(--muted-foreground))]">Triggered by Alert <span className="font-mono text-foreground">#{e.alert_id}</span></div>}
                    <div className="flex flex-wrap gap-2 text-[10px] text-[hsl(var(--muted-foreground))]">
                      <span>triggered_by=<span className="font-mono text-foreground">{e.triggered_by === null || e.triggered_by === undefined ? 'system' : e.triggered_by}</span></span>
                      {rowApproval && (
                        <span>
                          approval=<span className="font-mono text-foreground">{rowApproval.decision || 'pending'}</span>
                          {' · '}required role=<span className="font-mono text-foreground">{rowApproval.required_approver || 'not reported'}</span>
                        </span>
                      )}
                    </div>
                  </div>
                )
              })}
            </div>
          )}
        </div>

        <div className="card p-5 h-fit">
          <h3 className="text-xs font-bold uppercase tracking-widest text-[hsl(var(--muted-foreground))] mb-4 flex items-center gap-2">
            <Play size={14} className="text-cyan-400" /> Active Playbooks ({playbooks.length})
          </h3>

          {loadingPlaybooks ? (
            <div className="py-10 text-center text-[hsl(var(--muted-foreground))] italic">Loading playbooks...</div>
          ) : playbooks.length === 0 ? (
            <div className="py-10 text-center text-[hsl(var(--muted-foreground))] italic border border-dashed border-[hsl(var(--border))] rounded-lg">No playbooks configured.</div>
          ) : (
            <div className="space-y-4">
              {playbooks.map((p: any) => (
                <div key={p.id} className="bg-[hsl(var(--secondary))] border border-[hsl(var(--border))] rounded-xl p-5 hover:border-[hsl(var(--primary)/0.3)] transition-colors group">
                  <div className="flex justify-between items-start mb-3">
                    <div>
                      <div className="flex items-center gap-3 mb-1">
                        <span className="font-bold text-foreground text-base">{p.name}</span>
                        <span className={cn('px-2 py-0.5 rounded text-[10px] font-bold uppercase tracking-widest', p.is_active ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20' : 'bg-slate-500/10 text-slate-400 border border-slate-500/20')}>{p.is_active ? 'Active' : 'Inactive'}</span>
                      </div>
                      {p.description && <p className="text-sm text-[hsl(var(--muted-foreground))]">{p.description}</p>}
                    </div>
                    <PermissionGate perms={['rules']}>
                      <button onClick={() => handleDelete(p.id)} className="text-[hsl(var(--muted-foreground))] hover:text-red-400 opacity-0 group-hover:opacity-100 transition-opacity p-2 rounded hover:bg-red-500/10"><Trash2 size={16} /></button>
                    </PermissionGate>
                  </div>

                  <div className="flex flex-wrap gap-2 mt-4">
                    {p.trigger_severity && <span className="text-[10px] bg-[hsl(var(--background))] border border-[hsl(var(--border))] px-2 py-1 rounded-md text-[hsl(var(--muted-foreground))]">Severity: <span className="font-bold text-foreground">{p.trigger_severity}</span></span>}
                    {p.trigger_event_type && <span className="text-[10px] bg-[hsl(var(--background))] border border-[hsl(var(--border))] px-2 py-1 rounded-md text-[hsl(var(--muted-foreground))]">Event: <span className="font-bold text-foreground">{p.trigger_event_type}</span></span>}
                    {p.trigger_process_name && <span className="text-[10px] bg-[hsl(var(--background))] border border-[hsl(var(--border))] px-2 py-1 rounded-md text-[hsl(var(--muted-foreground))]">Process: <span className="font-bold text-foreground">{p.trigger_process_name}</span></span>}
                  </div>

                  {p.actions && p.actions.length > 0 && (
                    <div className="mt-4 pt-4 border-t border-[hsl(var(--border))]">
                      <div className="text-[10px] uppercase font-bold text-[hsl(var(--muted-foreground))] mb-2">Execution Flow (action metadata from Brain)</div>
                      <div className="flex flex-wrap gap-2 items-center text-xs">
                        {p.actions.map((a: any, i: number) => (
                          <div key={a.id || i} className="flex items-center">
                            <div className="bg-[hsl(var(--background))] border border-cyan-500/20 px-2.5 py-1.5 rounded-md flex flex-col gap-1 text-cyan-400">
                              <div className="flex items-center gap-2">
                                <span className="font-bold">{a.action_type}</span>
                                <span className="text-[hsl(var(--muted-foreground))] truncate max-w-[150px]">{a.target}</span>
                              </div>
                              <div data-testid={`playbook-action-meta-${a.id ?? i}`} className="flex flex-wrap gap-1 text-[9px] font-mono text-[hsl(var(--muted-foreground))]">
                                {a.autonomy && <span>autonomy={a.autonomy}</span>}
                                {a.risk && <span>risk={a.risk}</span>}
                                {typeof a.reversible === 'boolean' && <span>reversible={String(a.reversible)}</span>}
                                {a.approver && <span>approver={a.approver}</span>}
                                {typeof a.auto_eligible === 'boolean' && <span>auto_eligible={String(a.auto_eligible)}</span>}
                              </div>
                              {a.autonomy === 'recommended' && (
                                <span className="text-[9px] text-amber-300">recommended — proposal only; approval required before execution</span>
                              )}
                            </div>
                            {i < p.actions.length - 1 && <span className="mx-2 text-[hsl(var(--muted-foreground))]">→</span>}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>

      </div>
    </div>
  )
}
