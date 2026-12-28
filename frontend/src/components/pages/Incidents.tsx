import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Siren, UserCheck, RefreshCcw, Plus, ChevronDown, ChevronRight, CheckCircle2, ShieldAlert } from 'lucide-react'
import { incidentsAPI } from '@/services/api'
import { cn } from '@/lib/utils'
import { PermissionGate } from '@/components/common/PermissionGate'
import { ErrorState, LoadingState } from '@/components/common/PageState'
import { formatTimestampFull } from '@/lib/alertQuality'

const STATUS_COLOR: Record<string, string> = {
  open: 'severity-badge-critical',
  investigating: 'severity-badge-medium',
  contained: 'severity-badge-low',
  resolved: 'badge-ok',
  closed: 'severity-badge-info',
}

type IncidentStatusChange = { id: number; status: string; previous: string; clearUndo?: boolean }

type IncidentUser = { id: number; username: string; role?: string }

function formatDateTime(value?: string | null) {
  if (!value) return 'Not collected'
  return formatTimestampFull(value)
}

function incidentSource(inc: any): string {
  if (inc.agent_hostname) return `${inc.agent_hostname} (${inc.agent_id || 'agent'})`
  if (inc.agent_id) return String(inc.agent_id) === 'kraken' ? 'kraken (deception sensor)' : String(inc.agent_id)
  return 'Unknown agent'
}

export default function Incidents() {
  const qc = useQueryClient()

  const [filter, setFilter] = useState('')
  const [openId, setOpenId] = useState<number | null>(null)
  const [msg, setMsg] = useState('')
  const [title, setTitle] = useState('')
  const [alertIds, setAlertIds] = useState('')
  const [lastStatusChange, setLastStatusChange] = useState<{ id: number; previous: string } | null>(null)

  const { data: items = [], isLoading, isError, refetch } = useQuery({
    queryKey: ['incidents', filter],
    queryFn: () => incidentsAPI.list(filter ? { status: filter } : {}).then(r => r.data.items || []),
  })

  // Directory dedicata agli assegnatari: analyst/admin attivi. Prima passava
  // da /users (solo admin), quindi un analyst vedeva il select vuoto.
  const { data: users = [], isError: usersError } = useQuery({
    queryKey: ['incident-assignees'],
    queryFn: () => incidentsAPI.assignees()
      .then(r => (Array.isArray(r.data?.users) ? r.data.users : []) as IncidentUser[]),
    retry: false,
  })

  const createMut = useMutation({
    mutationFn: (payload: any) => incidentsAPI.create(payload),
    onSuccess: (_, variables) => {
      setTitle('')
      setAlertIds('')
      setMsg(`Incident created (${variables.alert_ids.length} alerts).`)
      qc.invalidateQueries({ queryKey: ['incidents'] })
    },
    onError: (e: any) => setMsg(e?.response?.data?.detail || 'Create failed.')
  })

  const updateStatusMut = useMutation({
    mutationFn: ({ id, status }: IncidentStatusChange) => incidentsAPI.update(id, { status }),
    onSuccess: (_, variables) => {
      setMsg(`Incident #${variables.id} → ${variables.status}.`)
      setLastStatusChange(variables.clearUndo ? null : { id: variables.id, previous: variables.previous })
      qc.invalidateQueries({ queryKey: ['incidents'] })
    },
    onError: (e: any) => setMsg(e?.response?.data?.detail || 'Update failed.')
  })

  const assignMut = useMutation({
    mutationFn: ({ id, assignee_id }: { id: number; assignee_id: number | null }) =>
      incidentsAPI.update(id, { assignee_id }),
    onSuccess: (_, variables) => {
      const target = users.find(user => user.id === variables.assignee_id)
      setMsg(variables.assignee_id
        ? `Incident #${variables.id} assigned to ${target?.username || `user #${variables.assignee_id}`}.`
        : `Incident #${variables.id} unassigned.`)
      qc.invalidateQueries({ queryKey: ['incidents'] })
    },
    onError: (e: any) => setMsg(e?.response?.data?.detail || 'Assignment failed.')
  })

  const autoGroupMut = useMutation({
    mutationFn: () => incidentsAPI.autoGroup(),
    onSuccess: (r) => {
      setMsg(`Auto-group: ${r.data.created} incidents created from orphaned alerts.`)
      qc.invalidateQueries({ queryKey: ['incidents'] })
    },
    onError: (e: any) => setMsg(e?.response?.data?.detail || 'Auto-group failed.')
  })

  const handleCreate = () => {
    if (!title.trim()) return setMsg('Title is required.')
    const ids = alertIds.split(/[\s,;]+/).map(s => parseInt(s, 10)).filter(n => !isNaN(n))
    createMut.mutate({ title: title.trim(), alert_ids: ids })
  }

  function undoLastStatus() {
    if (!lastStatusChange) return
    const current = items.find((inc: any) => inc.id === lastStatusChange.id)
    updateStatusMut.mutate({
      id: lastStatusChange.id,
      status: lastStatusChange.previous,
      previous: current?.status || lastStatusChange.previous,
      clearUndo: true,
    })
  }

  return (
    <div className="space-y-6 animate-slide-in">
      <div className="flex flex-col md:flex-row justify-between items-start md:items-end gap-4 shrink-0">
        <div>
          <h1 className="page-title flex items-center gap-2">
            <Siren className="severity-text-critical" aria-hidden="true" /> Incidents
          </h1>
          <p className="page-subtitle mt-0.5">SOC triage: alert groups, status, assignment to an analyst/admin, and evidence timeline.</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Filter incidents by status"
            value={filter}
            onChange={e => setFilter(e.target.value)}
            className="input py-1.5 px-3 min-w-[140px]"
          >
            <option value="">All Statuses</option>
            <option value="open">Open</option>
            <option value="investigating">Investigating</option>
            <option value="contained">Contained</option>
            <option value="resolved">Resolved</option>
            <option value="closed">Closed</option>
          </select>
          <PermissionGate perms={['triage', 'rules']}>
            <button type="button" onClick={() => autoGroupMut.mutate()} disabled={autoGroupMut.isPending} className="btn btn-primary py-1.5 px-3">
              Auto-group Orphans
            </button>
          </PermissionGate>
          <button type="button" onClick={() => refetch()} className="btn btn-ghost py-1.5 px-3">
            <RefreshCcw size={14} aria-hidden="true" /> Refresh
          </button>
        </div>
      </div>

      <p className="text-xs text-muted-foreground">
        Keyboard triage: Tab to an incident and press Enter to expand; Tab through status buttons and the assignee selector; every change can be undone below.
      </p>

      {isError && (
        <ErrorState message="Incidents could not be loaded. Existing rows, if any, are from the last successful fetch." onRetry={() => refetch()} />
      )}

      {msg && (
        <div role="status" aria-live="polite" className="rounded-lg border border-[hsl(var(--primary)/0.3)] bg-[hsl(var(--primary)/0.08)] px-4 py-3 text-sm flex items-center justify-between gap-3 animate-fade-in">
          <span className="flex items-center gap-2"><CheckCircle2 size={16} aria-hidden="true" /> {msg}</span>
          {lastStatusChange && (
            <button type="button" onClick={undoLastStatus} disabled={updateStatusMut.isPending} className="btn btn-ghost py-1 px-2 text-xs">
              Undo status change
            </button>
          )}
          {!lastStatusChange && (
            <button type="button" onClick={() => setMsg('')} className="text-xs text-muted-foreground hover:text-foreground">Dismiss</button>
          )}
        </div>
      )}

      <div className="card p-4 flex flex-col md:flex-row gap-3">
        <input
          value={title}
          onChange={e => setTitle(e.target.value)}
          placeholder="Incident Title (e.g. Intrusion WEB-03)"
          aria-label="Incident title"
          className="input flex-1"
        />
        <input
          value={alertIds}
          onChange={e => setAlertIds(e.target.value)}
          placeholder="Alert IDs (csv, optional)"
          aria-label="Alert IDs, comma separated"
          className="input md:w-64 font-mono"
        />
        <button type="button" onClick={handleCreate} disabled={createMut.isPending} className="btn btn-primary px-6">
          <Plus size={16} aria-hidden="true" /> Create
        </button>
      </div>

      <div className="space-y-3">
        {isLoading ? (
          <LoadingState label="Loading incidents…" />
        ) : isError && items.length === 0 ? (
          <ErrorState message="Incidents could not be loaded. This is an error, not an empty incident queue." onRetry={() => refetch()} />
        ) : items.length === 0 ? (
          <div className="py-12 text-center border-2 border-dashed border-border bg-secondary/30 rounded-xl text-muted-foreground">
            <ShieldAlert size={32} className="mx-auto mb-3 opacity-40 text-[hsl(var(--primary))]" aria-hidden="true" />
            <p className="font-bold text-foreground mb-1">No incidents found</p>
            <p className="text-sm">Create the first one or run auto-group to group orphaned alerts.</p>
          </div>
        ) : items.map((inc: any) => (
          <div key={inc.id} className={cn("card overflow-hidden transition-all duration-200 border", openId === inc.id ? "border-[hsl(var(--primary)/0.4)] shadow-lg" : "border-border hover:border-[hsl(var(--primary)/0.25)]")}>
            <button
              type="button"
              onClick={() => setOpenId(openId === inc.id ? null : inc.id)}
              aria-expanded={openId === inc.id}
              aria-controls={`incident-detail-${inc.id}`}
              className={cn("w-full flex flex-wrap sm:flex-nowrap items-center gap-3 p-4 text-left transition-colors", openId === inc.id ? "bg-[hsl(var(--primary)/0.05)]" : "hover:bg-secondary/50")}
            >
              {openId === inc.id ? <ChevronDown size={18} className="text-[hsl(var(--primary))] shrink-0" aria-hidden="true" /> : <ChevronRight size={18} className="text-muted-foreground shrink-0" aria-hidden="true" />}

              <span className="font-mono text-[hsl(var(--primary))] text-sm font-semibold w-12 shrink-0">#{inc.id}</span>
              <span className="font-bold text-foreground flex-1 text-base truncate min-w-[200px]">{inc.title}</span>

              <span className="flex items-center gap-4 w-full sm:w-auto mt-2 sm:mt-0 ml-7 sm:ml-0">
                <span className="font-mono text-xs text-muted-foreground shrink-0"><span className="text-foreground">{inc.severity}</span> • {inc.alert_count} alerts</span>
                {inc.assignee && <span className="inline-flex items-center gap-1.5 text-xs font-medium shrink-0 bg-secondary px-2 py-1 rounded-md border border-border"><UserCheck size={14} aria-hidden="true" />{inc.assignee}</span>}
                <span className={cn('badge shrink-0 ml-auto sm:ml-0', STATUS_COLOR[inc.status] || STATUS_COLOR.open)}>{inc.status}</span>
              </span>
            </button>

            {openId === inc.id && (
              <div id={`incident-detail-${inc.id}`} className="border-t border-border p-5 space-y-5 bg-background animate-fade-in">
                <div className="flex flex-col sm:flex-row sm:items-center gap-3 text-xs font-bold text-muted-foreground uppercase tracking-widest">
                  <span>Change Status:</span>
                  <div className="flex flex-wrap gap-2" role="group" aria-label={`Status for incident ${inc.id}`}>
                    {['open', 'investigating', 'contained', 'resolved', 'closed'].map(s => (
                      <PermissionGate perms={['triage', 'rules']} key={s} mode="disable">
                        <button
                          type="button"
                          disabled={inc.status === s || updateStatusMut.isPending}
                          onClick={() => updateStatusMut.mutate({ id: inc.id, status: s, previous: inc.status })}
                          className={cn("rounded-md border px-3 py-1.5 transition-colors normal-case", inc.status === s ? "bg-secondary border-border text-muted-foreground opacity-60 cursor-not-allowed" : "border-border text-foreground hover:border-[hsl(var(--primary)/0.5)] hover:bg-[hsl(var(--primary)/0.1)]")}
                        >
                          → {s}
                        </button>
                      </PermissionGate>
                    ))}
                  </div>
                </div>

                <div className="rounded-lg border border-border bg-secondary/40 p-4">
                  <h4 className="eyebrow mb-3 border-b border-border pb-2">Incident context</h4>
                  <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
                    <div>
                      <dt className="text-[hsl(var(--muted-foreground))] uppercase tracking-wider mb-0.5">Source / Agent</dt>
                      <dd className="text-foreground font-mono break-all">{incidentSource(inc)}</dd>
                    </div>
                    <div>
                      <dt className="text-[hsl(var(--muted-foreground))] uppercase tracking-wider mb-0.5">Created</dt>
                      <dd className="text-foreground font-mono">{formatDateTime(inc.created_at)}</dd>
                    </div>
                    <div>
                      <dt className="text-[hsl(var(--muted-foreground))] uppercase tracking-wider mb-0.5">Updated</dt>
                      <dd className="text-foreground font-mono">{formatDateTime(inc.updated_at)}</dd>
                    </div>
                    <div>
                      <dt className="text-[hsl(var(--muted-foreground))] uppercase tracking-wider mb-0.5">Linked alerts</dt>
                      <dd className="text-foreground font-mono">{inc.alert_count ?? (inc.timeline || []).length}</dd>
                    </div>
                    <div>
                      <dt className="text-[hsl(var(--muted-foreground))] uppercase tracking-wider mb-0.5">Current assignee</dt>
                      <dd className="text-foreground font-mono">{inc.assignee || 'Unassigned'}</dd>
                    </div>
                    {inc.resolved_at && (
                      <div>
                        <dt className="text-[hsl(var(--muted-foreground))] uppercase tracking-wider mb-0.5">Resolved</dt>
                        <dd className="text-foreground font-mono">{formatDateTime(inc.resolved_at)}</dd>
                      </div>
                    )}
                  </dl>
                </div>

                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <label htmlFor={`incident-assignee-${inc.id}`} className="eyebrow">Assign to user</label>
                  <PermissionGate perms={['triage', 'rules']} mode="disable" reason="Assignment requires analyst or admin role">
                    <select
                      id={`incident-assignee-${inc.id}`}
                      aria-label={`Assignee for incident ${inc.id}`}
                      value={inc.assignee_id ?? ''}
                      onChange={e => assignMut.mutate({
                        id: inc.id,
                        assignee_id: e.target.value ? Number(e.target.value) : null,
                      })}
                      disabled={assignMut.isPending || usersError}
                      className="input py-1.5 px-3 max-w-[260px]"
                    >
                      <option value="">Unassigned (clear)</option>
                      {users.map(user => (
                        <option key={user.id} value={user.id}>
                          {user.username}{user.role ? ` — ${user.role}` : ''}
                        </option>
                      ))}
                    </select>
                  </PermissionGate>
                  <span className="text-muted-foreground">
                    {usersError
                      ? 'Assignee directory requires analyst or admin role.'
                      : users.length === 0
                        ? 'No active analyst/admin users to assign.'
                        : 'Analyst/admin accounts only; changes save immediately.'}
                  </span>
                  {inc.assignee_id && !users.some(user => user.id === inc.assignee_id) && (
                    <span className="text-muted-foreground">Current: {inc.assignee || `user id ${inc.assignee_id}`}</span>
                  )}
                </div>

                <div>
                  <h4 className="eyebrow mb-3 border-b border-border pb-2">Timeline · {(inc.timeline || []).length} alerts</h4>
                  <div className="space-y-1.5 max-h-[320px] overflow-y-auto pr-2">
                    {(inc.timeline || []).map((t: any) => (
                      <div key={t.id} className="rounded-lg border border-border bg-secondary px-4 py-2.5 text-xs space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-muted-foreground shrink-0" title={formatDateTime(t.timestamp)}>{t.timestamp ? new Date(t.timestamp).toLocaleString() : 'Not collected'}</span>
                          <span className="font-mono text-[hsl(var(--primary))] font-semibold shrink-0">{t.process_name}</span>
                          {t.event_type && <span className="badge badge-info shrink-0">{t.event_type}</span>}
                          <span className="text-muted-foreground shrink-0">Alert #{t.id}{t.is_resolved ? ' · resolved' : ''}</span>
                          <span className={cn('badge shrink-0 ml-auto', t.severity === 'CRITICAL' ? 'severity-badge-critical' : t.severity === 'HIGH' ? 'severity-badge-high' : 'severity-badge-medium')}>{t.severity}</span>
                        </div>
                        <p className="text-foreground/80 break-words">{t.description}</p>
                      </div>
                    ))}
                    {(inc.timeline || []).length === 0 && <p className="text-xs text-muted-foreground italic text-center py-4 border border-dashed border-border rounded-lg">No alerts linked to this incident.</p>}
                  </div>
                </div>
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  )
}
