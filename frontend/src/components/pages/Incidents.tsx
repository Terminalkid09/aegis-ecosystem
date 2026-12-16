import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Siren, UserCheck, RefreshCcw, Plus, ChevronDown, ChevronRight, CheckCircle2, ShieldAlert } from 'lucide-react'
import { incidentsAPI, usersAPI } from '@/services/api'
import { cn } from '@/lib/utils'
import { PermissionGate } from '@/components/common/PermissionGate'

const STATUS_COLOR: Record<string, string> = {
  open: 'severity-badge-critical',
  investigating: 'severity-badge-medium',
  contained: 'severity-badge-low',
  resolved: 'badge-ok',
  closed: 'severity-badge-info',
}

type IncidentStatusChange = { id: number; status: string; previous: string; clearUndo?: boolean }

type IncidentUser = { id: number; username: string }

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

  // Assignee directory is admin-only; analysts keep the assignee display and
  // the update still works with a numeric id through the API.
  const { data: users = [] } = useQuery({
    queryKey: ['incident-users'],
    queryFn: () => usersAPI.list()
      .then(r => (Array.isArray(r.data?.users) ? r.data.users : []) as IncidentUser[])
      .catch(() => []),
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
      setMsg(variables.assignee_id
        ? `Incident #${variables.id} assigned.`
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
          <p className="page-subtitle mt-0.5">SOC Triage: Grouped alerts, status tracking, assignee, and timeline.</p>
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
        <div role="alert" className="rounded-lg border border-[hsl(var(--severity-critical)/0.4)] bg-[hsl(var(--severity-critical)/0.08)] px-4 py-3 text-sm flex items-center justify-between gap-3">
          <span>Incidents could not be loaded.</span>
          <button type="button" className="btn btn-ghost py-1 px-2" onClick={() => refetch()}>Retry</button>
        </div>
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
          <div role="status" aria-live="polite" className="py-10 text-center text-muted-foreground italic">Loading incidents...</div>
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

                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <label htmlFor={`incident-assignee-${inc.id}`} className="eyebrow">Assignee</label>
                  <select
                    id={`incident-assignee-${inc.id}`}
                    aria-label={`Assignee for incident ${inc.id}`}
                    value={inc.assignee_id ?? ''}
                    onChange={e => assignMut.mutate({
                      id: inc.id,
                      assignee_id: e.target.value ? Number(e.target.value) : null,
                    })}
                    disabled={assignMut.isPending}
                    className="input py-1.5 px-3 max-w-[240px]"
                  >
                    <option value="">Unassigned</option>
                    {users.map(user => (
                      <option key={user.id} value={user.id}>{user.username}</option>
                    ))}
                  </select>
                  {inc.assignee_id && !users.some(user => user.id === inc.assignee_id) && (
                    <span className="text-muted-foreground">Current assignee id: {inc.assignee_id}</span>
                  )}
                </div>

                <div>
                  <h4 className="eyebrow mb-3 border-b border-border pb-2">Timeline</h4>
                  <div className="space-y-1.5 max-h-[300px] overflow-y-auto pr-2">
                    {(inc.timeline || []).map((t: any) => (
                      <div key={t.id} className="flex items-center gap-3 rounded-lg border border-border bg-secondary px-4 py-2.5 text-xs">
                        <span className="font-mono text-muted-foreground shrink-0">{t.timestamp?.slice(11, 19)}</span>
                        <span className="font-mono text-[hsl(var(--primary))] font-semibold shrink-0 w-32 truncate">{t.process_name}</span>
                        <span className="text-foreground/80 truncate flex-1">{t.description}</span>
                        <span className={cn('badge shrink-0', t.severity === 'CRITICAL' ? 'severity-badge-critical' : t.severity === 'HIGH' ? 'severity-badge-high' : 'severity-badge-medium')}>{t.severity}</span>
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
