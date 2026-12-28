import { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { ClipboardList, RefreshCcw, Loader2, AlertTriangle } from 'lucide-react'
import { auditAPI } from '@/services/api'
import { cn } from '@/lib/utils'
import { useRovingList } from '@/hooks/useRovingList'
import { Pager, StaleBanner } from '@/components/common/PageState'
import { staleDetail } from '@/lib/alertQuality'

type AuditRow = {
  id: number
  created_at?: string | null
  username?: string | null
  action: string
  resource?: string | null
  resource_id?: string | number | null
  details?: Record<string, unknown> | null
  ip_address?: string | null
}

export default function AuditLogViewer() {
  const qc = useQueryClient()
  const [selectedId, setSelectedId] = useState<number | null>(null)
  const [page, setPage] = useState(0)

  const AUDIT_PAGE_SIZE = 100
  const { data: logs = [], isLoading, isError, dataUpdatedAt, refetch } = useQuery<AuditRow[]>({
    queryKey: ['audit-logs', page],
    queryFn: () => auditAPI.getLogs({ limit: AUDIT_PAGE_SIZE, skip: page * AUDIT_PAGE_SIZE }).then(r => (Array.isArray(r.data) ? r.data as AuditRow[] : [])),
  })

  const { containerRef, getItemProps } = useRovingList<HTMLTableSectionElement>({
    count: logs.length,
    onActivate: (index) => {
      const log = logs[index]
      if (log) setSelectedId(current => current === log.id ? null : log.id)
    },
    onEscape: () => setSelectedId(null),
  })
  const selected = logs.find(log => log.id === selectedId) ?? null

  return (
    <div className="space-y-6 animate-slide-in">
      <div className="flex justify-between items-end shrink-0">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2 text-foreground">
            <ClipboardList className="text-cyan-400" /> Audit Log
          </h1>
          <p className="text-sm text-[hsl(var(--muted-foreground))] mt-0.5">
            Immutable record of system and user actions.
            <span className="ml-2 text-[11px]">↑/↓ select a row · Enter opens details · Esc closes</span>
          </p>
        </div>
        <button
          onClick={() => qc.invalidateQueries({ queryKey: ['audit-logs'] })}
          disabled={isLoading}
          className="btn btn-ghost py-1.5 px-3 border border-[hsl(var(--border))]"
        >
          {isLoading ? <Loader2 size={14} className="animate-spin" /> : <RefreshCcw size={14} />}
          Refresh
        </button>
      </div>

      {isError && logs.length > 0 && (
        <StaleBanner detail={staleDetail(dataUpdatedAt)} onRetry={() => refetch()} />
      )}

      {selected && (
        <div key="detail" data-testid="audit-detail" className="card p-4 border-cyan-500/30 bg-cyan-500/5 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-bold uppercase tracking-widest text-cyan-300">
              {selected.action} · {selected.username || 'system'}
            </span>
            <span className="text-[11px] font-mono text-[hsl(var(--muted-foreground))]">
              {selected.created_at ? new Date(selected.created_at).toLocaleString() : '—'} · {selected.ip_address || '—'}
            </span>
          </div>
          <div className="text-xs text-[hsl(var(--muted-foreground))]">
            Resource: <span className="font-mono text-foreground">{selected.resource || '—'}{selected.resource_id ? ` #${selected.resource_id}` : ''}</span>
          </div>
          {selected.action === 'alert_disposition' && (
            <p data-testid="audit-disposition-note" className="text-xs text-muted-foreground">
              Triage classification only — not remediation and not alert resolution. This entry records the analyst classification; it does not resolve the alert, suppress detections or change rules/policies.
            </p>
          )}
          {selected.action === 'playbook_approval' && (
            <p data-testid="audit-playbook-approval-note" className="text-xs text-muted-foreground">
              Approval gate decision for a playbook execution: requested or decided (approved/rejected). Approval is not execution and not a verified remediation outcome; no action runs before approval.
            </p>
          )}
          {selected.action === 'playbook_action_result' && (
            <p data-testid="audit-playbook-result-note" className="text-xs text-muted-foreground">
              Playbook action execution result. Action statuses such as queued remain unverified until an agent ACK; execution completed is not proof that remediation succeeded.
            </p>
          )}
          {selected.action === 'auto_remediation_approval' && (
            <p data-testid="audit-approval-remediation-note" className="text-xs text-muted-foreground">
              Analyst/admin decision on a remediation approval request. Only approval queues the command; queued is still unverified. Even an agent execution ACK is not a verified outcome: the alert stays open until an analyst records an outcome attestation (status=verified).
            </p>
          )}
          <pre className="bg-[hsl(var(--secondary))] p-3 rounded font-mono text-[11px] max-h-72 overflow-auto text-[hsl(var(--muted-foreground))]">
            {selected.details ? JSON.stringify(selected.details, null, 2) : 'No details'}
          </pre>
        </div>
      )}

      <div key="list" className="card overflow-hidden">
        {isLoading ? (
          <div className="py-16 flex flex-col items-center justify-center text-[hsl(var(--muted-foreground))] italic gap-4">
            <Loader2 size={32} className="animate-spin text-cyan-400" />
            Loading audit logs...
          </div>
        ) : isError ? (
          <div className="p-8 text-center text-sm text-red-300 flex items-center justify-center gap-2">
            <AlertTriangle size={16} /> Audit log is unavailable.
          </div>
        ) : logs.length === 0 ? (
          <div className="py-16 text-center text-[hsl(var(--muted-foreground))] italic border border-dashed border-[hsl(var(--border))] rounded-lg m-4 bg-[hsl(var(--secondary)/0.5)]">
            <ClipboardList size={32} className="mx-auto mb-3 opacity-20 text-cyan-400" />
            No audit log entries yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm whitespace-nowrap" data-testid="audit-table">
              <thead className="bg-[hsl(var(--secondary))] text-[hsl(var(--muted-foreground))] text-xs uppercase tracking-wider">
                <tr>
                  <th className="p-4 font-medium">Time</th>
                  <th className="p-4 font-medium">User</th>
                  <th className="p-4 font-medium">Action</th>
                  <th className="p-4 font-medium">Resource</th>
                  <th className="p-4 font-medium w-full">Details</th>
                  <th className="p-4 font-medium">IP Address</th>
                </tr>
              </thead>
              <tbody ref={containerRef} className="divide-y divide-[hsl(var(--border))]">
                {logs.map((log, index) => (
                  <tr
                    key={log.id}
                    {...getItemProps(index)}
                    onClick={() => setSelectedId(current => current === log.id ? null : log.id)}
                    aria-selected={selectedId === log.id}
                    className={cn(
                      'hover:bg-[hsl(var(--secondary)/50)] transition-colors cursor-pointer',
                      selectedId === log.id && 'bg-[hsl(var(--primary)/0.08)]'
                    )}
                  >
                    <td className="p-4 text-xs text-[hsl(var(--muted-foreground))] font-mono">
                      {log.created_at ? new Date(log.created_at).toLocaleString() : '—'}
                    </td>
                    <td className="p-4 text-foreground font-medium">{log.username || 'system'}</td>
                    <td className="p-4">
                      <span className={cn(
                        'px-2 py-0.5 rounded text-[9px] font-bold uppercase tracking-widest border',
                        log.action.includes('delete') || log.action.includes('remove') ? 'bg-red-500/10 text-red-400 border-red-500/20' :
                        log.action.includes('create') || log.action.includes('add') ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20' :
                        log.action.includes('login') || log.action.includes('auth') ? 'bg-purple-500/10 text-purple-400 border-purple-500/20' :
                        'bg-cyan-500/10 text-cyan-400 border-cyan-500/20'
                      )}>
                        {log.action}
                      </span>
                    </td>
                    <td className="p-4 text-[hsl(var(--muted-foreground))]">
                      {log.resource}
                      {log.resource_id && <span className="text-[hsl(var(--muted-foreground))] font-mono text-xs ml-1">#{log.resource_id}</span>}
                    </td>
                    <td className="p-4 text-[hsl(var(--muted-foreground))] text-xs font-mono max-w-md truncate">
                      {log.details ? JSON.stringify(log.details) : '—'}
                    </td>
                    <td className="p-4 text-xs text-[hsl(var(--muted-foreground))] font-mono">{log.ip_address || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {!isLoading && !isError && logs.length > 0 && (
          <div className="border-t border-[hsl(var(--border))]">
            <Pager page={page} pageSize={AUDIT_PAGE_SIZE} itemCount={logs.length} onPage={setPage} testId="audit-pager" />
          </div>
        )}
      </div>
    </div>
  )
}
