import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CalendarClock, Loader2, ShieldOff, Trash2, AlertTriangle } from 'lucide-react'
import { suppressionsAPI } from '@/services/api'
import { cn } from '@/lib/utils'
import { useRovingList } from '@/hooks/useRovingList'

type Suppression = {
  id: number
  rule_id: string
  scope: Record<string, unknown>
  reason: string
  expires_at: string
  state: string
  suppressed_count: number
  last_suppressed_at: string | null
}

export default function Suppressions() {
  const queryClient = useQueryClient()
  const [ruleId, setRuleId] = useState('')
  const [hostname, setHostname] = useState('')
  const [reason, setReason] = useState('')
  const [hours, setHours] = useState(24)
  const [error, setError] = useState('')
  const [selectedId, setSelectedId] = useState<number | null>(null)

  const { data, isLoading, isError } = useQuery({
    queryKey: ['suppressions'],
    queryFn: () => suppressionsAPI.list().then((r) => r.data),
  })
  const items: Suppression[] = Array.isArray(data?.items) ? data.items : []

  const create = useMutation({
    mutationFn: () => suppressionsAPI.create({
      rule_id: ruleId.trim(),
      reason: reason.trim(),
      expires_at: new Date(Date.now() + hours * 3600_000).toISOString(),
      scope: hostname.trim() ? { hostname: hostname.trim() } : {},
    }),
    onSuccess: () => {
      setRuleId(''); setHostname(''); setReason(''); setError('')
      queryClient.invalidateQueries({ queryKey: ['suppressions'] })
    },
    onError: (err: { response?: { data?: { detail?: string } } }) => setError(err?.response?.data?.detail || 'Could not create suppression'),
  })
  const revoke = useMutation({
    mutationFn: (id: number) => suppressionsAPI.revoke(id),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['suppressions'] }),
  })

  const { containerRef, getItemProps } = useRovingList<HTMLTableSectionElement>({
    count: items.length,
    onActivate: (index) => {
      const item = items[index]
      if (item) setSelectedId(current => current === item.id ? null : item.id)
    },
    onEscape: () => setSelectedId(null),
  })
  const selected = items.find(item => item.id === selectedId) ?? null

  return (
    <div className="space-y-6 animate-slide-in">
      <div>
        <h1 className="text-2xl font-bold flex items-center gap-2 text-foreground"><ShieldOff className="text-orange-400" /> Governed Suppressions</h1>
        <p className="text-sm text-[hsl(var(--muted-foreground))] mt-0.5">A suppression needs a reason and expires within 90 days. The rule stays enabled and every hidden alert is counted.</p>
      </div>

      <div className="card p-5 space-y-3">
        <h2 className="font-semibold text-foreground">New suppression</h2>
        <div className="grid md:grid-cols-4 gap-3">
          <label className="block">
            <span className="field-label">Rule ID</span>
            <input id="suppression-rule-id" className="input" aria-label="Rule ID" placeholder="e.g. AEGIS-S004" value={ruleId} onChange={(e) => setRuleId(e.target.value)} />
          </label>
          <label className="block">
            <span className="field-label">Hostname scope</span>
            <input id="suppression-hostname" className="input" aria-label="Hostname scope" placeholder="Optional" value={hostname} onChange={(e) => setHostname(e.target.value)} />
          </label>
          <label className="block">
            <span className="field-label">Duration (hours)</span>
            <input id="suppression-hours" className="input" aria-label="Duration in hours" type="number" min={1} max={2160} value={hours} onChange={(e) => setHours(Number(e.target.value))} title="TTL hours" />
          </label>
          <div className="flex items-end">
            <button className="btn btn-primary w-full" disabled={!ruleId.trim() || reason.trim().length < 8 || create.isPending} onClick={() => create.mutate()}>
              {create.isPending ? <Loader2 className="animate-spin" size={14} /> : <CalendarClock size={14} />} Create suppression
            </button>
          </div>
        </div>
        <label className="block">
          <span className="field-label">Reason</span>
          <input id="suppression-reason" className="input w-full" aria-label="Reason" placeholder="At least 8 characters; visible in the audit trail" value={reason} onChange={(e) => setReason(e.target.value)} />
        </label>
        <p className="field-hint">Maximum 90 days. The rule stays enabled and every hidden alert is counted.</p>
        {error && <p role="alert" className="text-xs text-red-400">{error}</p>}
      </div>

      {selected && (
        <div key="detail" data-testid="suppression-detail" className="card p-4 border-orange-500/30 bg-orange-500/5 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-bold uppercase tracking-widest text-orange-300">Suppression #{selected.id} · {selected.rule_id}</span>
            <span className={cn('text-xs font-bold', selected.state === 'active' ? 'text-emerald-400' : 'text-yellow-400')}>{selected.state}</span>
          </div>
          <p className="text-sm text-foreground">{selected.reason}</p>
          <div className="grid md:grid-cols-3 gap-2 text-xs text-[hsl(var(--muted-foreground))]">
            <span>Scope: {Object.entries(selected.scope).map(([k, v]) => `${k}=${String(v)}`).join(', ') || 'global'}</span>
            <span>Expires: {new Date(selected.expires_at).toLocaleString()}</span>
            <span>Hidden alerts: {selected.suppressed_count}</span>
          </div>
          <p className="text-[11px] text-[hsl(var(--muted-foreground))]">↑/↓ select a row · Enter reads · Esc closes · Revoke stops the suppression; the rule remains enabled.</p>
        </div>
      )}

      <div key="list" className="card overflow-hidden">
        {isLoading ? <div className="p-10 text-center text-sm text-[hsl(var(--muted-foreground))]">Loading…</div> : isError ? (
          <div className="p-8 text-center text-sm text-red-300 flex items-center justify-center gap-2"><AlertTriangle size={16} /> Suppressions are unavailable.</div>
        ) : items.length === 0 ? (
          <div className="empty-panel m-4">
            <p className="empty-panel-title">No active suppressions</p>
            <p className="empty-panel-hint">Create a time-boxed suppression above. Hidden alerts stay counted.</p>
          </div>
        ) : (
          <table className="w-full text-sm" data-testid="suppressions-table">
            <thead className="bg-[hsl(var(--secondary))] text-[10px] uppercase tracking-widest text-[hsl(var(--muted-foreground))]">
              <tr><th className="p-3 text-left">Rule</th><th className="p-3 text-left">Scope</th><th className="p-3 text-left">Reason</th><th className="p-3 text-left">Expires</th><th className="p-3 text-left">Hidden</th><th className="p-3" /></tr>
            </thead>
            <tbody ref={containerRef} className="divide-y divide-[hsl(var(--border))]">
              {items.map((item, index) => (
                <tr
                  key={item.id}
                  {...getItemProps(index)}
                  onClick={() => setSelectedId(current => current === item.id ? null : item.id)}
                  aria-selected={selectedId === item.id}
                  className={cn('cursor-pointer hover:bg-[hsl(var(--secondary)/40)]', selectedId === item.id && 'bg-[hsl(var(--primary)/0.08)]')}
                >
                  <td className="p-3 font-mono text-xs text-cyan-400">{item.rule_id}</td>
                  <td className="p-3 text-xs text-[hsl(var(--muted-foreground))]">{Object.entries(item.scope).map(([k, v]) => `${k}=${String(v)}`).join(', ') || 'global'}</td>
                  <td className="p-3 text-xs">{item.reason}</td>
                  <td className="p-3 text-xs"><span className={cn(item.state === 'active' ? 'text-emerald-400' : 'text-yellow-400')}>{new Date(item.expires_at).toLocaleString()}</span></td>
                  <td className="p-3 font-mono text-xs">{item.suppressed_count}</td>
                  <td className="p-3 text-right">
                    <button className="text-red-400 hover:text-red-300" title="Revoke" aria-label={`Revoke suppression ${item.rule_id}`} onClick={(event) => { event.stopPropagation(); revoke.mutate(item.id) }}>
                      <Trash2 size={14} />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}
