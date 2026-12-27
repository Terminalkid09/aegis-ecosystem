import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  Bug, ExternalLink, RefreshCcw, ShieldAlert, Siren, Radio, Globe2,
} from 'lucide-react'
import { deceptionAPI } from '@/services/api'
import { cn, timeAgo } from '@/lib/utils'
import { severityClass } from '@/lib/design-tokens'
import { useRovingList } from '@/hooks/useRovingList'

type KrakenEvent = {
  id: number
  time?: string | null
  src_ip?: string | null
  process_name?: string | null
  category?: string | null
  message?: string | null
  severity?: string | null
  event_id?: string | null
}

type KrakenAlert = {
  id: number
  timestamp?: string | null
  severity?: string | null
  description?: string | null
  process_name?: string | null
  is_resolved?: boolean
}

type KrakenIncident = {
  id: number
  title: string
  severity?: string | null
  status?: string | null
  updated_at?: string | null
}

function StatCard({
  label, value, hint, icon: Icon, tone,
}: {
  label: string
  value: number | string
  hint: string
  icon: React.ElementType
  tone: string
}) {
  return (
    <div className="card p-4">
      <div className="flex items-start justify-between gap-3">
        <div>
          <p className="text-[10px] uppercase tracking-widest font-bold text-[hsl(var(--muted-foreground))]">{label}</p>
          <p className={cn('text-3xl font-bold mt-2 tabular-nums', tone)}>{value}</p>
          <p className="text-xs text-[hsl(var(--muted-foreground))] mt-1">{hint}</p>
        </div>
        <div className={cn('p-2 rounded-lg border', tone.replace('text-', 'border-').replace(/ .*/, ''))}>
          <Icon size={18} />
        </div>
      </div>
    </div>
  )
}

export default function Kraken() {
  const [msg, setMsg] = useState('')
  const [selectedEventId, setSelectedEventId] = useState<number | null>(null)

  const { data, isLoading, isError, refetch, isFetching } = useQuery({
    queryKey: ['kraken-overview'],
    queryFn: () => deceptionAPI.overview(24).then(r => r.data),
    refetchInterval: 30000,
  })

  const ssoDisabled = data?.sso_enabled === false
  const krakenUi = data?.kraken_ui || '/kraken/'
  const stats = data?.stats ?? {}
  const events: KrakenEvent[] = data?.events ?? []
  const alerts: KrakenAlert[] = data?.alerts ?? []
  const incidents: KrakenIncident[] = data?.incidents ?? []

  // The overview is served from Aegis data already ingested into Brain, so it
  // can be healthy while the Kraken service itself is down. Probe Kraken's
  // public liveness endpoint through the same-origin proxy so the UI does not
  // present an enabled-but-unreachable service as ready to open.
  const {
    isError: krakenUnreachable,
    isFetching: checkingKraken,
    refetch: retryKraken,
  } = useQuery({
    queryKey: ['kraken-health'],
    queryFn: async () => {
      const res = await fetch(`${krakenUi}api/v1/health`, { credentials: 'omit', cache: 'no-store' })
      if (!res.ok) throw new Error(`Kraken health returned ${res.status}`)
      return true
    },
    enabled: !ssoDisabled && !isLoading,
    retry: false,
    refetchInterval: 30000,
  })

  const { containerRef: eventsRef, getItemProps: eventItemProps } = useRovingList<HTMLTableSectionElement>({
    count: events.length,
    onActivate: (index) => {
      const event = events[index]
      if (event) setSelectedEventId(current => current === event.id ? null : event.id)
    },
    onEscape: () => setSelectedEventId(null),
  })
  const selectedEvent = events.find(event => event.id === selectedEventId) ?? null

  // target is one of the Kraken console pages from the sso.js allowlist
  // ('./' for the dashboard, or '/events', '/analysis', …); it is carried
  // in the URL fragment so the assertion is never sent to a server. The
  // Kraken side validates it against its allowlist and resolves it
  // relative to its own mount point, so in the suite it never leaves
  // the /kraken/ prefix.
  async function openKraken(target: string = './') {
    if (krakenUnreachable) {
      setMsg('Kraken service is unreachable. The Aegis console remains usable; retry after the Kraken service responds.')
      return
    }
    setMsg('')
    // Open synchronously so the popup keeps the user gesture; the assertion
    // itself is fetched after, so it never appears in Aegis history/logs.
    const popup = window.open('about:blank', '_blank')
    try {
      const { data: sso } = await deceptionAPI.ssoToken()
      const url = `${sso.sso_url || '/kraken/sso'}#token=${encodeURIComponent(sso.token)}&return=${encodeURIComponent(target)}`
      if (popup) {
        popup.opener = null
        popup.location.replace(url)
      } else {
        window.location.assign(url)
      }
    } catch (e: any) {
      popup?.close()
      setMsg(e?.response?.data?.detail || 'Kraken SSO is not available.')
    }
  }

  return (
    <div className="space-y-6 animate-slide-in">
      <div className="flex flex-col md:flex-row justify-between items-start md:items-end gap-4">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2 text-foreground">
            <Bug className="text-rose-400" /> Kraken Deception
          </h1>
          <p className="text-sm text-[hsl(var(--muted-foreground))] mt-0.5">
            Aegis console · read-only correlation of deception events ingested from the separate Kraken service.
            <span className="ml-2 text-[11px]">↑/↓ select an event · Enter reads it · Esc closes</span>
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => refetch()}
            disabled={isFetching}
            className="btn btn-ghost py-1.5 px-3 border border-[hsl(var(--border))]"
          >
            <RefreshCcw size={14} /> Refresh
          </button>
          <button
            data-testid="open-kraken"
            onClick={() => openKraken('./')}
            disabled={ssoDisabled || isLoading || checkingKraken || krakenUnreachable}
            aria-describedby={ssoDisabled ? 'kraken-disabled-note' : krakenUnreachable ? 'kraken-unreachable-note' : undefined}
            title={ssoDisabled ? 'Kraken is not enabled in this installation' : krakenUnreachable ? 'Kraken service is unreachable' : 'Open the Kraken UI with delegated sign-in'}
            className="btn btn-primary py-1.5 px-3 disabled:opacity-40 disabled:cursor-not-allowed"
          >
            <ExternalLink size={14} /> Open Kraken UI
          </button>
        </div>
      </div>

      {krakenUnreachable && !ssoDisabled && (
        <div
          id="kraken-unreachable-note"
          data-testid="kraken-unreachable"
          role="status"
          className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-sm text-amber-200 space-y-1"
        >
          <p className="font-semibold">Kraken service is unreachable.</p>
          <p className="text-xs text-amber-200/80">
            The Aegis console remains available and this page still shows only deception data
            already ingested into Aegis. The standalone Kraken UI cannot be opened until the
            service responds again.
          </p>
          <button
            type="button"
            onClick={() => retryKraken()}
            disabled={checkingKraken}
            className="btn btn-ghost py-1 px-2 text-xs border border-amber-500/30"
          >
            Retry Kraken check
          </button>
        </div>
      )}

      {ssoDisabled && (
        <div
          id="kraken-disabled-note"
          data-testid="kraken-not-enabled"
          role="status"
          className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-sm text-amber-200 space-y-1"
        >
          <p className="font-semibold">Kraken is not enabled in this Aegis-only installation.</p>
          <p className="text-xs text-amber-200/80">
            This page only shows deception data already ingested into Aegis. Start the optional
            Kraken service (for example <code className="font-mono">docker compose --profile kraken up</code>)
            and configure delegated sign-in before opening the standalone Kraken UI.
          </p>
        </div>
      )}

      {msg && (
        <div role="status" className="rounded-lg border border-amber-500/20 bg-amber-500/10 px-4 py-3 text-sm text-amber-300">
          {msg}
        </div>
      )}

      {isLoading ? (
        <div className="py-16 text-center text-[hsl(var(--muted-foreground))] italic">Loading Kraken correlation…</div>
      ) : isError ? (
        <div role="alert" data-testid="kraken-unavailable" className="rounded-xl border border-red-500/20 bg-red-500/10 p-6 text-red-300">
          <p className="font-semibold">Kraken overview is unavailable.</p>
          <p className="text-sm mt-1">The Aegis API did not return the read-only deception view. This page is degraded; the rest of the Aegis console remains available.</p>
          <button type="button" onClick={() => refetch()} className="btn btn-ghost mt-3 py-1 px-2 text-xs">Retry</button>
        </div>
      ) : (
        <>
          {selectedEvent && (
            <div key="detail" data-testid="kraken-event-detail" className="card p-4 border-rose-500/30 bg-rose-500/5 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-bold uppercase tracking-widest text-rose-300">Selected deception event</span>
                <span className="text-[11px] font-mono text-[hsl(var(--muted-foreground))]">{selectedEvent.time ? timeAgo(selectedEvent.time) : '—'} · {selectedEvent.src_ip || '—'}</span>
              </div>
              <p className="text-sm font-mono text-foreground break-words whitespace-pre-wrap">{selectedEvent.message || '—'}</p>
              <p className="text-[11px] text-[hsl(var(--muted-foreground))]">
                Process: {selectedEvent.process_name || '—'} · Category: {selectedEvent.category || '—'} · Event id: {selectedEvent.event_id || '—'}
              </p>
              <button
                type="button"
                data-testid="kraken-event-open"
                onClick={() => openKraken('/events')}
                disabled={ssoDisabled || krakenUnreachable}
                title={ssoDisabled ? 'Kraken is not enabled in this installation' : krakenUnreachable ? 'Kraken service is unreachable' : 'Open the Kraken events view with delegated sign-in'}
                className="btn btn-ghost py-1 px-2 text-xs border border-[hsl(var(--border))] disabled:opacity-40 disabled:cursor-not-allowed"
              >
                <ExternalLink size={13} /> Open in Kraken events
              </button>
            </div>
          )}

          <div key="stats" className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-5 gap-4">
            <StatCard label="Events 24h" value={stats.events ?? '—'} hint="normalised deception events" icon={Radio} tone="text-cyan-400" />
            <StatCard label="Source IPs" value={stats.unique_source_ips ?? '—'} hint="distinct attackers" icon={Globe2} tone="text-blue-400" />
            <StatCard label="Deception alerts" value={stats.deception_alerts ?? '—'} hint="in the last 24h" icon={ShieldAlert} tone="text-orange-400" />
            <StatCard label="Open alerts" value={stats.open_deception_alerts ?? '—'} hint="unresolved deception alerts" icon={Siren} tone="text-red-400" />
            <StatCard label="Incidents" value={stats.incidents ?? '—'} hint="Kraken-linked incidents" icon={Bug} tone="text-purple-400" />
          </div>

          <div key="panels" className="grid grid-cols-1 xl:grid-cols-3 gap-6">
            <div className="xl:col-span-2 card overflow-hidden">
              <div className="px-4 py-3 border-b border-[hsl(var(--border))] flex items-center justify-between">
                <h2 className="text-sm font-bold text-foreground flex items-center gap-2"><Radio size={15} className="text-cyan-400" /> Recent deception events</h2>
                <span className="text-[10px] uppercase tracking-widest text-[hsl(var(--muted-foreground))]">source: kraken</span>
              </div>
              {events.length === 0 ? (
                <p className="p-8 text-center text-sm text-[hsl(var(--muted-foreground))] italic">No Kraken events ingested in the last 24 hours.</p>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-xs" data-testid="kraken-events-table">
                    <thead className="bg-[hsl(var(--secondary))] text-[hsl(var(--muted-foreground))] uppercase tracking-widest text-[10px]">
                      <tr>
                        <th className="text-left px-4 py-2 font-bold">Time</th>
                        <th className="text-left px-4 py-2 font-bold">Source IP</th>
                        <th className="text-left px-4 py-2 font-bold">Sensor / process</th>
                        <th className="text-left px-4 py-2 font-bold">Category</th>
                        <th className="text-left px-4 py-2 font-bold">Message</th>
                      </tr>
                    </thead>
                    <tbody ref={eventsRef}>
                      {events.map((e, index) => (
                        <tr
                          key={e.id}
                          {...eventItemProps(index)}
                          onClick={() => setSelectedEventId(current => current === e.id ? null : e.id)}
                          aria-selected={selectedEventId === e.id}
                          className={cn('border-t border-[hsl(var(--border))] cursor-pointer hover:bg-[hsl(var(--secondary)/0.4)]', selectedEventId === e.id && 'bg-[hsl(var(--primary)/0.08)]')}
                        >
                          <td className="px-4 py-2.5 font-mono text-[hsl(var(--muted-foreground))] whitespace-nowrap">{e.time ? timeAgo(e.time) : '—'}</td>
                          <td className="px-4 py-2.5 font-mono text-cyan-400 whitespace-nowrap">{e.src_ip || '—'}</td>
                          <td className="px-4 py-2.5 text-slate-300 whitespace-nowrap">{e.process_name || '—'}</td>
                          <td className="px-4 py-2.5 text-slate-400 whitespace-nowrap">{e.category || '—'}</td>
                          <td className="px-4 py-2.5 text-slate-300 max-w-[320px] truncate" title={e.message || ''}>{e.message || '—'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            <div className="space-y-6">
              <div className="card">
                <h2 className="text-sm font-bold text-foreground flex items-center gap-2 mb-3"><ShieldAlert size={15} className="text-orange-400" /> Linked alerts</h2>
                {alerts.length === 0 ? (
                  <p className="text-xs text-[hsl(var(--muted-foreground))] italic">No deception alerts in the last 24 hours.</p>
                ) : (
                  <div className="space-y-2 max-h-64 overflow-y-auto pr-1">
                    {alerts.map(a => (
                      <div key={a.id} className="rounded-lg border border-[hsl(var(--border))] bg-[hsl(var(--secondary))] p-2.5">
                        <div className="flex items-center justify-between gap-2">
                          <span className={cn(severityClass(a.severity || 'unknown'), 'text-[9px] font-bold uppercase tracking-widest px-1.5 py-0.5 rounded border')}>{a.severity || 'unknown'}</span>
                          <span className="text-[10px] font-mono text-[hsl(var(--muted-foreground))]">{a.timestamp ? timeAgo(a.timestamp) : '—'}</span>
                        </div>
                        <p className="text-xs text-slate-300 mt-1.5 line-clamp-3">{a.description || a.process_name || 'Deception alert'}</p>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="card">
                <h2 className="text-sm font-bold text-foreground flex items-center gap-2 mb-3"><Siren size={15} className="text-red-400" /> Kraken incidents</h2>
                {incidents.length === 0 ? (
                  <p className="text-xs text-[hsl(var(--muted-foreground))] italic">No Kraken incidents.</p>
                ) : (
                  <div className="space-y-2 max-h-64 overflow-y-auto pr-1">
                    {incidents.map(i => (
                      <div key={i.id} className="rounded-lg border border-[hsl(var(--border))] bg-[hsl(var(--secondary))] p-2.5">
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-[10px] font-mono text-cyan-400">#{i.id}</span>
                          <span className="text-[9px] font-bold uppercase tracking-widest text-[hsl(var(--muted-foreground))]">{i.status}</span>
                        </div>
                        <p className="text-xs text-slate-200 mt-1 line-clamp-2">{i.title}</p>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </div>

          <p className="text-[11px] text-[hsl(var(--muted-foreground))]">
            Operational Kraken data (sessions, credentials, sensors, sandbox) stays in the Kraken UI. This page never
            exposes credentials and provides no write action against Kraken.
          </p>
        </>
      )}
    </div>
  )
}
