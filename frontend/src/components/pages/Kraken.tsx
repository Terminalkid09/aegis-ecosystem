import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  Activity, Bug, ExternalLink, Eye, Gauge, RefreshCcw, ShieldAlert, Siren, Radio, Globe2, Terminal,
} from 'lucide-react'
import {
  Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from 'recharts'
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
  command_line?: string | null
  user?: string | null
  protocol?: string | null
  extra?: {
    kraken?: {
      sensor?: string | null
      context?: string | null
      session_id?: string | null
    } | null
  } | null
}

// Brain stores the Kraken sensor in extra.kraken.sensor and the provenance
// context in extra.kraken.context. The protocol is the next best normalised
// field; process_name can be the first token of a command, so it is only a
// last-resort fallback and never drives the sensor chart.
function sensorLabel(event: KrakenEvent): string {
  const raw = event.extra?.kraken?.sensor || event.protocol || event.process_name || ''
  const label = String(raw).replace(/^kraken:/i, '').trim()
  return label ? label.toUpperCase() : 'UNKNOWN'
}

function contextLabel(event: KrakenEvent): string {
  const raw = String(event.extra?.kraken?.context || '').toLowerCase()
  if (raw === 'lab') return 'LAB'
  if (raw === 'sensor') return 'SENSOR'
  return 'UNKNOWN'
}

const CONTEXT_HINT = 'Context badge: SENSOR = captured by a decoy sensor; LAB = historical lab/simulated context; UNKNOWN = context not reported.'

const CAMOUFLAGE_CLASSES = [
  { sensor: 'SSH', mode: 'emulated shell', detail: 'srv-app01.acme.local; OpenSSH banner, canned commands, no host execution' },
  { sensor: 'HTTP', mode: 'emulated dialogue', detail: 'intranet.acme.local; Apache/Ubuntu vhosts, static responses without backend state' },
  { sensor: 'FTP', mode: 'emulated dialogue', detail: 'srv-files01.acme.local; vsFTPd banner and bounded passive filesystem' },
  { sensor: 'Telnet', mode: 'emulated shell', detail: 'srv-legacy01.acme.local; Ubuntu login prompt, no command execution' },
  { sensor: 'SMB', mode: 'emulated dialogue', detail: 'FILESERVER01 / Finance$ in ACME domain; NetNTLMv2 capture only' },
  { sensor: 'RDP', mode: 'banner only', detail: 'X.224 confirm only in container; real desktop requires the KVM VM' },
  { sensor: 'SMTP', mode: 'emulated dialogue', detail: 'mail.acme.local; Postfix/Ubuntu dialogue, no mail relay' },
  { sensor: 'MySQL', mode: 'emulated dialogue', detail: 'srv-db01.acme.local; 4.1 handshake, decoy result sets, no SQL execution' },
  { sensor: 'Redis', mode: 'emulated dialogue', detail: 'cache01.acme.local; RESP2 decoy keyspace, replication simulated with no network' },
]

const ATTACKER_VIEW = [
  { sensor: 'SSH', host: 'srv-app01.acme.local', exposure: 'TCP/22', why: 'Remote access is the first target for reuse of leaked credentials or brute force.', sees: 'OpenSSH 8.9p1 banner, Ubuntu 22.04 welcome, shell and canned filesystem.' },
  { sensor: 'HTTP', host: 'intranet.acme.local', exposure: 'TCP/80', why: 'Web recon finds login forms, backup paths and vhosts to attack.', sees: 'Apache 2.4.52 headers, intranet login, robots.txt, realistic 401/403/404 and cookies.' },
  { sensor: 'FTP', host: 'srv-files01.acme.local', exposure: 'TCP/21 + PASV', why: 'FTP promises weak credentials and files to collect.', sees: 'vsFTPd 3.0.5 banner, any-credential decoy login, finance and backup files.' },
  { sensor: 'Telnet', host: 'srv-legacy01.acme.local', exposure: 'TCP/23', why: 'Telnet on a modern estate signals a misconfigured legacy host with a shell.', sees: 'Ubuntu login banner, shell prompt, canned discovery output.' },
  { sensor: 'SMB', host: 'FILESERVER01', exposure: 'TCP/445', why: 'SMB shares expose domain auth, NetNTLMv2 material and finance documents.', sees: 'SMB2 negotiation, NTLM challenge, ACME domain and Finance$ share.' },
  { sensor: 'RDP', host: 'ws-fin-014.acme.local', exposure: 'TCP/3389', why: 'RDP gives an interactive desktop for credential stuffing and ransomware.', sees: 'Container: X.224 confirm only. KVM VM: real Debian XFCE desktop over xrdp.' },
  { sensor: 'SMTP', host: 'mail.acme.local', exposure: 'TCP/2525', why: 'Mail servers reveal accounts and can be probed for auth or open relay.', sees: 'Postfix/Ubuntu banner, EHLO AUTH PLAIN LOGIN, local-domain RCPT validation, 454 STARTTLS.' },
  { sensor: 'MySQL', host: 'srv-db01.acme.local', exposure: 'TCP/3306', why: 'A reachable database is a direct data theft target.', sees: 'MySQL 8.0.36 Ubuntu handshake, corpdb tables and recon query results.' },
  { sensor: 'Redis', host: 'cache01.acme.local', exposure: 'TCP/6379', why: 'Exposed Redis often means weak auth, readable keys or replication abuse.', sees: 'NOAUTH then PONG, Redis 7.0.15 INFO, decoy keyspace and CONFIG GET.' },
]

const ACTION_RULES: { pattern: RegExp; label: string; mitre: string; explanation: string }[] = [
  { pattern: /\b(nmap|masscan|nikto|gobuster|ffuf|whatweb)\b/i, label: 'Active scanning', mitre: 'T1595', explanation: 'Cerca servizi e percorsi esposti con uno scanner.' },
  { pattern: /\b(whoami|id|uname|hostname|systeminfo)\b/i, label: 'System discovery', mitre: 'T1033', explanation: 'Conferma utente, privilegi e host corrente.' },
  { pattern: /\b(ps|tasklist|netstat|ss|ifconfig|ip addr|arp|route|env)\b/i, label: 'Process and network discovery', mitre: 'T1057', explanation: 'Enumera processi e collegamenti di rete.' },
  { pattern: /\b(ls|dir|find|cat|type|head|tail|grep|strings)\b/i, label: 'File discovery', mitre: 'T1083', explanation: 'Cerca credenziali, backup e documenti sul filesystem.' },
  { pattern: /\b(sudo|su\b|passwd|chmod|chown|runas|takeown)\b/i, label: 'Privilege escalation', mitre: 'T1548', explanation: 'Tenta di ottenere privilegi superiori.' },
  { pattern: /\b(ssh|scp|rdp|mstsc|psexec|smbclient|net use|evil-winrm)\b/i, label: 'Lateral movement', mitre: 'T1021', explanation: 'Tenta di spostarsi su un altro host con servizi remoti.' },
  { pattern: /\b(crontab|systemctl|schtasks|reg add|authorized_keys)\b/i, label: 'Persistence', mitre: 'T1053', explanation: 'Crea esecuzioni automatiche per restare nell\'host.' },
  { pattern: /\b(curl|wget|download|certutil|tftp|bitsadmin)\b/i, label: 'Tool transfer', mitre: 'T1105', explanation: 'Scarica un payload o un tool aggiuntivo.' },
  { pattern: /\b(tar|zip|7z|rar|base64|exfil)\b/i, label: 'Collection', mitre: 'T1560', explanation: 'Archivia o codifica dati prima dell\'esfiltrazione.' },
  { pattern: /\b(select|show databases|information_schema|@@version|config get|redis-cli)\b/i, label: 'Data repository access', mitre: 'T1213', explanation: 'Interroga schema, utenti e dati del database esca.' },
  { pattern: /\b(ehlo|helo|mail from|rcpt to|vrfy|auth login|auth plain)\b/i, label: 'Mail probing', mitre: 'T1087', explanation: 'Verifica account e capacita' + ' di invio SMTP.' },
  { pattern: /\b(rm\s+-rf|shutdown|reboot|format|mkfs|drop\s+table)\b/i, label: 'Impact attempt', mitre: 'T1485', explanation: 'Tenta distruzione dati; il decoy non esegue il comando.' },
]

function interpretAttackerAction(event: KrakenEvent): { label: string; mitre: string; explanation: string } {
  const text = [event.command_line, event.message, event.category, event.process_name].filter(Boolean).join(' ')
  const hit = ACTION_RULES.find(rule => rule.pattern.test(text))
  if (hit) return { label: hit.label, mitre: hit.mitre, explanation: hit.explanation }
  if (event.user || /credential|login|auth/i.test(text)) {
    return { label: 'Credential attempt', mitre: 'T1110', explanation: 'Presenta una credenziale al servizio esca; viene registrata come evidenza e non autentica un account reale.' }
  }
  return { label: 'Decoy interaction', mitre: 'T1595', explanation: 'Interazione con il servizio esca, registrata senza eseguire comandi.' }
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

  const sensorActivity = useMemo(() => {
    const counts = new Map<string, number>()
    events.forEach(event => {
      const sensor = sensorLabel(event)
      counts.set(sensor, (counts.get(sensor) ?? 0) + 1)
    })
    return Array.from(counts.entries())
      .map(([sensor, count]) => ({ sensor, count }))
      .sort((a, b) => b.count - a.count)
  }, [events])

  const recentActions = useMemo(() => events.slice(0, 8), [events])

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
                Sensor: {sensorLabel(selectedEvent)} · Context: {contextLabel(selectedEvent)} · Process: {selectedEvent.process_name || '—'} · Category: {selectedEvent.category || '—'} · Event id: {selectedEvent.event_id || '—'}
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

          <div key="activity" className="grid grid-cols-1 xl:grid-cols-3 gap-6">
            <div className="xl:col-span-2 card p-4" data-testid="kraken-activity-panel">
              <div className="flex items-center justify-between gap-2 mb-3">
                <h2 className="text-sm font-bold text-foreground flex items-center gap-2"><Activity size={15} className="text-cyan-400" /> Attacker actions by sensor</h2>
                <span className="text-[10px] uppercase tracking-widest text-[hsl(var(--muted-foreground))]">from ingested events</span>
              </div>
              {sensorActivity.length > 0 ? (
                <div className="h-44 w-full" role="img" aria-label="Attacker actions by sensor bar chart">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={sensorActivity} margin={{ top: 4, right: 8, bottom: 0, left: -18 }}>
                      <CartesianGrid vertical={false} stroke="hsl(var(--chart-grid))" strokeDasharray="2 4" />
                      <XAxis dataKey="sensor" tick={{ fill: 'hsl(var(--chart-axis))', fontSize: 10 }} axisLine={false} tickLine={false} />
                      <YAxis allowDecimals={false} tick={{ fill: 'hsl(var(--chart-axis))', fontSize: 10 }} axisLine={false} tickLine={false} />
                      <Tooltip contentStyle={{ background: 'hsl(var(--card))', border: '1px solid hsl(var(--border))', borderRadius: 8, fontSize: 11 }} />
                      <Bar dataKey="count" name="Events" fill="hsl(var(--chart-cpu))" radius={[4, 4, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              ) : (
                <p className="text-xs text-[hsl(var(--muted-foreground))] italic">No attacker activity in this window.</p>
              )}
              <div className="mt-4 border-t border-[hsl(var(--border))] pt-3">
                <h3 className="text-xs font-bold text-foreground flex items-center gap-2 mb-2"><Terminal size={13} className="text-rose-400" /> Recent attacker actions</h3>
                {recentActions.length === 0 ? (
                  <p className="text-xs text-[hsl(var(--muted-foreground))] italic">No captured actions.</p>
                ) : (
                  <ul className="space-y-1.5">
                    {recentActions.map(event => (
                      <li key={event.id} className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 text-xs border-b border-[hsl(var(--border))] pb-1.5 last:border-0 last:pb-0">
                        <span className="font-mono text-cyan-400">{event.src_ip || '—'}</span>
                        <span className="text-[hsl(var(--muted-foreground))]">{event.time ? timeAgo(event.time) : '—'}</span>
                        <span className="rounded border border-[hsl(var(--border))] px-1 text-[10px] text-slate-300">{event.process_name || event.protocol || 'unknown'}</span>
                        <span className="text-slate-300 break-all">{event.command_line || event.message || '—'}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>

            <div className="card p-4 space-y-3" data-testid="kraken-camouflage-panel">
              <h2 className="text-sm font-bold text-foreground flex items-center gap-2"><Eye size={15} className="text-amber-400" /> Camouflage &amp; consumption</h2>
              <div className="grid grid-cols-2 gap-2 text-xs">
                <div className="rounded-lg border border-[hsl(var(--border))] p-2"><div className="text-[10px] uppercase tracking-widest text-[hsl(var(--muted-foreground))]">Container sensors</div><div className="font-bold text-foreground mt-0.5">9 emulated</div><div className="text-[hsl(var(--muted-foreground))]">protocol dialogue, no host execution</div></div>
                <div className="rounded-lg border border-[hsl(var(--border))] p-2"><div className="text-[10px] uppercase tracking-widest text-[hsl(var(--muted-foreground))]">High-interaction VM</div><div className="font-bold text-foreground mt-0.5">opt-in KVM</div><div className="text-[hsl(var(--muted-foreground))]">XFCE/xrdp desktop, loopback forwards</div></div>
              </div>
              <p className="text-[11px] text-[hsl(var(--muted-foreground))] flex items-start gap-1.5"><Gauge size={13} className="mt-0.5 shrink-0" /> Live VM memory/CPU/serial bytes and sensor telemetry are read in the Kraken console; this page does not proxy Kraken operational data.</p>
              <ul className="space-y-1 text-[11px]">
                {CAMOUFLAGE_CLASSES.map(row => (
                  <li key={row.sensor} className="flex gap-2 border-b border-[hsl(var(--border))] pb-1 last:border-0 last:pb-0">
                    <span className="font-mono w-14 shrink-0 text-slate-300">{row.sensor}</span>
                    <span className={cn('shrink-0', row.mode === 'banner only' ? 'text-red-300' : row.mode === 'emulated shell' ? 'text-amber-300' : 'text-cyan-300')}>{row.mode}</span>
                    <span className="text-[hsl(var(--muted-foreground))]">{row.detail}</span>
                  </li>
                ))}
              </ul>
              <p className="text-[10px] text-[hsl(var(--muted-foreground))] italic">No claim of undetectability: container decoys emulate dialogue; only the KVM guest runs a real desktop operating system.</p>
              <button
                type="button"
                onClick={() => openKraken('./')}
                disabled={ssoDisabled || krakenUnreachable}
                className="btn btn-ghost py-1 px-2 text-xs border border-[hsl(var(--border))] disabled:opacity-40 disabled:cursor-not-allowed"
              >
                <ExternalLink size={13} /> Open live consumption in Kraken
              </button>
            </div>
          </div>

          <div key="attacker-view" className="card p-4 space-y-3" data-testid="kraken-attacker-view-panel">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-bold text-foreground flex items-center gap-2"><Eye size={15} className="text-amber-400" /> Attacker view: what the attacker sees</h2>
              <span className="text-[10px] uppercase tracking-widest text-[hsl(var(--muted-foreground))]">from ingested events · heuristic MITRE labels</span>
            </div>
            <p className="text-[11px] text-[hsl(var(--muted-foreground))]">
              Each decoy presents a plausible host name, role and exposure so recon finds a reason to probe it.
              Explanations describe the attacker's likely goal; they are not a verified model of every attacker.
            </p>
            <p className="text-[10px] text-[hsl(var(--muted-foreground))]" title={CONTEXT_HINT}>{CONTEXT_HINT}</p>
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-2">
              {ATTACKER_VIEW.map(row => (
                <div key={row.sensor} className="rounded-lg border border-[hsl(var(--border))] p-2.5 text-xs space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-bold text-slate-200">{row.sensor}</span>
                    <span className="font-mono text-[10px] text-cyan-400">{row.host}</span>
                  </div>
                  <div className="text-[10px] text-[hsl(var(--muted-foreground))]">{row.exposure}</div>
                  <p className="text-slate-300"><span className="font-semibold">Why targeted:</span> {row.why}</p>
                  <p className="text-[hsl(var(--muted-foreground))]"><span className="font-semibold">What it sees:</span> {row.sees}</p>
                </div>
              ))}
            </div>
            <div className="border-t border-[hsl(var(--border))] pt-3">
              <h3 className="text-xs font-bold text-foreground mb-2">Interpreted recent actions</h3>
              {recentActions.length === 0 ? (
                <p className="text-xs text-[hsl(var(--muted-foreground))] italic">No captured actions to interpret.</p>
              ) : (
                <ul className="space-y-1.5">
                  {recentActions.map(event => {
                    const meaning = interpretAttackerAction(event)
                    return (
                      <li key={`view-${event.id}`} className="text-xs border-b border-[hsl(var(--border))] pb-1.5 last:border-0 last:pb-0">
                        <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                          <span className="font-mono text-cyan-400">{event.src_ip || '—'}</span>
                          <span className="rounded border border-[hsl(var(--border))] px-1 text-[10px] text-slate-300">{sensorLabel(event)}</span>
                          <span
                            title={CONTEXT_HINT}
                            className={cn(
                              'rounded border px-1 text-[10px] font-semibold uppercase',
                              contextLabel(event) === 'LAB'
                                ? 'border-purple-500/40 bg-purple-500/10 text-purple-200'
                                : contextLabel(event) === 'SENSOR'
                                  ? 'border-cyan-500/40 bg-cyan-500/10 text-cyan-200'
                                  : 'border-[hsl(var(--border))] text-[hsl(var(--muted-foreground))]',
                            )}
                          >
                            {contextLabel(event)}
                          </span>
                          <span className="rounded bg-amber-500/10 border border-amber-500/30 px-1 text-[10px] text-amber-200">{meaning.label}</span>
                          <span className="font-mono text-[10px] text-purple-300">{meaning.mitre}</span>
                        </div>
                        <div className="text-slate-300 break-all mt-0.5">{event.command_line || event.message || '—'}</div>
                        <div className="text-[hsl(var(--muted-foreground))] mt-0.5">{meaning.explanation}</div>
                      </li>
                    )
                  })}
                </ul>
              )}
            </div>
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
                        <th className="text-left px-4 py-2 font-bold" title={CONTEXT_HINT}>Sensor · context</th>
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
                          <td className="px-4 py-2.5 text-slate-300 whitespace-nowrap">
                            <span className="font-mono">{sensorLabel(e)}</span>
                            <span
                              title={CONTEXT_HINT}
                              className={cn(
                                'ml-1.5 rounded border px-1 text-[10px] font-semibold uppercase',
                                contextLabel(e) === 'LAB'
                                  ? 'border-purple-500/40 bg-purple-500/10 text-purple-200'
                                  : contextLabel(e) === 'SENSOR'
                                    ? 'border-cyan-500/40 bg-cyan-500/10 text-cyan-200'
                                    : 'border-[hsl(var(--border))] text-[hsl(var(--muted-foreground))]',
                              )}
                            >
                              {contextLabel(e)}
                            </span>
                          </td>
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
            Operational Kraken data (sessions, credentials, sensors, sandbox, unified session timelines and the
            candidate VM serial correlation) stays in the Kraken UI. This page never exposes credentials and provides
            no write action against Kraken.
          </p>
        </>
      )}
    </div>
  )
}
