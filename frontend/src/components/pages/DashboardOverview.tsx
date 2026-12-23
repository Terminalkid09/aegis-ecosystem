import { useEffect, useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  AlertTriangle, Shield, Activity, TrendingUp,
  Cpu, Monitor,
} from 'lucide-react'
import {
  AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Legend, Brush,
} from 'recharts'
import { statsAPI, incidentsAPI, healthAPI } from '@/services/api'
import { useAppStore } from '@/store/appStore'
import { cn, formatDisk, timeAgo, asArray } from '@/lib/utils'
import { fleetGroup, GROUP_LABEL } from '@/lib/fleetGroup'
import { useRovingList } from '@/hooks/useRovingList'

export default function DashboardOverview() {
  const { liveStats, setCurrentPage } = useAppStore()

  const { data: statsData } = useQuery({
    queryKey: ['stats'],
    queryFn: () => statsAPI.getStats().then(r => r.data),
    refetchInterval: 30000,
  })

  const { data: telemetry = [] } = useQuery({
    queryKey: ['telemetry-recent'],
    // Audit schermo-nero: asArray, mai `|| []` (un oggetto truthy non-array
    // crashava i .filter a valle).
    // 600 punti = ~30 minuti con telemetria a 10s: la finestra che serve per
    // guardare indietro nel grafico senza riprendere tutto da capo.
    // `slim`: il grafico e la lista usano quattro campi, e la riga completa
    // pesa ~8 KB per via dei blob network_flows/processes. Senza slim erano
    // 4,9 MB per richiesta ogni 15s, per dati che qui non si mostrano.
    queryFn: () => statsAPI.getRecentTelemetry({ limit: 600, slim: true }).then(r => asArray(r.data)),
    // 5 s: il campione host arriva ogni 10 s, quindi il ritardo percepito
    // scende da ~25 s (10 di campione + 15 di polling) a ~15 s.
    refetchInterval: 5000,
  })

  const { data: activity = [] } = useQuery({
    queryKey: ['activity'],
    queryFn: () => statsAPI.getActivity({ limit: 15 }).then(r => asArray(r.data)),
    refetchInterval: 15000,
  })

  const { data: agents = [] } = useQuery({
    queryKey: ['agents-overview'],
    queryFn: () => statsAPI.getAgents({ limit: 200 }).then(r => asArray(r.data)),
    refetchInterval: 30000,
  })

  const { data: incidentsData } = useQuery({
    queryKey: ['incidents-overview'],
    queryFn: () => incidentsAPI.list({}).then(r => r.data),
    refetchInterval: 30000,
  })

  const { data: healthData, isError: healthError } = useQuery({
    queryKey: ['pipeline-health'],
    // Audit F4+E2E: /health/ready al root via healthAPI (l'URL /api/v1/...
    // non esiste sul brain e dava 404 -> strip sempre "unknown").
    queryFn: () => healthAPI.ready().then(r => r.data),
    refetchInterval: 20000,
  })

  // Merge WS live data with REST stats
  const stats = useMemo(() => ({ ...statsData, ...liveStats }), [statsData, liveStats])

  const threatLevel = useMemo(() => {
    const critical = stats?.current_critical_alerts ?? 0
    const high = stats?.current_high_alerts ?? 0
    const medium = stats?.current_medium_alerts ?? 0
    const unresolved = stats?.unresolved_alerts ?? 0
    if (critical > 0) return { label: 'CRITICAL', color: 'severity-text-critical', accent: 'bg-[hsl(var(--severity-critical))]', bg: 'border-[hsl(var(--severity-critical)/0.35)] bg-[hsl(var(--severity-critical)/0.08)]' }
    if (high > 2 || unresolved > 20) return { label: 'WARNING', color: 'severity-text-high', accent: 'bg-[hsl(var(--severity-high))]', bg: 'border-[hsl(var(--severity-high)/0.35)] bg-[hsl(var(--severity-high)/0.08)]' }
    if (high > 0 || medium > 5 || unresolved > 5) return { label: 'ELEVATED', color: 'severity-text-medium', accent: 'bg-[hsl(var(--severity-medium))]', bg: 'border-[hsl(var(--severity-medium)/0.35)] bg-[hsl(var(--severity-medium)/0.08)]' }
    if (unresolved > 0) return { label: 'GUARDED', color: 'severity-text-low', accent: 'bg-[hsl(var(--severity-low))]', bg: 'border-[hsl(var(--severity-low)/0.35)] bg-[hsl(var(--severity-low)/0.08)]' }
    return { label: 'NORMAL', color: 'severity-text-ok', accent: 'bg-[hsl(var(--severity-ok))]', bg: 'border-[hsl(var(--severity-ok)/0.35)] bg-[hsl(var(--severity-ok)/0.08)]' }
  }, [stats])

  // Ogni campione con host, in ordine di tempo. Una riga senza host
  // cpu/ram (es. un evento di processo) eredita l'ultimo valore noto del
  // host: Number(null) sarebbe 0, e 0 nelle medie dei bucket deforma la
  // serie. Il filtro sul null non basta: un valore non numerico finiva come
  // "NaN" sulla Y, quindi si valida qui.
  const telemetryRows = useMemo(() => {
    const rows = (telemetry as any[])
      .map(t => ({
        ts: new Date(t.timestamp).getTime(),
        host: t.hostname || t.agent_id || 'unknown',
        cpu: t.cpu_usage,
        ram: t.ram_usage,
      }))
      .filter(r => Number.isFinite(r.ts));
    const last = new Map<string, { cpu: number | null; ram: number | null }>();
    for (const r of rows.sort((a, b) => a.ts - b.ts)) {
      const known = last.get(r.host) || { cpu: null, ram: null };
      if (typeof r.cpu === 'number') known.cpu = r.cpu;
      if (typeof r.ram === 'number') known.ram = r.ram;
      r.cpu = known.cpu;
      r.ram = known.ram;
      last.set(r.host, known);
    }
    return rows.filter(r => Number.isFinite(r.cpu) && Number.isFinite(r.ram));
  }, [telemetry])

  // Host presenti, dal più attivo: senza questa lista non si può dire a chi
  // appartiene una linea, e con più agenti una serie sola è una bugia.
  const hosts = useMemo(() => {
    const counts = new Map<string, number>()
    telemetryRows.forEach(r => counts.set(r.host, (counts.get(r.host) || 0) + 1))
    return [...counts.entries()].sort((a, b) => b[1] - a[1]).map(([h]) => h)
  }, [telemetryRows])

  const [chartHost, setChartHost] = useState<string>('all')
  // Finestra iniziale corta: con tutta la storia caricata il grafico copre ore,
  // quindi un campione nuovo ogni 12s sposta la linea di 1/600 di larghezza e
  // sembra fermo. Partendo da 15 minuti il tempo che passa si vede.
  const [chartWindow, setChartWindow] = useState<number>(15 * 60_000)
  // Range del brush: serve per sapere quanto è larga la finestra VISIBILE, che
  // dopo uno zoom non è più quella dei dati caricati.
  const [zoomRange, setZoomRange] = useState<{ startIndex: number; endIndex: number } | null>(null)

  const chartData = useMemo(() => {
    const rows = telemetryRows.filter(r => chartHost === 'all' || r.host === chartHost)
    const win = chartWindow > 0 ? rows.filter(r => r.ts >= rows[rows.length - 1]!.ts - chartWindow) : rows

    if (chartHost !== 'all') {
      // Un host: un punto per campione. Niente aggregazione, niente ambiguità.
      return win.map(r => ({
        time: r.ts,
        cpu: +r.cpu.toFixed(1),
        ram: +r.ram.toFixed(1),
        host: r.host,
        points: 1,
      }))
    }

    // "All hosts": un punto per campione sarebbe una linea che salta da un
    // host all'altro. Si aggrega per finestra di telemetria (10s) e lo si dice.
    const buckets = new Map<number, { cpu: number[]; ram: number[] }>()
    win.forEach(r => {
      const key = Math.floor(r.ts / 10000) * 10000
      const b = buckets.get(key) ?? { cpu: [], ram: [] }
      b.cpu.push(r.cpu)
      b.ram.push(r.ram)
      buckets.set(key, b)
    })
    return [...buckets.entries()]
      .sort((a, b) => a[0] - b[0])
      .map(([key, b]) => ({
        time: key,
        cpu: +(b.cpu.reduce((s, v) => s + v, 0) / b.cpu.length).toFixed(1),
        ram: +(b.ram.reduce((s, v) => s + v, 0) / b.ram.length).toFixed(1),
        host: `${b.cpu.length} host`,
        points: b.cpu.length,
      }))
  }, [telemetryRows, chartHost, chartWindow])

  // Etichette dell'asse: al minuto quando la finestra visibile è ampia, al
  // secondo solo se si è zoomati dentro. Prima mostravano sempre i secondi e
  // l'asse diventava una fila di orari illeggibile; il dettaglio al secondo
  // resta nel tooltip e nei tick quando la finestra è stretta.
  const visibleSpan = useMemo(() => {
    if (chartData.length < 2) return 0
    if (zoomRange && zoomRange.endIndex > zoomRange.startIndex) {
      const a = chartData[Math.max(0, Math.min(zoomRange.startIndex, chartData.length - 1))]!.time
      const b = chartData[Math.max(0, Math.min(zoomRange.endIndex, chartData.length - 1))]!.time
      return b - a
    }
    return chartData[chartData.length - 1]!.time - chartData[0]!.time
  }, [chartData, zoomRange])

  const fmtClock = (ts: number) =>
    visibleSpan < 10 * 60_000
      ? new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
      : new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })

  // Età dell'ultimo campione: è la risposta verificabile a "è in tempo reale?"
  const [nowTick, setNowTick] = useState(() => Date.now())
  useEffect(() => {
    const t = setInterval(() => setNowTick(Date.now()), 5000)
    return () => clearInterval(t)
  }, [])
  const latestAge = telemetryRows.length ? Math.max(0, Math.round((nowTick - telemetryRows[telemetryRows.length - 1]!.ts) / 1000)) : null

  const incidents = useMemo(
    () => (incidentsData as { items?: unknown[] } | undefined)?.items ?? (Array.isArray(incidentsData) ? incidentsData : []),
    [incidentsData],
  )
  const degradedCount = (agents as any[]).filter((a: any) => a.status === 'stale' || a.status === 'offline' || (a.quality && String(a.quality).startsWith('degraded'))).length
  const eventsLost = (stats?.events_seq_gaps ?? 0) + (stats?.events_duplicated ?? 0)

  const healthItems = useMemo(() => {
    const checks = (healthData as any)?.checks ?? {}
    const order = ['database', 'redis', 'pipeline', 'pki', 'mtls']
    return order.map((name) => {
      const c = checks[name]
      const status = c?.status ?? (healthData ? 'unknown' : healthError ? 'unreachable' : 'checking')
      const color = status === 'healthy'
        ? 'text-emerald-400'
        : status === 'degraded'
          ? 'text-yellow-400'
          : status === 'checking'
            ? 'text-[hsl(var(--muted-foreground))]'
            : 'text-red-400'
      return { name, status, color }
    })
  }, [healthData, healthError])
  // Punteggio di rischio per TIPOLOGIA di agente (unified / sensor only /
  // other), non per un campo "site" che non e' ne' un luogo verificato ne' un
  // asset: offline/isolato pesa 3, stale 1, incidente aperto 5/3/1 con la
  // gravita'. E' un indice operativo, non una misura di esposizione.
  const riskByGroup = useMemo(() => {
    const m: Record<string, number> = {}
    ;(agents as any[]).forEach((a: any) => {
      const g = GROUP_LABEL[fleetGroup(a)]
      if (a.status === 'offline' || a.isolated) m[g] = (m[g] || 0) + 3
      else if (a.status === 'stale') m[g] = (m[g] || 0) + 1
    })
    ;(incidents as any[]).forEach((inc: any) => {
      if (inc.status === 'open' || inc.status === 'investigating') {
        const agent = inc.agent_id
          ? (agents as any[]).find((a: any) => a.agent_id === inc.agent_id)
          : null
        const g = agent ? GROUP_LABEL[fleetGroup(agent)] : GROUP_LABEL.other
        m[g] = (m[g] || 0) + (inc.severity === 'CRITICAL' ? 5 : inc.severity === 'HIGH' ? 3 : 1)
      }
    })
    return Object.entries(m).sort((a, b) => b[1] - a[1]).slice(0, 5)
  }, [agents, incidents])

  const STAT_CARDS = [
    { label: 'Total Alerts',    value: stats?.total_alerts ?? 0,            icon: AlertTriangle, tone: 'bg-[hsl(var(--severity-low)/0.12)] text-[hsl(var(--severity-low))] border-[hsl(var(--severity-low)/0.25)]', page: 'alerts' as const },
    { label: 'Unresolved',      value: stats?.unresolved_alerts ?? 0,        icon: Shield,        tone: 'bg-[hsl(var(--severity-medium)/0.12)] text-[hsl(var(--severity-medium))] border-[hsl(var(--severity-medium)/0.25)]', page: 'alerts' as const },
    { label: 'Active Agents',   value: stats?.active_agents ?? 0,            icon: Monitor,       tone: 'bg-[hsl(var(--severity-ok)/0.12)] text-[hsl(var(--severity-ok))] border-[hsl(var(--severity-ok)/0.25)]', page: 'agents' as const },
    { label: 'Critical Threats',value: stats?.current_critical_alerts ?? 0,  icon: TrendingUp,    tone: 'bg-[hsl(var(--severity-critical)/0.12)] text-[hsl(var(--severity-critical))] border-[hsl(var(--severity-critical)/0.25)]', page: 'alerts' as const },
  ]
  const { containerRef: statsRef, getItemProps: statItemProps } = useRovingList<HTMLDivElement>({
    count: STAT_CARDS.length,
    onActivate: (index) => {
      const target = STAT_CARDS[index]?.page
      if (target) setCurrentPage(target)
    },
  })

  return (
    <div className="space-y-6 animate-slide-in">
      {/* Header */}
      <div className="flex items-end justify-between">
        <div>
          <p className="eyebrow">Overview</p>
          <h1 className="page-title mt-1">Security Dashboard</h1>
          <p className="page-subtitle mt-1">Real-time threat monitoring</p>
        </div>
        {liveStats && (
          <div className="flex items-center gap-1.5 text-xs text-emerald-400 bg-emerald-400/10 border border-emerald-400/20 px-2.5 py-1 rounded-full">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
            Live
          </div>
        )}
      </div>

      {/* Threat Level */}
      <div className={cn('relative overflow-hidden rounded-xl border p-5 shadow-elevation-raised', threatLevel.bg)}>
        <div className={cn('absolute inset-y-0 left-0 w-1', threatLevel.accent)} aria-hidden="true" />
        <div className="flex items-center justify-between gap-4">
          <div>
            <p className="eyebrow mb-1.5">Threat Level</p>
            <p className={cn('text-4xl font-black tracking-tight sm:text-5xl', threatLevel.color)}>{threatLevel.label}</p>
            <p className="mt-2 text-xs text-[hsl(var(--muted-foreground))]">
              Current posture derived from open detections and unresolved alerts.
            </p>
          </div>
          <div className={cn('hidden h-16 w-16 shrink-0 items-center justify-center rounded-2xl border border-[hsl(var(--border))] bg-[hsl(var(--card)/0.6)] sm:flex', threatLevel.color)}>
            <AlertTriangle size={30} strokeWidth={1.6} aria-hidden="true" />
          </div>
        </div>
      </div>

      {/* Stat Cards */}
      <p className="text-[11px] text-[hsl(var(--muted-foreground))]">←/→ select a posture card · Enter opens the underlying screen</p>
      <div ref={statsRef} data-testid="dashboard-stats" className="grid grid-cols-2 xl:grid-cols-4 gap-4">
        {STAT_CARDS.map(({ label, value, icon: Icon, tone }, index) => (
          <button
            key={label}
            type="button"
            {...statItemProps(index)}
            onClick={() => setCurrentPage(STAT_CARDS[index].page)}
            className="card p-5 text-left hover:border-[hsl(var(--primary)/0.3)] transition-all duration-200 group cursor-pointer"
          >
            <div className="flex items-start justify-between gap-3">
              <div className="min-w-0">
                <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-[0.12em] text-[hsl(var(--muted-foreground))]">{label}</p>
                <p className="text-3xl font-bold tabular-nums tracking-tight text-foreground">{value}</p>
              </div>
              <div className={cn('flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border', tone)}>
                <Icon size={17} aria-hidden="true" />
              </div>
            </div>
          </button>
        ))}
      </div>

      {/* SOC Health Strip */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
        <div className="card p-3">
          <p className="text-[10px] uppercase tracking-widest text-[hsl(var(--muted-foreground))]">Online / Stale / Offline</p>
          <p className="text-sm font-mono text-foreground mt-1">{stats?.active_agents ?? 0} / {stats?.stale_agents ?? 0} / {stats?.offline_agents ?? 0}</p>
        </div>
        <div className="card p-3">
          <p className="text-[10px] uppercase tracking-widest text-[hsl(var(--muted-foreground))]">Events lost (gaps)</p>
          <p className="text-sm font-mono text-foreground mt-1">{eventsLost} · dup {stats?.events_duplicated ?? 0}</p>
        </div>
        <div className="card p-3">
          <p className="text-[10px] uppercase tracking-widest text-[hsl(var(--muted-foreground))]">Sensors degraded</p>
          <p className="text-sm font-mono text-yellow-400 mt-1">{degradedCount}</p>
        </div>
        <div className="card p-3">
          <p className="text-[10px] uppercase tracking-widest text-[hsl(var(--muted-foreground))]">Incidents open</p>
          <p className="text-sm font-mono text-foreground mt-1">{(incidents as any[]).filter((i: any) => i.status === 'open' || i.status === 'investigating').length}</p>
        </div>
        <div className="card p-3">
          <p className="text-[10px] uppercase tracking-widest text-[hsl(var(--muted-foreground))]" title="Indice operativo per tipologia: offline/isolato 3, stale 1, incidente aperto 5/3/1 secondo la gravita'">Risk by group</p>
          <div className="text-xs font-mono text-foreground mt-1 space-y-0.5">
            {riskByGroup.length === 0 ? <span className="text-[hsl(var(--muted-foreground))]">—</span> : riskByGroup.map(([s, v]) => (
              <div key={s} className="flex justify-between"><span>{s}</span><span className={cn(v > 5 ? 'text-red-400' : v > 2 ? 'text-yellow-400' : 'text-emerald-400')}>{v}</span></div>
            ))}
          </div>
        </div>
      </div>

      {/* Pipeline Health Strip */}
      <div className="card p-3 flex items-center gap-2 flex-wrap">
        <p className="text-[10px] uppercase tracking-widest text-[hsl(var(--muted-foreground))] mr-1">Pipeline</p>
        {healthItems.map(({ name, status, color }) => (
          <span key={name} className={cn('text-xs font-mono px-2 py-0.5 rounded border', {
            'text-emerald-400 border-emerald-400/20 bg-emerald-400/5': status === 'healthy',
            'text-yellow-400 border-yellow-400/20 bg-yellow-400/5': status === 'degraded',
            'text-red-400 border-red-400/20 bg-red-400/5': status === 'unhealthy' || status === 'unreachable',
            'text-[hsl(var(--muted-foreground))] border-[hsl(var(--border))]': status === 'checking',
          })}>
            <span className={cn('w-1.5 h-1.5 rounded-full inline-block mr-1 align-middle', color)} />
            {name}:{status}
          </span>
        ))}
        {!healthData && !healthError && (
          <span className="text-xs text-[hsl(var(--muted-foreground))] italic">checking health endpoint…</span>
        )}
        {healthError && (
          <span className="text-xs text-[hsl(var(--muted-foreground))] italic">health endpoint unreachable</span>
        )}
      </div>

      {/* Chart */}
      <div className="card p-6">
        <div className="flex items-center justify-between mb-4 flex-wrap gap-3">
          <div>
            <h3 className="section-title text-base">Host Telemetry — agents</h3>
            <p className="text-[10px] text-[hsl(var(--muted-foreground))] mt-0.5">
              {chartData.length} samples · one every ~12s
              {chartHost === 'all' && hosts.length > 0 && ` · averaged across ${hosts.length} host${hosts.length > 1 ? 's' : ''}`}
              {' · drag the strip below to zoom'}
            </p>
            <p className="text-[10px] mt-0.5">
              {latestAge === null ? (
                <span className="text-[hsl(var(--muted-foreground))]">no sample received yet</span>
              ) : (
                <span className={cn(latestAge < 40 ? 'text-emerald-400' : 'text-yellow-400')}>
                  latest sample {latestAge}s ago{latestAge >= 40 ? ' — sensor may be stalled' : ''}
                </span>
              )}
              <span className="text-[hsl(var(--muted-foreground))]">
                {' '}· CPU/RAM come from the telemetry agent; the Guard sensor emits process events, which show up as alerts, not here.
              </span>
            </p>
          </div>
          <div className="flex items-center gap-3 flex-wrap">
            {hosts.length > 1 && (
              <select
                value={chartHost}
                onChange={e => { setChartHost(e.target.value); setZoomRange(null) }}
                className="bg-[hsl(var(--secondary))] border border-[hsl(var(--border))] rounded-md text-xs text-foreground px-2 py-1.5 outline-none focus:border-[hsl(var(--primary)/0.5)] max-w-[200px]"
              >
                <option value="all">All hosts ({hosts.length})</option>
                {hosts.map(h => <option key={h} value={h}>{h}</option>)}
              </select>
            )}
            <div className="flex rounded-md border border-[hsl(var(--border))] overflow-hidden">
              {[{ l: '5m', v: 5 * 60_000 }, { l: '15m', v: 15 * 60_000 }, { l: '1h', v: 60 * 60_000 }, { l: 'All', v: 0 }].map(({ l, v }) => (
                <button
                  key={l}
                  onClick={() => { setChartWindow(v); setZoomRange(null) }}
                  className={cn('px-2.5 py-1.5 text-[10px] font-bold uppercase tracking-wide transition-colors',
                    chartWindow === v ? 'bg-[hsl(var(--primary)/0.2)] text-[hsl(var(--primary))]' : 'text-[hsl(var(--muted-foreground))] hover:text-foreground hover:bg-[hsl(var(--secondary))]')}
                >
                  {l}
                </button>
              ))}
            </div>
            <div className="flex items-center gap-4 text-xs text-[hsl(var(--muted-foreground))]">
              <span className="flex items-center gap-1.5"><span className="inline-block h-2 w-2 rounded-full bg-[hsl(var(--chart-cpu))]" />CPU</span>
              <span className="flex items-center gap-1.5"><span className="inline-block h-2 w-2 rounded-full bg-[hsl(var(--chart-ram))]" />RAM</span>
            </div>
          </div>
        </div>
        <div className="h-72">
          {chartData.length > 0 ? (
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={chartData} margin={{ top: 5, right: 5, bottom: 0, left: 0 }}>
                <defs>
                  <linearGradient id="cpu" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%"  stopColor="hsl(var(--chart-cpu))" stopOpacity={0.3} />
                    <stop offset="95%" stopColor="hsl(var(--chart-cpu))" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="ram" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%"  stopColor="hsl(var(--chart-ram))" stopOpacity={0.3} />
                    <stop offset="95%" stopColor="hsl(var(--chart-ram))" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="hsl(var(--chart-grid))" />
                {/* Asse numerico con secondi: i campioni a 10s non si sovrappongono
                    più sull'etichetta del minuto, e il tooltip dice l'istante esatto. */}
                <XAxis dataKey="time" type="number" scale="time" domain={['dataMin', 'dataMax']}
                       tickFormatter={fmtClock} tick={{ fill: 'hsl(var(--chart-axis))', fontSize: 11 }}
                       tickLine={false} axisLine={false} minTickGap={90} />
                <YAxis tick={{ fill: 'hsl(var(--chart-axis))', fontSize: 11 }} tickLine={false} axisLine={false} unit="%" domain={[0, 100]} width={32} />
                <Tooltip
                  contentStyle={{ background: 'hsl(var(--card))', border: '1px solid hsl(var(--border))', borderRadius: '8px', fontSize: '12px' }}
                  labelStyle={{ color: 'hsl(var(--foreground))' }}
                  labelFormatter={(t: any) => new Date(Number(t)).toLocaleString()}
                  formatter={(v: any, name: any) => [`${Number(v).toFixed(1)}%`, name]}
                />
                <Legend wrapperStyle={{ fontSize: 11, paddingTop: 4 }} />
                {/* Niente punti sulla linea: 600 pallini facevano sembrare il
                    grafico una serie di istanze fisse, e il brush che scorre
                    non corrispondeva a nessuno di quei punti. La linea è
                    continua, il valore puntuale lo dà il tooltip al passaggio. */}
                <Area type="monotone" dataKey="cpu" stroke="hsl(var(--chart-cpu))" strokeWidth={2} fill="url(#cpu)"
                      dot={false} activeDot={{ r: 3 }} name="CPU" />
                <Area type="monotone" dataKey="ram" stroke="hsl(var(--chart-ram))" strokeWidth={2} fill="url(#ram)"
                      dot={false} activeDot={{ r: 3 }} name="RAM" />
                {/* Brush = lo scroll che mancava: si restringe la finestra e si
                    torna indietro sui punti intermedi invece di vederli
                    compattati in una riga sola. */}
                <Brush dataKey="time" height={24} travellerWidth={8}
                       stroke="hsl(var(--muted-foreground))" fill="hsl(var(--card))"
                       tickFormatter={fmtClock}
                       onChange={r => setZoomRange({ startIndex: r.startIndex ?? 0, endIndex: r.endIndex ?? 0 })} />
              </AreaChart>
            </ResponsiveContainer>
          ) : (
            <div className="h-full flex items-center justify-center text-[hsl(var(--muted-foreground))] text-sm">
              No telemetry data yet — agents will populate this chart.
            </div>
          )}
        </div>
      </div>

      {/* Bottom Grid: Telemetry + Activity */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        {/* Live Telemetry */}
        <div className="card p-6">
          <h3 className="section-title mb-3 flex items-center gap-2 text-[14px]">
            <Cpu size={15} className="text-cyan-400" /> Live Telemetry
          </h3>
          <div className="space-y-2 max-h-72 overflow-y-auto">
            {(telemetry as any[]).slice(0, 12).map((row: any, i: number) => (
              <div key={row.id ?? i} className="flex items-center gap-3 p-2.5 rounded-lg bg-[hsl(var(--secondary))] border border-[hsl(var(--border))]">
                <Monitor size={12} className="text-[hsl(var(--muted-foreground))] shrink-0" />
                <div className="flex-1 min-w-0">
                  <p className="text-xs font-semibold text-foreground truncate">{row.hostname || row.agent_id}</p>
                  <p className="text-[10px] text-[hsl(var(--muted-foreground))] uppercase">{row.agent_type || 'agent'}</p>
                </div>
                <div className="flex items-center gap-2 text-xs shrink-0">
                  <span className="text-cyan-400">{typeof row.cpu_usage === 'number' ? `${row.cpu_usage.toFixed(0)}% CPU` : '-'}</span>
                  <span className="text-purple-400">{typeof row.ram_usage === 'number' ? `${row.ram_usage.toFixed(0)}% RAM` : '-'}</span>
                  <span className="text-[hsl(var(--muted-foreground))]">{formatDisk(row.disk_free)}</span>
                </div>
              </div>
            ))}
            {telemetry.length === 0 && (
              <p className="text-sm text-[hsl(var(--muted-foreground))] italic">No telemetry received yet.</p>
            )}
          </div>
        </div>

        {/* Activity Stream */}
        <div className="card p-6">
          <h3 className="section-title mb-3 flex items-center gap-2 text-[14px]">
            <Activity size={15} className="text-purple-400" /> Activity Stream
          </h3>
          <div className="space-y-2 max-h-72 overflow-y-auto">
            {(activity as any[]).map((item: any, index: number) => (
              <div key={`${item.type}-${item.timestamp}-${index}`} className="flex items-start gap-3 p-2.5 rounded-lg bg-[hsl(var(--secondary))] border border-[hsl(var(--border))]">
                <div className={cn('mt-1 w-2 h-2 rounded-full shrink-0', item.type === 'alert' ? 'bg-red-400 animate-pulse' : 'bg-emerald-400')} />
                <div className="flex-1 min-w-0">
                  <p className="text-xs text-foreground">{item.summary}</p>
                  <p className="text-[10px] text-[hsl(var(--muted-foreground))] mt-0.5">
                    {item.hostname || item.agent_id} · {timeAgo(item.timestamp)}
                  </p>
                </div>
              </div>
            ))}
            {activity.length === 0 && (
              <p className="text-sm text-[hsl(var(--muted-foreground))] italic">No agent activity yet.</p>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
