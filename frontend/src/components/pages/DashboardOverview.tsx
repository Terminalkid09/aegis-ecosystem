import { useEffect, useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  Activity, AlertTriangle, Cpu, Monitor, Shield, ShieldCheck, TrendingUp,
} from 'lucide-react'
import {
  AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer,
} from 'recharts'
import { statsAPI, incidentsAPI, healthAPI } from '@/services/api'
import { useAppStore } from '@/store/appStore'
import { cn, formatDisk, timeAgo, asArray } from '@/lib/utils'
import { fleetGroup, GROUP_LABEL } from '@/lib/fleetGroup'
import { useRovingList } from '@/hooks/useRovingList'
import { formatTimestampFull, localUtcOffsetLabel, sensorHealth } from '@/lib/alertQuality'
import { buildTelemetryChartData, toTelemetryRows } from '@/lib/telemetryChart'
import { ErrorState } from '@/components/common/PageState'

const HEALTH_NAMES = ['database', 'redis', 'pipeline', 'pki', 'mtls'] as const

export default function DashboardOverview() {
  const { liveStats, setCurrentPage } = useAppStore()

  const { data: statsData } = useQuery({
    queryKey: ['stats'],
    queryFn: () => statsAPI.getStats().then(r => r.data),
    refetchInterval: 30000,
  })

  const { data: telemetry = [], isLoading: telemetryLoading, isError: telemetryError, refetch: refetchTelemetry } = useQuery({
    queryKey: ['telemetry-recent'],
    queryFn: () => statsAPI.getRecentTelemetry({ limit: 600, slim: true }).then(r => asArray(r.data)),
    refetchInterval: 5000,
  })

  const { data: activity = [], isLoading: activityLoading, isError: activityError } = useQuery({
    queryKey: ['activity'],
    queryFn: () => statsAPI.getActivity({ limit: 15 }).then(r => asArray(r.data)),
    refetchInterval: 15000,
  })

  const { data: agents = [], isLoading: agentsLoading, isError: agentsError } = useQuery({
    queryKey: ['agents-overview'],
    queryFn: () => statsAPI.getAgents({ limit: 200 }).then(r => asArray(r.data)),
    refetchInterval: 30000,
  })

  const { data: incidentsData, isLoading: incidentsLoading, isError: incidentsError } = useQuery({
    queryKey: ['incidents-overview'],
    queryFn: () => incidentsAPI.list({}).then(r => r.data),
    refetchInterval: 30000,
  })

  const { data: healthData, isError: healthError } = useQuery({
    queryKey: ['pipeline-health'],
    queryFn: () => healthAPI.ready().then(r => r.data),
    refetchInterval: 20000,
  })

  const stats = useMemo(() => ({ ...statsData, ...liveStats }), [statsData, liveStats])

  const threatLevel = useMemo(() => {
    const counterKeys = [
      ['critical alerts', stats?.current_critical_alerts],
      ['high alerts', stats?.current_high_alerts],
      ['medium alerts', stats?.current_medium_alerts],
      ['unresolved alerts', stats?.unresolved_alerts],
    ] as const
    const missing = counterKeys.filter(([, value]) => value == null).map(([label]) => label)
    if (missing.length === counterKeys.length) {
      return {
        label: 'Not available',
        badge: '',
        text: 'text-[hsl(var(--muted-foreground))]',
        description: 'Alert counts have not arrived yet, so posture cannot be assessed.',
      }
    }
    const criticalKnown = typeof stats?.current_critical_alerts === 'number' ? stats.current_critical_alerts : 0
    if (criticalKnown > 0) {
      return {
        label: 'Critical',
        badge: 'badge-critical',
        text: 'severity-text-critical',
        description: `${criticalKnown} critical alert${criticalKnown === 1 ? ' is' : 's are'} open. Triage them first.`,
      }
    }
    if (missing.length > 0) {
      // A missing count is not zero: a missing critical count is not ruled out
      // as safe. Give the known summary without adopting a reassuring posture.
      return {
        label: 'Partial data',
        badge: 'badge-medium',
        text: 'text-[hsl(var(--severity-medium))]',
        description: `Some alert counts have not arrived (${missing.join(', ')}); posture cannot be fully assessed and missing counts are not zero.`,
      }
    }
    const critical = stats?.current_critical_alerts ?? 0
    const high = stats?.current_high_alerts ?? 0
    const medium = stats?.current_medium_alerts ?? 0
    const unresolved = stats?.unresolved_alerts ?? 0
    if (critical > 0) {
      return {
        label: 'Critical',
        badge: 'badge-critical',
        text: 'severity-text-critical',
        description: `${critical} critical alert${critical === 1 ? ' is' : 's are'} open. Triage them first.`,
      }
    }
    if (high > 2 || unresolved > 20) {
      return {
        label: 'Warning',
        badge: 'badge-high',
        text: 'severity-text-high',
        description: 'High-severity activity or alert backlog above the normal baseline.',
      }
    }
    if (high > 0 || medium > 5 || unresolved > 5) {
      return {
        label: 'Elevated',
        badge: 'badge-medium',
        text: 'severity-text-medium',
        description: 'Open detections are above the quiet baseline; review the queue.',
      }
    }
    if (unresolved > 0) {
      return {
        label: 'Guarded',
        badge: 'badge-low',
        text: 'severity-text-low',
        description: 'A small number of unresolved alerts remain in the queue.',
      }
    }
    return {
      label: 'Normal',
      badge: 'badge-ok',
      text: 'severity-text-ok',
      description: 'No open critical alerts. Detections and agents are within baseline.',
    }
  }, [stats])

  // CPU series reads `cpu_usage` and RAM series reads `ram_usage`;
  // toTelemetryRows keeps the last known value per host (see lib/telemetryChart).
  const telemetryRows = useMemo(() => toTelemetryRows(telemetry as any[]), [telemetry])

  const hosts = useMemo(() => {
    const counts = new Map<string, number>()
    telemetryRows.forEach(r => counts.set(r.host, (counts.get(r.host) || 0) + 1))
    return [...counts.entries()].sort((a, b) => b[1] - a[1]).map(([h]) => h)
  }, [telemetryRows])

  const [chartHost, setChartHost] = useState<string>('all')
  const [chartWindow, setChartWindow] = useState<number>(15 * 60_000)

  const chartData = useMemo(
    () => buildTelemetryChartData(telemetryRows, chartHost, chartWindow),
    [telemetryRows, chartHost, chartWindow],
  )

  const visibleSpan = chartData.length < 2
    ? 0
    : chartData[chartData.length - 1]!.time - chartData[0]!.time

  const fmtClock = (ts: number) =>
    visibleSpan < 10 * 60_000
      ? new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
      : new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })

  const [nowTick, setNowTick] = useState(() => Date.now())
  useEffect(() => {
    const t = setInterval(() => setNowTick(Date.now()), 5000)
    return () => clearInterval(t)
  }, [])
  const latestAge = telemetryRows.length
    ? Math.max(0, Math.round((nowTick - telemetryRows[telemetryRows.length - 1]!.ts) / 1000))
    : null

  const incidents = useMemo(
    () => (incidentsData as { items?: unknown[] } | undefined)?.items ?? (Array.isArray(incidentsData) ? incidentsData : []),
    [incidentsData],
  )
  const degradedCount = (
    agents as Array<{
      status?: string
      quality?: string
      capabilities?: { sensor_mode?: string | null }
      provenance?: string | null
    }>
  ).filter((a) => {
    if (a.status === 'stale' || a.status === 'offline' || (a.quality && String(a.quality).startsWith('degraded'))) return true
    const health = sensorHealth({
      sensor_mode: a.capabilities?.sensor_mode,
      provenance: a.provenance,
      status: a.status,
      quality: a.quality,
    })
    return health.isDegraded
  }).length
  const eventsLost = stats?.events_seq_gaps == null && stats?.events_duplicated == null
    ? null
    : (stats?.events_seq_gaps ?? 0) + (stats?.events_duplicated ?? 0)
  const openIncidents = (incidents as any[]).filter((i: any) => i.status === 'open' || i.status === 'investigating').length
  const incidentsSummary: number | string = incidentsLoading || incidentsError || incidentsData === undefined
    ? '—'
    : openIncidents
  const agentsSummary: number | string = agentsLoading || agentsError
    ? '—'
    : degradedCount
  const localZone = localUtcOffsetLabel()

  const healthItems = useMemo(() => {
    const checks = (healthData as any)?.checks ?? {}
    return HEALTH_NAMES.map((name) => {
      const c = checks[name]
      const status = c?.status ?? (healthData ? 'unknown' : healthError ? 'unreachable' : 'checking')
      return { name, status }
    })
  }, [healthData, healthError])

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
    return Object.entries(m).sort((a, b) => b[1] - a[1]).slice(0, 4)
  }, [agents, incidents])

  const STAT_CARDS = [
    { label: 'Total alerts', value: stats?.total_alerts ?? '—', hint: 'All recorded detections', icon: AlertTriangle, page: 'alerts' as const },
    { label: 'Unresolved', value: stats?.unresolved_alerts ?? '—', hint: 'Waiting for triage', icon: Shield, page: 'alerts' as const },
    { label: 'Active agents', value: stats?.active_agents ?? '—', hint: 'Reporting endpoints', icon: Monitor, page: 'agents' as const },
    { label: 'Critical threats', value: stats?.current_critical_alerts ?? '—', hint: 'Open critical severity', icon: TrendingUp, page: 'alerts' as const },
  ]
  const { containerRef: statsRef, getItemProps: statItemProps } = useRovingList<HTMLDivElement>({
    count: STAT_CARDS.length,
    onActivate: (index) => {
      const target = STAT_CARDS[index]?.page
      if (target) setCurrentPage(target)
    },
  })

  return (
    <div className="space-y-4 animate-fade-in">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <p className="eyebrow">Overview</p>
          <h1 className="page-title mt-0.5">Security Dashboard</h1>
          <p className="page-subtitle mt-0.5">Current posture, open detections and live host telemetry.</p>
        </div>
        <div className="flex items-center gap-2">
          {liveStats ? (
            <span className="inline-flex items-center gap-1.5 rounded-full border border-[hsl(var(--severity-ok)/0.3)] bg-[hsl(var(--severity-ok)/0.08)] px-2.5 py-1 text-[11px] font-medium text-[hsl(var(--severity-ok))]">
              <span className="h-1.5 w-1.5 rounded-full bg-[hsl(var(--severity-ok))]" aria-hidden="true" />
              Live
            </span>
          ) : (
            <span className="badge">Connecting…</span>
          )}
        </div>
      </header>

      <div className="grid gap-3 xl:grid-cols-[1fr_1.25fr]">
        {/* Posture */}
        <section className="panel flex flex-col justify-between gap-3 p-4">
          <div className="flex items-start justify-between gap-3">
            <div className="min-w-0">
              <p className="eyebrow">Current posture</p>
              <div className="mt-1 flex items-center gap-2">
                <p className={cn('text-xl font-semibold tracking-tight', threatLevel.text)}>{threatLevel.label}</p>
                <span className={cn('badge', threatLevel.badge)}>posture</span>
              </div>
              <p className="mt-1.5 max-w-lg text-xs leading-relaxed text-[hsl(var(--muted-foreground))]">
                {threatLevel.description}
              </p>
            </div>
            <span className={cn('flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-[hsl(var(--border))] bg-[hsl(var(--surface-1))]', threatLevel.text)}>
              {threatLevel.label === 'Normal'
                ? <ShieldCheck size={17} aria-hidden="true" />
                : <AlertTriangle size={17} aria-hidden="true" />}
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 border-t border-[hsl(var(--border))] pt-3 text-[11px] text-[hsl(var(--muted-foreground))]">
            <span>Incidents open <span className="font-semibold tabular-nums text-foreground">{incidentsSummary}</span></span>
            <span>Sensors degraded or unknown <span className={cn('font-semibold tabular-nums', degradedCount > 0 ? 'text-[hsl(var(--severity-medium))]' : 'text-foreground')}>{agentsSummary}</span></span>
            <span>Events lost <span className="font-semibold tabular-nums text-foreground">{eventsLost ?? '—'}</span></span>
            {riskByGroup.length > 0 && (
              <span className="inline-flex flex-wrap items-center gap-1.5">
                Risk by group
                {riskByGroup.map(([group, value]) => (
                  <span key={group} className="rounded border border-[hsl(var(--border))] bg-[hsl(var(--surface-1))] px-1.5 py-0.5 font-mono text-[10px] text-foreground">
                    {group} {value}
                  </span>
                ))}
              </span>
            )}
          </div>
        </section>

        {/* System health */}
        <section className="panel p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <p className="eyebrow">System health</p>
              <p className="mt-0.5 text-[11px] text-[hsl(var(--muted-foreground))]">Core pipeline readiness and agent liveness.</p>
            </div>
            <span className="text-[11px] text-[hsl(var(--muted-foreground))]">
              Agents <span className="font-mono text-foreground">{stats?.active_agents ?? '—'}</span> online ·{' '}
              <span className="font-mono text-foreground">{stats?.stale_agents ?? '—'}</span> stale ·{' '}
              <span className="font-mono text-foreground">{stats?.offline_agents ?? '—'}</span> offline
            </span>
          </div>
          <div className="mt-3 flex flex-wrap items-center gap-1.5">
            {healthItems.map(({ name, status }) => (
              <span
                key={name}
                className={cn(
                  'inline-flex items-center gap-1.5 rounded-md border px-2 py-1 font-mono text-[11px]',
                  status === 'healthy' && 'border-[hsl(var(--severity-ok)/0.28)] bg-[hsl(var(--severity-ok)/0.06)] text-[hsl(var(--severity-ok))]',
                  status === 'degraded' && 'border-[hsl(var(--severity-medium)/0.28)] bg-[hsl(var(--severity-medium)/0.06)] text-[hsl(var(--severity-medium))]',
                  (status === 'unhealthy' || status === 'unreachable') && 'border-[hsl(var(--severity-critical)/0.28)] bg-[hsl(var(--severity-critical)/0.06)] text-[hsl(var(--severity-critical))]',
                  (status === 'checking' || status === 'unknown') && 'border-[hsl(var(--border))] text-[hsl(var(--muted-foreground))]',
                )}
              >
                <span className={cn(
                  'h-1.5 w-1.5 rounded-full bg-current',
                  (status === 'checking' || status === 'unknown') && 'opacity-60',
                )} aria-hidden="true" />
                {name}:{status}
              </span>
            ))}
            {!healthData && !healthError && (
              <span className="text-[11px] italic text-[hsl(var(--muted-foreground))]">Checking health endpoint…</span>
            )}
            {healthError && (
              <span className="text-[11px] italic text-[hsl(var(--muted-foreground))]">Health endpoint unreachable</span>
            )}
          </div>
        </section>
      </div>

      {/* Posture stat cards */}
      <div
        ref={statsRef}
        data-testid="dashboard-stats"
        className="grid grid-cols-2 gap-3 xl:grid-cols-4"
        aria-label="Posture summary"
      >
        {STAT_CARDS.map(({ label, value, hint, icon: Icon, page }, index) => (
          <button
            key={label}
            type="button"
            {...statItemProps(index)}
            onClick={() => setCurrentPage(page)}
            className="panel group p-4 text-left transition-colors hover:border-[hsl(var(--primary)/0.4)]"
          >
            <div className="flex items-center justify-between gap-2">
              <p className="eyebrow">{label}</p>
              <Icon size={14} className="text-[hsl(var(--muted-foreground))] transition-colors group-hover:text-[hsl(var(--primary))]" aria-hidden="true" />
            </div>
            <p className="mt-1.5 text-2xl font-semibold tabular-nums tracking-tight text-foreground">{value}</p>
            <p className="mt-1 text-[11px] text-[hsl(var(--muted-foreground))]">{hint}</p>
          </button>
        ))}
      </div>

      {/* Host telemetry chart */}
      <section className="panel">
        <div className="panel-head flex-wrap">
          <div className="min-w-0">
            <h2 className="section-title text-sm">Host telemetry</h2>
            <p className="mt-0.5 text-[11px] text-[hsl(var(--muted-foreground))]">
              CPU and memory reported by telemetry agents; the Guard sensor emits process events, not host metrics. Gaps mean a metric was not collected for that sample, not zero.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {hosts.length > 1 && (
              <select
                aria-label="Telemetry host"
                value={chartHost}
                onChange={e => setChartHost(e.target.value)}
                className="input max-w-[190px] py-1 text-xs"
              >
                <option value="all">All hosts ({hosts.length})</option>
                {hosts.map(h => <option key={h} value={h}>{h}</option>)}
              </select>
            )}
            <div className="segmented" role="group" aria-label="Telemetry time range">
              {[
                { l: '5m', v: 5 * 60_000 },
                { l: '15m', v: 15 * 60_000 },
                { l: '1h', v: 60 * 60_000 },
                { l: 'All', v: 0 },
              ].map(({ l, v }) => (
                <button
                  key={l}
                  type="button"
                  onClick={() => setChartWindow(v)}
                  aria-pressed={chartWindow === v}
                  className={cn(chartWindow === v && 'active')}
                >
                  {l}
                </button>
              ))}
            </div>
          </div>
        </div>
        <div className="flex flex-wrap items-center justify-between gap-2 px-4 pt-3 text-[11px] text-[hsl(var(--muted-foreground))]">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
            <span className="flex items-center gap-1.5">
              <span className="h-0.5 w-4 rounded bg-[hsl(var(--chart-cpu))]" aria-hidden="true" /> CPU
            </span>
            <span className="flex items-center gap-1.5">
              <span className="h-0.5 w-4 rounded bg-[hsl(var(--chart-ram))]" aria-hidden="true" /> RAM
            </span>
            <span>
              {chartData.length} samples
              {chartHost === 'all' && hosts.length > 0 && ` · average across ${hosts.length} host${hosts.length > 1 ? 's' : ''}`}
              {` · times in local time (${localZone})`}
            </span>
          </div>
          {latestAge === null ? (
            <span>No sample received yet</span>
          ) : (
            <span
              className={cn(
                'inline-flex items-center gap-1.5',
                latestAge < 40 ? 'text-[hsl(var(--severity-ok))]' : 'text-[hsl(var(--severity-medium))]',
              )}
            >
              <span className="h-1.5 w-1.5 rounded-full bg-current" aria-hidden="true" />
              Latest sample {latestAge}s ago{latestAge >= 40 ? ' · sensor may be stalled' : ''}
            </span>
          )}
        </div>
        {telemetryError && (
          <div className="px-4 pb-2">
            <ErrorState message="Telemetry could not be loaded. The chart is not empty because the fleet is quiet." onRetry={() => refetchTelemetry()} />
          </div>
        )}
        <div className="h-[280px] px-1.5 pb-3 pt-2">
          {chartData.length > 0 ? (
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={chartData} margin={{ top: 8, right: 14, bottom: 0, left: 0 }}>
                <defs>
                  <linearGradient id="cpuFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="hsl(var(--chart-cpu))" stopOpacity={0.16} />
                    <stop offset="100%" stopColor="hsl(var(--chart-cpu))" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="ramFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="hsl(var(--chart-ram))" stopOpacity={0.14} />
                    <stop offset="100%" stopColor="hsl(var(--chart-ram))" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid vertical={false} stroke="hsl(var(--chart-grid))" strokeDasharray="2 4" />
                <XAxis
                  dataKey="time"
                  type="number"
                  scale="time"
                  domain={['dataMin', 'dataMax']}
                  tickFormatter={fmtClock}
                  tick={{ fill: 'hsl(var(--chart-axis))', fontSize: 10 }}
                  tickLine={false}
                  axisLine={false}
                  minTickGap={70}
                  tickMargin={8}
                />
                <YAxis
                  tick={{ fill: 'hsl(var(--chart-axis))', fontSize: 10 }}
                  tickLine={false}
                  axisLine={false}
                  unit="%"
                  domain={[0, 100]}
                  ticks={[0, 25, 50, 75, 100]}
                  width={38}
                />
                <Tooltip
                  cursor={{ stroke: 'hsl(var(--border))', strokeWidth: 1 }}
                  contentStyle={{
                    background: 'hsl(var(--popover))',
                    border: '1px solid hsl(var(--border))',
                    borderRadius: '8px',
                    boxShadow: 'var(--token-elevation-overlay)',
                    fontSize: '11px',
                    padding: '8px 10px',
                  }}
                  labelStyle={{ color: 'hsl(var(--muted-foreground))', fontSize: '10px', marginBottom: '4px' }}
                  itemStyle={{ padding: '1px 0' }}
                  labelFormatter={(t: any) => `${new Date(Number(t)).toLocaleString()} (${localZone})`}
                  formatter={(v: any, name: any) => [
                    v === null || v === undefined ? 'not collected' : `${Number(v).toFixed(1)}%`,
                    name === 'cpu' ? 'CPU' : 'RAM',
                  ]}
                />
                <Area
                  type="monotone"
                  dataKey="cpu"
                  stroke="hsl(var(--chart-cpu))"
                  strokeWidth={1.75}
                  fill="url(#cpuFill)"
                  dot={false}
                  connectNulls={false}
                  activeDot={{ r: 3, strokeWidth: 0 }}
                  isAnimationActive={false}
                />
                <Area
                  type="monotone"
                  dataKey="ram"
                  connectNulls={false}
                  stroke="hsl(var(--chart-ram))"
                  strokeWidth={1.75}
                  fill="url(#ramFill)"
                  dot={false}
                  activeDot={{ r: 3, strokeWidth: 0 }}
                  isAnimationActive={false}
                />
              </AreaChart>
            </ResponsiveContainer>
          ) : telemetryLoading ? (
            <div role="status" aria-live="polite" className="flex h-full items-center justify-center text-xs text-[hsl(var(--muted-foreground))]">
              Loading telemetry…
            </div>
          ) : telemetryError ? (
            <div className="flex h-full items-center justify-center text-xs text-[hsl(var(--severity-critical))]">
              Telemetry unavailable — this is an error, not an empty fleet.
            </div>
          ) : (
            <div className="flex h-full items-center justify-center text-xs text-[hsl(var(--muted-foreground))]">
              No telemetry data yet — agents will populate this chart.
            </div>
          )}
        </div>
        {chartData.length > 0 && (
          <details className="border-t border-[hsl(var(--border))] px-4 py-2 text-xs">
            <summary className="cursor-pointer text-[hsl(var(--muted-foreground))]">
              Accessible data table ({chartData.length} samples, local time {localZone})
            </summary>
            <div className="mt-2 max-h-56 overflow-auto">
              <table className="w-full text-left text-[11px]">
                <caption className="sr-only">Host telemetry chart data: time in local time ({localZone}), CPU percent, RAM percent. Missing values are shown as not collected, not zero.</caption>
                <thead>
                  <tr>
                    <th scope="col" className="py-1 pr-3">Time (local, {localZone})</th>
                    <th scope="col" className="py-1 pr-3">CPU %</th>
                    <th scope="col" className="py-1">RAM %</th>
                  </tr>
                </thead>
                <tbody>
                  {chartData.slice(-50).map((row) => (
                    <tr key={row.time} className="border-t border-[hsl(var(--border))]">
                      <td className="py-1 pr-3 font-mono">{new Date(row.time).toLocaleString()}</td>
                      <td className="py-1 pr-3 font-mono">{typeof row.cpu === 'number' ? `${row.cpu.toFixed(1)}%` : 'not collected'}</td>
                      <td className="py-1 font-mono">{typeof row.ram === 'number' ? `${row.ram.toFixed(1)}%` : 'not collected'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {chartData.length > 50 && (
                <p className="mt-1 text-[10px] text-[hsl(var(--muted-foreground))]">
                  Showing the last 50 of {chartData.length} samples in the table.
                </p>
              )}
            </div>
          </details>
        )}
      </section>

      {/* Live telemetry + activity */}
      <div className="grid gap-3 xl:grid-cols-2">
        <section className="panel">
          <div className="panel-head">
            <h2 className="section-title flex items-center gap-2 text-sm">
              <Cpu size={14} className="text-[hsl(var(--primary))]" aria-hidden="true" /> Live telemetry
            </h2>
            <span className="text-[10px] uppercase tracking-[0.1em] text-[hsl(var(--muted-foreground))]">latest 12</span>
          </div>
          <div className="max-h-72 overflow-y-auto px-4 py-2">
            {(telemetry as any[]).length > 0 && (
              <div className="grid grid-cols-[minmax(0,1fr)_4.5rem_4.5rem_4.5rem] gap-2 border-b border-[hsl(var(--border))] pb-1.5 text-[10px] font-semibold uppercase tracking-[0.08em] text-[hsl(var(--muted-foreground))]">
                <span>Host</span>
                <span className="text-right">CPU</span>
                <span className="text-right">RAM</span>
                <span className="text-right">Disk free</span>
              </div>
            )}
            <div className="divide-y divide-[hsl(var(--border)/0.6)]">
              {(telemetry as any[]).slice(0, 12).map((row: any, i: number) => (
                <div key={row.id ?? i} className="grid grid-cols-[minmax(0,1fr)_4.5rem_4.5rem_4.5rem] items-center gap-2 py-2 text-xs">
                  <div className="flex min-w-0 items-center gap-2">
                    <Monitor size={12} className="shrink-0 text-[hsl(var(--muted-foreground))]" aria-hidden="true" />
                    <div className="min-w-0">
                      <p className="truncate font-medium text-foreground">{row.hostname || row.agent_id}</p>
                      <p className="truncate text-[10px] uppercase text-[hsl(var(--muted-foreground))]">{row.agent_type || 'agent'}</p>
                    </div>
                  </div>
                  <span className="text-right font-mono tabular-nums text-[hsl(var(--chart-cpu))]">
                    {typeof row.cpu_usage === 'number' ? `${row.cpu_usage.toFixed(0)}%` : '—'}
                  </span>
                  <span className="text-right font-mono tabular-nums text-[hsl(var(--chart-ram))]">
                    {typeof row.ram_usage === 'number' ? `${row.ram_usage.toFixed(0)}%` : '—'}
                  </span>
                  <span className="text-right font-mono tabular-nums text-[hsl(var(--muted-foreground))]">
                    {formatDisk(row.disk_free)}
                  </span>
                </div>
              ))}
            </div>
            {telemetry.length === 0 && telemetryLoading && !telemetryError && (
              <p role="status" aria-live="polite" data-testid="telemetry-list-loading" className="py-8 text-center text-xs text-[hsl(var(--muted-foreground))]">Loading telemetry…</p>
            )}
            {telemetry.length === 0 && !telemetryLoading && !telemetryError && (
              <p className="py-8 text-center text-xs text-[hsl(var(--muted-foreground))]">No telemetry received yet.</p>
            )}
            {telemetry.length === 0 && telemetryError && (
              <p role="alert" className="py-8 text-center text-xs text-[hsl(var(--severity-critical))]">
                Telemetry unavailable. This is an error, not an empty feed.
              </p>
            )}
          </div>
        </section>

        <section className="panel">
          <div className="panel-head">
            <h2 className="section-title flex items-center gap-2 text-sm">
              <Activity size={14} className="text-[hsl(var(--primary))]" aria-hidden="true" /> Activity stream
            </h2>
            <span className="text-[10px] uppercase tracking-[0.1em] text-[hsl(var(--muted-foreground))]">recent events</span>
          </div>
          <div className="max-h-72 overflow-y-auto px-4 py-2">
            {(activity as any[]).map((item: any, index: number) => (
              <div key={`${item.type}-${item.timestamp}-${index}`} className="flex items-start gap-3 border-b border-[hsl(var(--border)/0.6)] py-2 last:border-0">
                <span className={cn(
                  'mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full',
                  item.type === 'alert' ? 'bg-[hsl(var(--severity-critical))]' : 'bg-[hsl(var(--severity-ok))]',
                )} aria-hidden="true" />
                <div className="min-w-0 flex-1">
                  <p className="text-xs text-foreground">{item.summary}</p>
                  <p className="mt-0.5 text-[10px] text-[hsl(var(--muted-foreground))]">
                    {item.hostname || item.agent_id} · <span title={formatTimestampFull(item.timestamp)}>{timeAgo(item.timestamp)}</span>
                  </p>
                </div>
              </div>
            ))}
            {activity.length === 0 && activityLoading && !activityError && (
              <p role="status" aria-live="polite" data-testid="activity-loading" className="py-8 text-center text-xs text-[hsl(var(--muted-foreground))]">Loading activity…</p>
            )}
            {activity.length === 0 && !activityLoading && !activityError && (
              <p className="py-8 text-center text-xs text-[hsl(var(--muted-foreground))]">No agent activity yet.</p>
            )}
            {activity.length === 0 && activityError && (
              <p role="alert" className="py-8 text-center text-xs text-[hsl(var(--severity-critical))]">
                Activity could not be loaded. This is an error, not an empty stream.
              </p>
            )}
          </div>
        </section>
      </div>
    </div>
  )
}
