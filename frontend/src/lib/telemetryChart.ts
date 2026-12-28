/**
 * Host telemetry chart data.
 *
 * Pure mapping from the `/telemetry/recent` payload to chart points.
 * `cpu_usage` always feeds the CPU series and `ram_usage` always feeds the
 * RAM series; the dashboard renders CPU with `--chart-cpu` and RAM with
 * `--chart-ram`. Kept pure so the mapping is regression-tested in
 * `frontend/e2e/cpu-ram-mapping.spec.ts` with clearly distinct values.
 */

export interface TelemetrySample {
  timestamp: string | number | null | undefined
  hostname?: string | null
  agent_id?: string | number | null
  cpu_usage?: number | null
  ram_usage?: number | null
}

export interface TelemetryPoint {
  ts: number
  host: string
  cpu: number | null
  ram: number | null
}

export interface ChartPoint {
  time: number
  cpu: number
  ram: number
  points: number
}

/**
 * Per-host telemetry inheritance: a row without CPU/RAM keeps the last known
 * value of the same host, so bucket averages are not distorted by zeros.
 * Rows missing either value after inheritance are dropped.
 */
export function toTelemetryRows(telemetry: TelemetrySample[]): TelemetryPoint[] {
  const rows = telemetry
    .map(t => ({
      ts: new Date(t.timestamp as string).getTime(),
      host: t.hostname || (t.agent_id != null ? String(t.agent_id) : '') || 'unknown',
      cpu: typeof t.cpu_usage === 'number' ? t.cpu_usage : null,
      ram: typeof t.ram_usage === 'number' ? t.ram_usage : null,
    }))
    .filter(r => Number.isFinite(r.ts))
  const last = new Map<string, { cpu: number | null; ram: number | null }>()
  for (const r of rows.sort((a, b) => a.ts - b.ts)) {
    const known = last.get(r.host) || { cpu: null, ram: null }
    if (typeof r.cpu === 'number') known.cpu = r.cpu
    if (typeof r.ram === 'number') known.ram = r.ram
    r.cpu = known.cpu
    r.ram = known.ram
    last.set(r.host, known)
  }
  return rows.filter(r => Number.isFinite(r.cpu) && Number.isFinite(r.ram))
}

export function buildTelemetryChartData(
  rows: TelemetryPoint[],
  host: string,
  windowMs: number,
): ChartPoint[] {
  const filtered = rows.filter(r => host === 'all' || r.host === host)
  const win = windowMs > 0
    ? filtered.filter(r => r.ts >= (filtered[filtered.length - 1]?.ts ?? 0) - windowMs)
    : filtered

  if (host !== 'all') {
    return win.map(r => ({
      time: r.ts,
      cpu: +(r.cpu ?? 0).toFixed(1),
      ram: +(r.ram ?? 0).toFixed(1),
      points: 1,
    }))
  }

  const buckets = new Map<number, { cpu: number[]; ram: number[] }>()
  win.forEach(r => {
    const key = Math.floor(r.ts / 10000) * 10000
    const b = buckets.get(key) ?? { cpu: [], ram: [] }
    b.cpu.push(r.cpu ?? 0)
    b.ram.push(r.ram ?? 0)
    buckets.set(key, b)
  })
  return [...buckets.entries()]
    .sort((a, b) => a[0] - b[0])
    .map(([key, b]) => ({
      time: key,
      cpu: +(b.cpu.reduce((s, v) => s + v, 0) / b.cpu.length).toFixed(1),
      ram: +(b.ram.reduce((s, v) => s + v, 0) / b.ram.length).toFixed(1),
      points: b.cpu.length,
    }))
}
