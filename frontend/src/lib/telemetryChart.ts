/**
 * Host telemetry chart data.
 *
 * Pure mapping from the `/telemetry/recent` payload to chart points.
 * `cpu_usage` always feeds the CPU series and `ram_usage` always feeds the
 * RAM series; the dashboard renders CPU with `--chart-cpu` and RAM with
 * `--chart-ram`. Kept pure so the mapping is regression-tested in
 * `frontend/e2e/cpu-ram-mapping.spec.ts` with clearly distinct values.
 *
 * Missing/null/non-numeric metrics are never carried forward and never turned
 * into zero: a row without CPU or RAM keeps `null` for that series, so the
 * chart shows a gap and the accessible table says "not collected".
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
  cpu: number | null
  ram: number | null
  points: number
}

/**
 * Keep rows with at least one numeric metric, ordered by timestamp. Rows with
 * neither metric are dropped (they carry no chart data); no value is inherited
 * from another sample or host.
 */
export function toTelemetryRows(telemetry: TelemetrySample[]): TelemetryPoint[] {
  return telemetry
    .map(t => ({
      ts: new Date(t.timestamp as string).getTime(),
      host: t.hostname || (t.agent_id != null ? String(t.agent_id) : '') || 'unknown',
      cpu: typeof t.cpu_usage === 'number' && Number.isFinite(t.cpu_usage) ? t.cpu_usage : null,
      ram: typeof t.ram_usage === 'number' && Number.isFinite(t.ram_usage) ? t.ram_usage : null,
    }))
    .filter(r => Number.isFinite(r.ts) && (r.cpu !== null || r.ram !== null))
    .sort((a, b) => a.ts - b.ts)
}

function round(value: number | null): number | null {
  return value === null ? null : +value.toFixed(1)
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
      cpu: round(r.cpu),
      ram: round(r.ram),
      points: 1,
    }))
  }

  const buckets = new Map<number, { cpu: number[]; ram: number[]; rows: number }>()
  win.forEach(r => {
    const key = Math.floor(r.ts / 10000) * 10000
    const b = buckets.get(key) ?? { cpu: [], ram: [], rows: 0 }
    if (r.cpu !== null) b.cpu.push(r.cpu)
    if (r.ram !== null) b.ram.push(r.ram)
    b.rows += 1
    buckets.set(key, b)
  })
  return [...buckets.entries()]
    .sort((a, b) => a[0] - b[0])
    .map(([key, b]) => ({
      time: key,
      cpu: round(b.cpu.length ? b.cpu.reduce((s, v) => s + v, 0) / b.cpu.length : null),
      ram: round(b.ram.length ? b.ram.reduce((s, v) => s + v, 0) / b.ram.length : null),
      points: b.rows,
    }))
}
