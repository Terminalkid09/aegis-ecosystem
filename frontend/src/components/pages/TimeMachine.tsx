import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  Activity, AlertTriangle, Bot, Bug, Clock3, ExternalLink, History, Loader2, RefreshCcw, SearchCode,
} from 'lucide-react'
import { timeMachineAPI } from '@/services/api'
import { type Page, useAppStore } from '@/store/appStore'
import { cn, severityBadge, severityColor, timeAgo } from '@/lib/utils'

type Source = 'siem' | 'deception' | 'alert' | 'incident' | 'telemetry'

type TimelineItem = {
  id: string
  source: Source
  time: string | null
  severity: string
  title: string
  detail: string
  host: string | null
  ip: string | null
  link: { page: Page; id: string | number }
}

type FlowItem = {
  id: number
  time: string | null
  src_ip: string | null
  src_port: number | null
  dst_ip: string | null
  dst_port: number | null
  protocol: string | null
  direction: string | null
  bytes: number | null
  owner_process: string | null
  dns_qname: string | null
  sensor: string | null
}

type TimeMachineResponse = {
  at?: string
  window_start?: string
  window_end?: string
  window_minutes?: number
  counts?: Partial<Record<Source, number>>
  totals?: Record<string, number>
  severity_counts?: Record<string, number>
  hosts?: { host: string; events: number }[]
  items?: TimelineItem[]
  flows?: FlowItem[]
  flow_count?: number
  note?: string
}

const SOURCES: { id: Source; label: string; icon: React.ElementType; color: string }[] = [
  { id: 'siem', label: 'SIEM', icon: SearchCode, color: 'text-[hsl(var(--primary))]' },
  { id: 'deception', label: 'Deception', icon: Bug, color: 'severity-text-info' },
  { id: 'alert', label: 'Alerts', icon: AlertTriangle, color: 'severity-text-high' },
  { id: 'incident', label: 'Incidents', icon: Activity, color: 'severity-text-medium' },
  { id: 'telemetry', label: 'Telemetry', icon: Clock3, color: 'severity-text-low' },
]

const WINDOWS = [
  { value: 5, label: 'Previous 5 minutes' },
  { value: 15, label: 'Previous 15 minutes' },
  { value: 30, label: 'Previous 30 minutes' },
  { value: 60, label: 'Previous hour' },
  { value: 360, label: 'Previous 6 hours' },
  { value: 1440, label: 'Previous 24 hours' },
]

function toLocalInput(date: Date): string {
  const pad = (value: number) => String(value).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`
}

function formatWhen(value?: string | null): string {
  if (!value) return '—'
  const parsed = new Date(value)
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleString()
}

export default function TimeMachine() {
  const setCurrentPage = useAppStore((state) => state.setCurrentPage)
  const setTimeMachineContext = useAppStore((state) => state.setTimeMachineContext)
  const [input, setInput] = useState(() => toLocalInput(new Date()))
  const [atIso, setAtIso] = useState(() => new Date().toISOString())
  const [minutes, setMinutes] = useState(30)
  const [inputError, setInputError] = useState<string | null>(null)
  const [selectedId, setSelectedId] = useState<string | null>(null)

  const { data, isFetching, isError, refetch } = useQuery({
    queryKey: ['time-machine', atIso, minutes],
    queryFn: () => timeMachineAPI.query({ at: atIso, minutes, limit: 300 })
      .then((res) => (res.data ?? {}) as TimeMachineResponse),
  })

  const items = data?.items ?? []
  const flows = data?.flows ?? []
  const totals = data?.totals ?? {}
  const selectedItem = items.find((item) => item.id === selectedId) ?? null

  function applyInput() {
    const parsed = new Date(input)
    if (Number.isNaN(parsed.getTime())) {
      setInputError('Enter a valid date and time.')
      return
    }
    setInputError(null)
    setAtIso(parsed.toISOString())
    setSelectedId(null)
  }

  function jumpNow() {
    const now = new Date()
    setInput(toLocalInput(now))
    setAtIso(now.toISOString())
    setInputError(null)
    setSelectedId(null)
  }

  function askAiAboutWindow() {
    const chosenAt = data?.at ?? atIso
    setTimeMachineContext(chosenAt, data?.window_minutes ?? minutes)
    setCurrentPage('ai')
  }

  const summaryCards = [
    { label: 'Total records', value: totals.total ?? 0 },
    { label: 'Alerts', value: totals.alerts ?? 0 },
    { label: 'Incidents', value: totals.incidents ?? 0 },
    { label: 'SIEM events', value: totals.events ?? 0 },
    { label: 'Kraken events', value: totals.kraken_events ?? 0 },
  ]

  return (
    <div className="space-y-6 animate-slide-in">
      <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
        <div>
          <h1 className="page-title flex items-center gap-2">
            <History className="text-[hsl(var(--primary))]" aria-hidden="true" /> Time Machine
          </h1>
          <p className="page-subtitle mt-0.5">
            Replay a closed window ending at a chosen moment. Records after that moment are excluded.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={askAiAboutWindow}
            className="btn btn-primary py-1.5 px-3 text-xs"
            data-testid="time-machine-ask-ai"
          >
            <Bot size={14} aria-hidden="true" /> Ask AI about this window
          </button>
          <button
            type="button"
            onClick={() => refetch()}
            disabled={isFetching}
            className="btn btn-ghost py-1.5 px-3"
          >
            {isFetching
              ? <Loader2 size={14} className="animate-spin" aria-hidden="true" />
              : <RefreshCcw size={14} aria-hidden="true" />} Refresh
          </button>
        </div>
      </div>

      <div className="card p-4 space-y-3">
        <div className="flex flex-wrap items-end gap-3">
          <label className="flex flex-col gap-1 text-xs text-muted-foreground">
            Point in time
            <input
              type="datetime-local"
              aria-label="Time machine point in time"
              className="input w-[220px]"
              value={input}
              onChange={(event) => setInput(event.target.value)}
            />
          </label>
          <label className="flex flex-col gap-1 text-xs text-muted-foreground">
            Window before point
            <select
              aria-label="Time machine window"
              className="input w-48"
              value={minutes}
              onChange={(event) => {
                setMinutes(Number(event.target.value))
                setSelectedId(null)
              }}
            >
              {WINDOWS.map((option) => (
                <option key={option.value} value={option.value}>{option.label}</option>
              ))}
            </select>
          </label>
          <button type="button" onClick={applyInput} className="btn btn-primary py-1.5 px-3 text-xs">
            Go to time
          </button>
          <button type="button" onClick={jumpNow} className="btn btn-ghost py-1.5 px-3 text-xs">
            Now
          </button>
          <div className="ml-auto text-xs text-muted-foreground" role="status" aria-live="polite">
            {data?.window_start && data?.window_end
              ? `${formatWhen(data.window_start)} → ${formatWhen(data.window_end)}`
              : 'Loading window…'}
          </div>
        </div>
        {inputError && (
          <p role="alert" className="text-xs severity-text-critical">{inputError}</p>
        )}
        {data?.note && (
          <p className="text-[11px] text-muted-foreground">{data.note}</p>
        )}
      </div>

      <div className="grid grid-cols-2 gap-3 md:grid-cols-5" data-testid="time-machine-summary">
        {summaryCards.map((card) => (
          <div key={card.label} className="card p-3">
            <p className="eyebrow">{card.label}</p>
            <p className="mt-1 font-mono text-xl text-foreground">{card.value.toLocaleString()}</p>
          </div>
        ))}
      </div>

      {data?.hosts && data.hosts.length > 0 && (
        <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
          <span className="eyebrow">Hosts</span>
          {data.hosts.map((host) => (
            <span key={host.host} className="rounded-full border border-border px-2.5 py-1 font-mono">
              {host.host} <span className="opacity-60">({host.events})</span>
            </span>
          ))}
        </div>
      )}

      {isError && (
        <div role="alert" className="rounded-lg border border-[hsl(var(--severity-critical)/0.4)] bg-[hsl(var(--severity-critical)/0.08)] px-3 py-2 text-xs flex items-center justify-between gap-3">
          <span>Time Machine could not load this window. Your previous view is still available.</span>
          <button type="button" onClick={() => refetch()} className="btn btn-ghost py-1 px-2">Retry</button>
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <div className="card overflow-hidden xl:col-span-2">
          <div className="border-b border-border px-4 py-2.5 flex items-center justify-between gap-2">
            <p className="eyebrow">Window events</p>
            <p className="text-xs text-muted-foreground">Showing {items.length} of {totals.total ?? items.length} records</p>
          </div>
          {isFetching && items.length === 0 ? (
            <div role="status" aria-live="polite" className="py-20 flex items-center justify-center gap-2 text-muted-foreground">
              <Loader2 size={20} className="animate-spin text-[hsl(var(--primary))]" aria-hidden="true" /> Loading window…
            </div>
          ) : items.length === 0 ? (
            <div className="py-20 text-center text-sm text-muted-foreground italic">
              No recorded events in this window ending at {formatWhen(data?.at ?? atIso)}.
            </div>
          ) : (
            <div
              role="listbox"
              aria-label="Time machine events"
              data-testid="time-machine-events"
              className="max-h-[540px] overflow-y-auto divide-y divide-border"
            >
              {items.map((item) => {
                const source = SOURCES.find((entry) => entry.id === item.source) ?? SOURCES[0]
                const Icon = source.icon
                const active = item.id === selectedId
                return (
                  <button
                    key={item.id}
                    type="button"
                    role="option"
                    aria-selected={active}
                    onClick={() => setSelectedId(item.id)}
                    className={cn(
                      'w-full flex items-center gap-3 px-4 py-2.5 text-left transition-colors hover:bg-secondary/60',
                      active && 'bg-secondary/70 ring-1 ring-inset ring-[hsl(var(--primary)/0.5)]'
                    )}
                  >
                    <span className="w-32 shrink-0 font-mono text-[10px] text-muted-foreground">
                      {formatWhen(item.time)}
                    </span>
                    <span className={cn('flex w-24 shrink-0 items-center gap-1.5 text-[10px] font-bold uppercase tracking-wide', source.color)}>
                      <Icon size={12} aria-hidden="true" /> {source.label}
                    </span>
                    <span className={cn('badge shrink-0', severityBadge(item.severity))}>{item.severity}</span>
                    <span className="min-w-0 flex-1">
                      <span className={cn('block truncate text-sm font-medium text-foreground', severityColor(item.severity))}>
                        {item.title}
                      </span>
                      <span className="block truncate text-[11px] text-muted-foreground">
                        {item.host || item.ip || '—'}{item.detail ? ` · ${item.detail}` : ''}
                      </span>
                    </span>
                    <span className="hidden shrink-0 text-[10px] text-muted-foreground lg:block">
                      {item.time ? timeAgo(item.time) : ''}
                    </span>
                  </button>
                )
              })}
            </div>
          )}
        </div>

        <aside
          aria-label="Time machine event details"
          data-testid="time-machine-detail"
          className="card p-4 h-fit"
        >
          {selectedItem ? (
            <div className="space-y-3">
              <div className="flex items-center justify-between gap-2">
                <p className="eyebrow">Event in this window</p>
                <button type="button" onClick={() => setSelectedId(null)} className="btn btn-ghost py-1 px-2 text-xs">
                  Close
                </button>
              </div>
              <span className={cn('badge', severityBadge(selectedItem.severity))}>{selectedItem.severity}</span>
              <h2 className="section-title break-words">{selectedItem.title}</h2>
              <dl className="text-xs space-y-2">
                <div><dt className="eyebrow">Source</dt><dd>{selectedItem.source}</dd></div>
                <div><dt className="eyebrow">Time</dt><dd>{formatWhen(selectedItem.time)}</dd></div>
                <div><dt className="eyebrow">Host / IP</dt><dd className="font-mono">{[selectedItem.host, selectedItem.ip].filter(Boolean).join(' · ') || '—'}</dd></div>
                {selectedItem.detail && (
                  <div><dt className="eyebrow">Detail</dt><dd className="break-words">{selectedItem.detail}</dd></div>
                )}
              </dl>
              <button
                type="button"
                onClick={() => setCurrentPage(selectedItem.link.page)}
                className="btn btn-primary text-xs"
              >
                Open {selectedItem.link.page} <ExternalLink size={12} aria-hidden="true" />
              </button>
            </div>
          ) : (
            <div className="text-xs text-muted-foreground space-y-2">
              <p className="eyebrow">Context</p>
              <p>Select an event in this window to read its details without leaving the Time Machine.</p>
              <p>Use <strong>Ask AI about this window</strong> to carry this exact time range into AI Chat as read-only context.</p>
              {data?.severity_counts && Object.keys(data.severity_counts).length > 0 && (
                <div className="pt-2 space-y-1">
                  <p className="eyebrow">Displayed severity mix</p>
                  <p className="font-mono">
                    {Object.entries(data.severity_counts)
                      .map(([severity, count]) => `${severity}=${count}`)
                      .join(' · ')}
                  </p>
                </div>
              )}
            </div>
          )}
        </aside>
      </div>

      {flows.length > 0 && (
        <div className="card overflow-hidden" data-testid="time-machine-flows">
          <div className="border-b border-border px-4 py-2.5 flex items-center justify-between">
            <p className="eyebrow">Flow context</p>
            <p className="text-xs text-muted-foreground">{data?.flow_count ?? flows.length} flow record(s) in window</p>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="text-left text-muted-foreground">
                  <th className="px-4 py-2 font-medium">Time</th>
                  <th className="px-4 py-2 font-medium">Source → destination</th>
                  <th className="px-4 py-2 font-medium">Proto</th>
                  <th className="px-4 py-2 font-medium">Bytes</th>
                  <th className="px-4 py-2 font-medium">Process / DNS</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {flows.map((flow) => (
                  <tr key={flow.id}>
                    <td className="px-4 py-2 font-mono whitespace-nowrap text-muted-foreground">{formatWhen(flow.time)}</td>
                    <td className="px-4 py-2 font-mono">
                      {flow.src_ip || '—'}{flow.src_port ? `:${flow.src_port}` : ''} → {flow.dst_ip || '—'}{flow.dst_port ? `:${flow.dst_port}` : ''}
                    </td>
                    <td className="px-4 py-2">{flow.protocol || '—'}</td>
                    <td className="px-4 py-2 font-mono">{flow.bytes ?? '—'}</td>
                    <td className="px-4 py-2">{flow.owner_process || flow.dns_qname || flow.sensor || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  )
}
