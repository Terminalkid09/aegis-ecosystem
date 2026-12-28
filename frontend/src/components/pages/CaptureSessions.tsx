import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Download, Loader2, Network, Play, RefreshCcw, XCircle } from 'lucide-react'
import { captureAPI, statsAPI, type CaptureSession } from '@/services/api'
import { asArray, cn, timeAgo } from '@/lib/utils'
import { PermissionGate } from '@/components/common/PermissionGate'
import { useRovingList } from '@/hooks/useRovingList'
import { useAppStore } from '@/store/appStore'

type AgentRow = {
  agent_id: string
  hostname?: string | null
  ip_address?: string | null
  os_type?: string | null
  status?: string | null
  is_demo?: boolean
}

const TERMINAL_STATES = ['completed', 'stopped', 'failed']

function errorDetail(error: unknown): string {
  const detail = (error as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail)) {
    return detail
      .map(item => (item as { msg?: string })?.msg || String(item))
      .join(', ')
  }
  return error instanceof Error ? error.message : 'Request failed.'
}

function formatBytes(value?: number | null): string {
  if (value == null) return '—'
  if (value < 1024) return `${value} B`
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`
  return `${(value / (1024 * 1024)).toFixed(1)} MB`
}

function stateBadge(state: string): string {
  if (state === 'completed') return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
  if (state === 'failed') return 'border-red-500/30 bg-red-500/10 text-red-300'
  if (state === 'stopped') return 'border-amber-500/30 bg-amber-500/10 text-amber-300'
  return 'border-cyan-500/30 bg-cyan-500/10 text-cyan-300'
}

export default function CaptureSessions() {
  const qc = useQueryClient()
  const captureAgentId = useAppStore(s => s.captureAgentId)
  const setCaptureAgentId = useAppStore(s => s.setCaptureAgentId)
  const [manualAgentId, setManualAgentId] = useState('')
  const [downloadingId, setDownloadingId] = useState<string | null>(null)
  const [iface, setIface] = useState('any')
  const [reason, setReason] = useState('')
  const [durationS, setDurationS] = useState(60)
  const [maxBytes, setMaxBytes] = useState(10 * 1024 * 1024)
  const [maxPackets, setMaxPackets] = useState(100000)
  const [selectedSessionId, setSelectedSessionId] = useState<string | null>(null)
  const [msg, setMsg] = useState('')
  const [error, setError] = useState('')

  const agentsQuery = useQuery({
    queryKey: ['agents'],
    queryFn: () => statsAPI.getAgents().then(r => asArray<AgentRow>(r.data)),
    refetchInterval: 30000,
  })
  const agents = useMemo(
    () => (agentsQuery.data ?? []).filter(agent => !agent.is_demo),
    [agentsQuery.data],
  )
  const agentMap = useMemo(
    () => new Map(agents.map(agent => [agent.agent_id, agent])),
    [agents],
  )

  const selectedAgentId = captureAgentId || manualAgentId
  const effectiveAgentId = selectedAgentId && agentMap.has(selectedAgentId)
    ? selectedAgentId
    : (agents[0]?.agent_id || '')

  const sessionsQuery = useQuery({
    queryKey: ['capture-sessions'],
    queryFn: () => captureAPI.list({ limit: 100 }).then(r => asArray<CaptureSession>(r.data)),
    refetchInterval: 10000,
  })
  const sessions = sessionsQuery.data ?? []
  const selectedSession = sessions.find(session => session.id === selectedSessionId) ?? null

  function endpointLabel(agentId: string): string {
    const agent = agentMap.get(agentId)
    if (agent?.hostname) return agent.hostname
    return agentId.length > 12 ? `${agentId.slice(0, 12)}…` : agentId
  }

  const createSession = useMutation({
    mutationFn: () => captureAPI.create({
      agent_id: effectiveAgentId,
      iface: iface.trim() || 'any',
      reason: reason.trim(),
      duration_s: durationS,
      max_bytes: maxBytes,
      max_packets: maxPackets,
    }),
    onMutate: () => { setError(''); setMsg('') },
    onSuccess: (res) => {
      const session = res.data
      setMsg(`Capture session ${session.id} requested on ${endpointLabel(session.agent_id)}.`)
      setReason('')
      qc.invalidateQueries({ queryKey: ['capture-sessions'] })
    },
    onError: (err: unknown) => setError(errorDetail(err)),
  })

  const stopSession = useMutation({
    mutationFn: (sessionId: string) => captureAPI.stop(sessionId),
    onMutate: () => { setError(''); setMsg('') },
    onSuccess: (res) => {
      setMsg(`Capture session ${res.data?.id ?? ''} stop requested (state: ${res.data?.state ?? 'stopping'}).`)
      qc.invalidateQueries({ queryKey: ['capture-sessions'] })
    },
    onError: (err: unknown) => setError(errorDetail(err)),
  })

  async function downloadSession(session: CaptureSession) {
    setError('')
    setMsg('')
    setDownloadingId(session.id)
    try {
      const res = await captureAPI.download(session.id)
      const blob = res.data instanceof Blob ? res.data : new Blob([res.data])
      const url = URL.createObjectURL(blob)
      const anchor = document.createElement('a')
      anchor.href = url
      anchor.download = `${session.id}.pcap`
      document.body.appendChild(anchor)
      anchor.click()
      anchor.remove()
      setTimeout(() => URL.revokeObjectURL(url), 1000)
      setMsg(`Capture ${session.id} downloaded (${formatBytes(session.file_bytes)}).`)
    } catch (err: unknown) {
      setError(errorDetail(err) || 'Could not download the pcap.')
    } finally {
      setDownloadingId(null)
    }
  }

  const { containerRef, getItemProps } = useRovingList<HTMLTableSectionElement>({
    count: sessions.length,
    onActivate: index => {
      const session = sessions[index]
      if (session) setSelectedSessionId(current => current === session.id ? null : session.id)
    },
    onEscape: () => setSelectedSessionId(null),
  })

  function submit() {
    setError('')
    setMsg('')
    if (!effectiveAgentId) {
      setError('Select an enrolled endpoint.')
      return
    }
    if (reason.trim().length < 8) {
      setError('Reason is required and must be at least 8 characters.')
      return
    }
    if (!Number.isInteger(durationS) || durationS < 1 || durationS > 300) {
      setError('Duration must be an integer between 1 and 300 seconds.')
      return
    }
    if (!Number.isInteger(maxBytes) || maxBytes < 1 || maxBytes > 50 * 1024 * 1024) {
      setError('Max bytes must be an integer between 1 and 52428800.')
      return
    }
    if (!Number.isInteger(maxPackets) || maxPackets < 1 || maxPackets > 500000) {
      setError('Max packets must be an integer between 1 and 500000.')
      return
    }
    createSession.mutate()
  }

  function refresh() {
    qc.invalidateQueries({ queryKey: ['agents'] })
    qc.invalidateQueries({ queryKey: ['capture-sessions'] })
  }

  const refreshing = agentsQuery.isFetching || sessionsQuery.isFetching

  return (
    <div data-testid="capture-page" className="space-y-6 animate-slide-in">
      <div className="flex flex-col md:flex-row justify-between items-start md:items-end gap-4">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2 text-foreground">
            <Network className="text-cyan-400" /> Packet Capture
          </h1>
          <p className="text-sm text-[hsl(var(--muted-foreground))] mt-0.5">
            Request bounded packet captures on enrolled endpoints, stop them, and track the pcap each agent uploads.
          </p>
        </div>
        <button
          type="button"
          onClick={refresh}
          disabled={refreshing}
          className="btn btn-ghost py-1.5 px-3 border border-[hsl(var(--border))]"
        >
          <RefreshCcw size={14} className={refreshing ? 'animate-spin' : undefined} /> Refresh
        </button>
      </div>

      {msg && (
        <div role="status" className="rounded-lg border border-emerald-500/25 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-200">
          {msg}
        </div>
      )}
      {error && (
        <div role="alert" className="rounded-lg border border-red-500/25 bg-red-500/10 px-4 py-3 text-sm text-red-300">
          {error}
        </div>
      )}

      <div className="card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="font-semibold text-foreground">New capture request</h2>
          <span className="text-[10px] uppercase tracking-widest text-[hsl(var(--muted-foreground))]">
            duration 1–300 s · upload by agent
          </span>
        </div>

        {agentsQuery.isLoading ? (
          <p className="text-sm text-[hsl(var(--muted-foreground))] italic">Loading endpoints…</p>
        ) : agentsQuery.isError ? (
          <p role="alert" className="text-sm text-red-300">Could not load enrolled endpoints.</p>
        ) : agents.length === 0 ? (
          <p className="rounded-lg border border-amber-500/25 bg-amber-500/10 p-3 text-sm text-amber-200">
            No enrolled endpoints. Enroll an agent before requesting a capture.
          </p>
        ) : (
          <>
            <div className="grid sm:grid-cols-2 xl:grid-cols-5 gap-3">
              <label className="block text-xs font-semibold uppercase tracking-widest text-[hsl(var(--muted-foreground))]">
                Endpoint
                <select
                  data-testid="capture-agent"
                  className="input mt-1 w-full normal-case tracking-normal font-normal"
                  value={effectiveAgentId}
                  onChange={event => {
                    setManualAgentId(event.target.value)
                    setCaptureAgentId(null)
                  }}
                >
                  {agents.map(agent => (
                    <option key={agent.agent_id} value={agent.agent_id}>
                      {agent.hostname || agent.agent_id} · {agent.os_type || 'unknown OS'} · {agent.status || 'unknown'}
                    </option>
                  ))}
                </select>
              </label>
              <label className="block text-xs font-semibold uppercase tracking-widest text-[hsl(var(--muted-foreground))]">
                Interface
                <input
                  data-testid="capture-iface"
                  className="input mt-1 w-full normal-case tracking-normal font-mono"
                  value={iface}
                  placeholder="any"
                  onChange={event => setIface(event.target.value)}
                />
              </label>
              <label className="block text-xs font-semibold uppercase tracking-widest text-[hsl(var(--muted-foreground))]">
                Duration (seconds)
                <input
                  data-testid="capture-duration"
                  className="input mt-1 w-full normal-case tracking-normal font-normal"
                  type="number"
                  min={1}
                  max={300}
                  value={durationS}
                  onChange={event => setDurationS(Number(event.target.value))}
                />
              </label>
              <label className="block text-xs font-semibold uppercase tracking-widest text-[hsl(var(--muted-foreground))]">
                Max bytes
                <input
                  data-testid="capture-max-bytes"
                  className="input mt-1 w-full normal-case tracking-normal font-normal"
                  type="number"
                  min={1}
                  max={52428800}
                  value={maxBytes}
                  onChange={event => setMaxBytes(Number(event.target.value))}
                />
              </label>
              <label className="block text-xs font-semibold uppercase tracking-widest text-[hsl(var(--muted-foreground))]">
                Max packets
                <input
                  data-testid="capture-max-packets"
                  className="input mt-1 w-full normal-case tracking-normal font-normal"
                  type="number"
                  min={1}
                  max={500000}
                  value={maxPackets}
                  onChange={event => setMaxPackets(Number(event.target.value))}
                />
              </label>
            </div>
            <label className="block text-xs font-semibold uppercase tracking-widest text-[hsl(var(--muted-foreground))]">
              Reason
              <input
                data-testid="capture-reason"
                className="input mt-1 w-full normal-case tracking-normal font-normal"
                placeholder="Reason (at least 8 characters)"
                value={reason}
                onChange={event => setReason(event.target.value)}
              />
            </label>
            <div className="flex flex-wrap items-center justify-between gap-3">
              <p className="text-[11px] text-[hsl(var(--muted-foreground))] max-w-2xl">
                The console requests and stops captures (CAPTURE_START / CAPTURE_STOP commands). The enrolled Linux agent
                captures the pcap and uploads it automatically to the Brain when the session ends; the local copy is deleted
                after upload. Windows and unsupported builds refuse capture. Bytes and packets are hard caps.
              </p>
              <PermissionGate perms={['triage']} reason="Requires analyst or admin role">
                <button
                  type="button"
                  data-testid="capture-create"
                  className="btn btn-primary py-1.5 px-3 text-xs"
                  disabled={!effectiveAgentId || reason.trim().length < 8 || createSession.isPending}
                  onClick={submit}
                >
                  {createSession.isPending ? <Loader2 className="animate-spin" size={13} /> : <Play size={13} />}
                  Request capture
                </button>
              </PermissionGate>
            </div>
          </>
        )}
      </div>

      {selectedSession && (
        <div key={selectedSession.id} data-testid="capture-detail" className="card p-4 border-cyan-500/30 bg-cyan-500/5 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-bold uppercase tracking-widest text-cyan-300">Selected capture session</span>
            <span className="text-[11px] font-mono text-[hsl(var(--muted-foreground))]">{selectedSession.id}</span>
          </div>
          <p className="text-sm text-foreground">
            {endpointLabel(selectedSession.agent_id)} · {selectedSession.iface} · {selectedSession.duration_s}s ·
            cap {formatBytes(selectedSession.max_bytes)} / {selectedSession.max_packets} packets
          </p>
          <p className="text-xs text-slate-300">Reason: {selectedSession.reason}</p>
          <p className="text-[11px] text-[hsl(var(--muted-foreground))]">
            Requested by {selectedSession.created_by} · Created {selectedSession.created_at ? timeAgo(selectedSession.created_at) : '—'} ·
            State {selectedSession.state}
            {selectedSession.completed_at ? ` · Completed ${timeAgo(selectedSession.completed_at)}` : ''}
          </p>
          {selectedSession.file_sha256 && (
            <p className="text-[11px] font-mono text-slate-300 break-all">
              pcap SHA-256: {selectedSession.file_sha256} ({formatBytes(selectedSession.file_bytes)})
            </p>
          )}
          {selectedSession.detail && (
            <p className="text-[11px] text-amber-200 break-words">Detail: {selectedSession.detail}</p>
          )}
          {selectedSession.state === 'completed' && (
            <div className="pt-1">
              <PermissionGate perms={['triage']} reason="Requires analyst or admin role">
                <button
                  type="button"
                  data-testid="capture-download"
                  className="btn btn-primary py-1.5 px-3 text-xs"
                  disabled={downloadingId === selectedSession.id}
                  onClick={() => downloadSession(selectedSession)}
                >
                  {downloadingId === selectedSession.id
                    ? <Loader2 className="animate-spin" size={13} />
                    : <Download size={13} />}
                  Download pcap
                </button>
              </PermissionGate>
              <p className="text-[10px] text-[hsl(var(--muted-foreground))] mt-1">
                Download requires analyst or admin; the download is recorded in the audit log.
              </p>
            </div>
          )}
        </div>
      )}

      <div className="card overflow-hidden">
        <div className="px-4 py-3 border-b border-[hsl(var(--border))] flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-bold text-foreground flex items-center gap-2">
            <Network size={15} className="text-cyan-400" /> Capture sessions
            <span className="text-xs font-normal text-[hsl(var(--muted-foreground))]">({sessions.length})</span>
          </h2>
          <span className="text-[10px] text-[hsl(var(--muted-foreground))]">auto-refresh every 10s · ↑/↓ select · Esc closes</span>
        </div>
        {sessionsQuery.isLoading ? (
          <p className="p-8 text-center text-sm text-[hsl(var(--muted-foreground))] italic">Loading capture sessions…</p>
        ) : sessionsQuery.isError ? (
          <p role="alert" className="p-6 text-sm text-red-300">{errorDetail(sessionsQuery.error)}</p>
        ) : sessions.length === 0 ? (
          <p className="p-8 text-center text-sm text-[hsl(var(--muted-foreground))] italic">No capture sessions requested yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs" data-testid="capture-sessions">
              <thead className="bg-[hsl(var(--secondary))] text-[hsl(var(--muted-foreground))] uppercase tracking-widest text-[10px]">
                <tr>
                  <th className="text-left px-4 py-2 font-bold">Session</th>
                  <th className="text-left px-4 py-2 font-bold">Endpoint</th>
                  <th className="text-left px-4 py-2 font-bold">Interface</th>
                  <th className="text-left px-4 py-2 font-bold">State</th>
                  <th className="text-left px-4 py-2 font-bold">Limits</th>
                  <th className="text-left px-4 py-2 font-bold">File</th>
                  <th className="text-right px-4 py-2 font-bold">Action</th>
                </tr>
              </thead>
              <tbody ref={containerRef}>
                {sessions.map((session, index) => {
                  const terminal = TERMINAL_STATES.includes(session.state)
                  return (
                    <tr
                      key={session.id}
                      {...getItemProps(index)}
                      onClick={() => setSelectedSessionId(current => current === session.id ? null : session.id)}
                      aria-selected={selectedSessionId === session.id}
                      className={cn(
                        'border-t border-[hsl(var(--border))] cursor-pointer hover:bg-[hsl(var(--secondary)/0.4)]',
                        selectedSessionId === session.id && 'bg-[hsl(var(--primary)/0.08)]',
                      )}
                    >
                      <td className="px-4 py-2.5 font-mono text-cyan-400 whitespace-nowrap">
                        {session.id}
                        <div className="text-[10px] text-[hsl(var(--muted-foreground))]">
                          {session.created_at ? timeAgo(session.created_at) : '—'}
                        </div>
                      </td>
                      <td className="px-4 py-2.5 text-slate-300 whitespace-nowrap">{endpointLabel(session.agent_id)}</td>
                      <td className="px-4 py-2.5 font-mono text-slate-300 whitespace-nowrap">{session.iface}</td>
                      <td className="px-4 py-2.5 whitespace-nowrap">
                        <span className={cn('text-[9px] font-bold uppercase tracking-widest px-1.5 py-0.5 rounded border', stateBadge(session.state))}>
                          {session.state}
                        </span>
                      </td>
                      <td className="px-4 py-2.5 text-slate-400 whitespace-nowrap">
                        {session.duration_s}s · {formatBytes(session.max_bytes)} · {session.max_packets} pkt
                      </td>
                      <td className="px-4 py-2.5 text-slate-400 whitespace-nowrap">
                        {session.file_bytes != null ? formatBytes(session.file_bytes) : '—'}
                      </td>
                      <td className="px-4 py-2.5 text-right whitespace-nowrap">
                        {!terminal && (
                          <PermissionGate perms={['triage']} reason="Requires analyst or admin role">
                            <button
                              type="button"
                              className="btn btn-danger py-1.5 px-2.5 text-[11px]"
                              aria-label={`Stop capture session ${session.id}`}
                              disabled={stopSession.isPending && stopSession.variables === session.id}
                              onClick={event => {
                                event.stopPropagation()
                                stopSession.mutate(session.id)
                              }}
                            >
                              {stopSession.isPending && stopSession.variables === session.id
                                ? <Loader2 className="animate-spin" size={12} />
                                : <XCircle size={12} />}
                              Stop
                            </button>
                          </PermissionGate>
                        )}
                        {session.state === 'completed' && (
                          <PermissionGate perms={['triage']} reason="Requires analyst or admin role">
                            <button
                              type="button"
                              className="btn btn-ghost py-1.5 px-2.5 text-[11px]"
                              aria-label={`Download capture session ${session.id}`}
                              disabled={downloadingId === session.id}
                              onClick={event => {
                                event.stopPropagation()
                                downloadSession(session)
                              }}
                            >
                              {downloadingId === session.id
                                ? <Loader2 className="animate-spin" size={12} />
                                : <Download size={12} />}
                              Download
                            </button>
                          </PermissionGate>
                        )}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  )
}
