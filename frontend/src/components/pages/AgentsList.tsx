import { useEffect, useMemo, useRef, useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Monitor, Search, RefreshCw, Ban, CheckCircle2, AlertTriangle, Server, Network } from 'lucide-react'
import { statsAPI, pkiAPI } from '@/services/api'
import { useAppStore } from '@/store/appStore'
import { PermissionGate } from '@/components/common/PermissionGate'
import { cn, timeAgo, asArray } from '@/lib/utils'
import { fleetGroup, GROUP_LABEL, GROUP_ORDER, type FleetGroup } from '@/lib/fleetGroup'
import { formatTimestampFull, sensorHealth, staleDetail } from '@/lib/alertQuality'
import { detectionProfileInfo } from '@/lib/detectionProfile'
import { apiErrorMessage } from '@/lib/apiError'
import { EmptyState, ErrorState, LoadingState, StaleBanner } from '@/components/common/PageState'

type Agent = {
  agent_id: string
  hostname?: string
  os_type?: string
  agent_version?: string
  status?: string
  last_seen?: string
  last_event_at?: string | null
  last_event_type?: string | null
  isolated?: boolean
  revoked?: boolean
  quality?: string
  provenance?: string
  last_event?: string
  detection_profile?: unknown
  capabilities?: { sensor_mode?: string; device_cert_sha256?: string; detection_profile?: unknown; [key: string]: unknown }
}

type FleetStats = {
  active_agents?: number
  stale_agents?: number
  offline_agents?: number
  isolated_agents?: number
}

const STATUS_BADGE: Record<string, string> = {
  online: 'badge-ok',
  stale: 'severity-badge-medium',
  offline: 'severity-badge-critical',
  revoked: 'severity-badge-info',
  degraded: 'severity-badge-medium',
  unavailable: 'severity-badge-medium',
  unknown: 'severity-badge-low',
}

function errorDetail(error: unknown): string {
  const detail = (error as { response?: { data?: { detail?: string } } })?.response?.data?.detail
  return typeof detail === 'string' && detail ? detail : ''
}

function coverageBadge(agent: Agent): { label: string; cls: string; note: string } {
  const health = sensorHealth({
    sensor_mode: agent.capabilities?.sensor_mode,
    provenance: agent.provenance,
    status: agent.status,
    quality: agent.quality,
  })
  return { label: health.label, cls: health.badgeClass, note: health.note }
}

export default function AgentsList() {
  const qc = useQueryClient()
  const setCurrentPage = useAppStore(s => s.setCurrentPage)
  const setCaptureAgentId = useAppStore(s => s.setCaptureAgentId)
  const [search, setSearch] = useState('')
  const [groupFilter, setGroupFilter] = useState('')
  const [msg, setMsg] = useState('')
  const [profileMsg, setProfileMsg] = useState('')
  const [profileErr, setProfileErr] = useState('')
  const [profileReasons, setProfileReasons] = useState<Record<string, string>>({})
  const [profileDrafts, setProfileDrafts] = useState<Record<string, 'standard' | 'dev'>>({})
  const searchRef = useRef<HTMLInputElement>(null)
  const listRef = useRef<HTMLUListElement>(null)

  const { data: agents = [], isLoading, isError, refetch, isFetching, dataUpdatedAt } = useQuery({
    queryKey: ['agents'],
    queryFn: () => statsAPI.getAgents({}).then(r => asArray<Agent>(r.data)),
    refetchInterval: 15000,
  })

  const { data: stats, isLoading: statsLoading, isError: statsError } = useQuery({
    queryKey: ['stats'],
    queryFn: () => statsAPI.getStats().then(r => r.data as FleetStats),
    refetchInterval: 15000,
  })
  const statsAvailable = !statsLoading && !statsError && stats != null
  const statValue = (value: number | undefined): number | string =>
    statsAvailable && typeof value === 'number' ? value : '—'

  const isolateMut = useMutation({
    mutationFn: ({ id, reason }: { id: string; reason: string }) => statsAPI.isolateAgent(id, reason),
    onSuccess: () => { setMsg('Isolate queued.'); qc.invalidateQueries({ queryKey: ['agents'] }) },
    onError: (e: unknown) => setMsg(errorDetail(e) || 'Isolate failed.'),
  })

  const releaseMut = useMutation({
    mutationFn: (id: string) => statsAPI.releaseAgent(id),
    onSuccess: () => { setMsg('Release queued.'); qc.invalidateQueries({ queryKey: ['agents'] }) },
    onError: (e: unknown) => setMsg(errorDetail(e) || 'Release failed.'),
  })

  const revokeMut = useMutation({
    mutationFn: (id: string) => pkiAPI.revokeAgent(id, 'fleet-revoke'),
    onSuccess: () => { setMsg('Certificate revoked.'); qc.invalidateQueries({ queryKey: ['agents'] }) },
    onError: (e: unknown) => setMsg(errorDetail(e) || 'Revoke failed.'),
  })

  const profileMut = useMutation({
    mutationFn: ({ id, profile, reason }: { id: string; profile: 'standard' | 'dev'; reason: string }) =>
      statsAPI.setAgentDetectionProfile(id, { profile, ...(reason.trim() ? { reason: reason.trim() } : {}) }),
    onSuccess: (res) => {
      const saved = res.data
      setProfileErr('')
      setProfileMsg(
        `Detection profile for ${saved.agent_id} saved on server: profile=${saved.profile} `
        + `(previous=${saved.previous_profile ?? 'unknown'})`
        + `${saved.authorized_by ? `, authorized_by=${saved.authorized_by}` : ''}`
        + `${saved.reason ? `, reason=${saved.reason}` : ''}.`,
      )
      setProfileReasons(prev => { const next = { ...prev }; delete next[saved.agent_id]; return next })
      setProfileDrafts(prev => ({ ...prev, [saved.agent_id]: saved.profile }))
      qc.invalidateQueries({ queryKey: ['agents'] })
      qc.invalidateQueries({ queryKey: ['alerts'] })
    },
    onError: (e: unknown) => {
      setProfileMsg('')
      setProfileErr(apiErrorMessage(e))
    },
  })

  const profileResetMut = useMutation({
    mutationFn: ({ id, reason }: { id: string; reason: string }) => statsAPI.resetAgentDetectionProfile(id, reason.trim()),
    onSuccess: (res, vars) => {
      const saved = res.data
      setProfileErr('')
      setProfileMsg(
        `Detection profile for ${saved.agent_id} reset to standard on server: profile=${saved.profile} `
        + `(previous=${saved.previous_profile ?? 'unknown'}).`,
      )
      setProfileReasons(prev => { const next = { ...prev }; delete next[vars.id]; return next })
      setProfileDrafts(prev => ({ ...prev, [saved.agent_id]: saved.profile }))
      qc.invalidateQueries({ queryKey: ['agents'] })
      qc.invalidateQueries({ queryKey: ['alerts'] })
    },
    onError: (e: unknown) => {
      setProfileMsg('')
      setProfileErr(apiErrorMessage(e))
    },
  })

  // U6: "/" focuses the fleet search without stealing typing in other inputs.
  useEffect(() => {
    function onKeyDown(event: KeyboardEvent) {
      if (event.key !== '/') return
      const target = event.target as HTMLElement | null
      const tag = target?.tagName?.toLowerCase()
      if (tag === 'input' || tag === 'textarea' || tag === 'select' || target?.isContentEditable) return
      event.preventDefault()
      searchRef.current?.focus()
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [])

  const filtered = useMemo(() => {
    const q = search.toLowerCase()
    return agents.filter(a => {
      if (groupFilter && fleetGroup(a) !== groupFilter) return false
      if (!q) return true
      const dp = detectionProfileInfo(a)
      return [a.hostname, a.agent_id, a.os_type, a.agent_version, GROUP_LABEL[fleetGroup(a)], coverageBadge(a).label, `detection: ${dp.label}`, dp.detail]
        .some(v => String(v || '').toLowerCase().includes(q))
    })
  }, [agents, search, groupFilter])

  const groupCounts = useMemo(() => {
    const counts: Record<FleetGroup, number> = { unified: 0, sensor: 0, other: 0 }
    agents.forEach(a => { counts[fleetGroup(a)] += 1 })
    return counts
  }, [agents])

  const degraded = agents.filter(a =>
    a.status === 'stale' ||
    a.status === 'offline' ||
    a.quality?.startsWith('degraded') ||
    coverageBadge(a).label !== 'collecting (ebpf)' && coverageBadge(a).label !== 'collecting (etw)',
  ).length
  const revokedCount = agents.filter(a => a.status === 'revoked' || a.revoked).length

  function focusFirstAction() {
    const first = listRef.current?.querySelector<HTMLButtonElement>('[data-fleet-primary-action="true"]')
      ?? listRef.current?.querySelector<HTMLButtonElement>('button')
    first?.focus()
  }

  return (
    <div className="space-y-5 animate-slide-in">
      <div className="flex flex-col md:flex-row justify-between gap-4">
        <div>
          <h1 className="page-title flex items-center gap-2">
            <Monitor className="text-[hsl(var(--primary))]" aria-hidden="true" /> Fleet
          </h1>
          <p className="page-subtitle mt-0.5">Hostname · OS · version · mTLS · last activity · coverage · actions</p>
        </div>
        <div className="flex items-center gap-2">
          <span className="text-xs text-muted-foreground" role="status" aria-live="polite">
            {filtered.length} agents · {degraded} degraded/unknown sensor · {revokedCount} revoked
          </span>
          <button onClick={() => refetch()} className="btn btn-ghost" disabled={isFetching}>
            <RefreshCw size={14} className={isFetching ? 'animate-spin' : undefined} aria-hidden="true" /> Refresh
          </button>
        </div>
      </div>

      {msg && (
        <div role="status" aria-live="polite" className="rounded-lg border border-[hsl(var(--primary)/0.3)] bg-[hsl(var(--primary)/0.08)] px-4 py-2 text-sm">
          {msg}
        </div>
      )}
      {profileMsg && (
        <div role="status" aria-live="polite" data-testid="detection-profile-notice" className="rounded-lg border border-[hsl(var(--primary)/0.3)] bg-[hsl(var(--primary)/0.08)] px-4 py-2 text-sm">
          {profileMsg}
        </div>
      )}
      {profileErr && (
        <div role="alert" data-testid="detection-profile-error" className="rounded-lg border border-red-500/35 bg-red-500/10 px-4 py-2 text-sm text-red-200">
          {profileErr}
        </div>
      )}
      {isError && agents.length > 0 ? (
        <StaleBanner detail={staleDetail(dataUpdatedAt)} onRetry={() => refetch()} />
      ) : isError ? (
        <ErrorState message="Fleet could not be loaded. Showing the last known data if available." onRetry={() => refetch()} />
      ) : null}

      <div className="grid grid-cols-2 md:grid-cols-4 gap-3" aria-label="Fleet health summary" data-testid="fleet-health-summary">
        <div className="card p-4"><p className="eyebrow">Active</p><p className="text-2xl font-bold text-foreground">{statValue(stats?.active_agents)}</p></div>
        <div className="card p-4"><p className="eyebrow">Stale</p><p className="severity-text-medium text-2xl font-bold">{statValue(stats?.stale_agents)}</p></div>
        <div className="card p-4"><p className="eyebrow">Offline</p><p className="severity-text-critical text-2xl font-bold">{statValue(stats?.offline_agents)}</p></div>
        <div className="card p-4"><p className="eyebrow">Isolated</p><p className="severity-text-high text-2xl font-bold">{statValue(stats?.isolated_agents)}</p></div>
      </div>
      {(statsLoading || statsError || !statsAvailable) && (
        <p data-testid="fleet-stats-unavailable" className="text-[11px] text-muted-foreground">
          Fleet summary counts are not available from the stats API — shown as — (not zero).
        </p>
      )}

      <div className="card p-3 flex flex-wrap gap-2 items-center">
        <div className="relative flex-1 min-w-48">
          <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
          <input
            ref={searchRef}
            className="input pl-9"
            aria-label="Search fleet"
            data-page-search="fleet"
            placeholder="Search hostname, OS, version, group… (press /)"
            value={search}
            onChange={e => setSearch(e.target.value)}
            onKeyDown={e => {
              if (e.key === 'Enter' && filtered.length > 0) {
                e.preventDefault()
                focusFirstAction()
              } else if (e.key === 'Escape') {
                setSearch('')
              }
            }}
          />
        </div>
        <select
          aria-label="Filter by agent group"
          value={groupFilter}
          onChange={e => setGroupFilter(e.target.value)}
          className="input min-w-36"
        >
          <option value="">All groups</option>
          {GROUP_ORDER.map(g => <option key={g} value={g}>{GROUP_LABEL[g]} ({groupCounts[g]})</option>)}
        </select>
        <span className="text-xs text-muted-foreground flex items-center gap-1">
          <Server size={12} aria-hidden="true" /> {GROUP_ORDER.filter(g => groupCounts[g] > 0).length} groups
        </span>
      </div>

      <div className="card overflow-hidden">
        {isLoading ? (
          <LoadingState label="Loading fleet…" />
        ) : isError && filtered.length === 0 ? (
          <div className="p-6">
            <ErrorState message="Fleet could not be loaded. This is not an empty fleet." onRetry={() => refetch()} />
          </div>
        ) : filtered.length === 0 ? (
          <EmptyState title="No agents match." hint="Clear the search or choose another group." />
        ) : (
          <ul ref={listRef} aria-label="Fleet nodes" className="divide-y divide-border">
            {filtered.map((a) => {
              const status = a.status || 'unknown'
              const coverage = coverageBadge(a)
              const host = a.hostname || a.agent_id.slice(0, 8)
              const lastEventAt = a.last_event_at ?? a.last_event ?? null
              const profile = detectionProfileInfo(a)
              const draftProfile = profileDrafts[a.agent_id] ?? (profile.profile === 'dev' ? 'dev' : 'standard')
              const profileBusy = profileMut.isPending || profileResetMut.isPending
              return (
                <li key={a.agent_id} className="data-table-row flex flex-wrap items-center gap-3 px-4 hover:bg-secondary/60 transition-colors">
                  <span data-testid={`agent-status-${a.agent_id}`} className={cn('badge shrink-0', STATUS_BADGE[status] || STATUS_BADGE.unknown)} title={status === 'unknown' ? 'Agent status not reported by API' : `Agent presence: ${status}`}>{status}</span>
                  <div className="flex-1 min-w-[180px]">
                    <p className="text-sm font-semibold text-foreground truncate">{host}</p>
                    <p className="text-xs text-muted-foreground">
                      {a.os_type || 'unknown'} · {a.agent_version || '—'} · {GROUP_LABEL[fleetGroup(a)]}
                    </p>
                  </div>
                  <div className="text-xs text-muted-foreground min-w-[170px]">
                    <span className={cn('badge mr-1', coverage.cls)} title={coverage.note} data-testid={`agent-sensor-${a.agent_id}`}>
                      sensor: {coverage.label}
                    </span>
                    {a.quality && <span className="block text-[10px]">{a.quality}</span>}
                  </div>
                  <div className="text-xs min-w-[190px] flex-1" data-testid={`agent-detection-profile-${a.agent_id}`}>
                    <span className={cn('badge', profile.badgeClass)} title="Detection profile read from GET /telemetry/agents (server-authorized, never derived from agent capabilities)">
                      detection: {profile.label}
                    </span>
                    <p className="mt-0.5 text-[10px] text-muted-foreground break-words">{profile.detail}</p>
                    {profile.profile === 'dev' && (
                      <p className="text-[10px] text-amber-300">Dev profile authorized on server — alerts may carry profile_adjustment and original_severity.</p>
                    )}
                    <PermissionGate perms={['manage']} mode="hide">
                      <details className="mt-1" data-testid={`detection-profile-controls-${a.agent_id}`}>
                        <summary className="cursor-pointer text-[10px] uppercase tracking-wider text-cyan-300">Detection profile (admin)</summary>
                        <div className="mt-1 space-y-1.5 rounded border border-[hsl(var(--border))] bg-[hsl(var(--background))] p-2">
                          <label className="block text-[10px] uppercase tracking-wider text-muted-foreground">
                            Profile for {host}
                            <select
                              aria-label={`Detection profile for ${host}`}
                              value={draftProfile}
                              onChange={e => setProfileDrafts(prev => ({ ...prev, [a.agent_id]: e.target.value as 'standard' | 'dev' }))}
                              className="input mt-0.5 block w-full py-1 text-xs"
                            >
                              <option value="standard">standard — server default</option>
                              <option value="dev">dev — authorized dev profile</option>
                            </select>
                          </label>
                          <label className="block text-[10px] uppercase tracking-wider text-muted-foreground">
                            Reason (optional, max 500)
                            <input
                              aria-label={`Detection profile reason for ${host}`}
                              value={profileReasons[a.agent_id] || ''}
                              onChange={e => setProfileReasons(prev => ({ ...prev, [a.agent_id]: e.target.value }))}
                              maxLength={500}
                              placeholder="Why this profile change is authorized"
                              className="input mt-0.5 block w-full py-1 text-xs"
                            />
                          </label>
                          <div className="flex flex-wrap gap-1">
                            <button
                              type="button"
                              data-testid={`detection-profile-save-${a.agent_id}`}
                              aria-label={`Save detection profile for ${host}`}
                              disabled={profileBusy}
                              onClick={() => profileMut.mutate({ id: a.agent_id, profile: draftProfile, reason: profileReasons[a.agent_id] || '' })}
                              className="btn btn-primary py-1 px-2 text-xs"
                            >
                              {profileMut.isPending ? 'Saving…' : 'Save profile'}
                            </button>
                            <button
                              type="button"
                              data-testid={`detection-profile-reset-${a.agent_id}`}
                              aria-label={`Reset detection profile to standard for ${host}`}
                              disabled={profileBusy}
                              title="DELETE the dev authorization; server returns the agent to standard"
                              onClick={() => profileResetMut.mutate({ id: a.agent_id, reason: profileReasons[a.agent_id] || '' })}
                              className="btn btn-ghost py-1 px-2 text-xs border border-[hsl(var(--border))]"
                            >
                              {profileResetMut.isPending ? 'Resetting…' : 'Reset to standard'}
                            </button>
                          </div>
                          <p className="text-[10px] text-muted-foreground">
                            Uses the existing admin endpoints (manage permission). Audit: detection_profile_changed. Viewer role can read the badge but has no controls.
                          </p>
                        </div>
                      </details>
                    </PermissionGate>
                  </div>
                  <div className="text-xs text-muted-foreground min-w-[160px]">
                    <p title={formatTimestampFull(a.last_seen)}>
                      last seen: {a.last_seen ? timeAgo(a.last_seen) : 'never reported'}
                    </p>
                    <p data-testid={`agent-last-event-${a.agent_id}`} title={lastEventAt ? formatTimestampFull(lastEventAt) : 'No accepted event recorded for this agent'}
                      >
                      last event: {lastEventAt ? timeAgo(lastEventAt) : 'not reported by API'}
                      {lastEventAt && a.last_event_type ? ` (${a.last_event_type})` : ''}
                    </p>
                    <p className="font-mono text-[10px]">
                      {a.agent_id.slice(0, 8)}… · sensor_mode: {a.capabilities?.sensor_mode || 'unknown'}
                    </p>
                  </div>
                  <div className="flex flex-wrap gap-1 shrink-0">
                    {a.isolated ? (
                      <PermissionGate perms={['respond']}>
                        <button
                          type="button"
                          data-fleet-primary-action="true"
                          onClick={() => releaseMut.mutate(a.agent_id)}
                          aria-label={`Release host ${host}`}
                          className="btn btn-ghost text-xs py-1 px-2 text-[hsl(var(--severity-ok))]"
                        >
                          <CheckCircle2 size={12} aria-hidden="true" /> Release
                        </button>
                      </PermissionGate>
                    ) : (
                      <PermissionGate perms={['respond']}>
                        <button
                          type="button"
                          data-fleet-primary-action="true"
                          onClick={() => isolateMut.mutate({ id: a.agent_id, reason: 'SOC contain' })}
                          aria-label={`Isolate host ${host}`}
                          className="btn btn-ghost text-xs py-1 px-2 severity-text-high"
                        >
                          <Ban size={12} aria-hidden="true" /> Isolate
                        </button>
                      </PermissionGate>
                    )}
                    <PermissionGate perms={['triage']}>
                      <button
                        type="button"
                        onClick={() => { setCaptureAgentId(a.agent_id); setCurrentPage('capture') }}
                        className="btn btn-ghost text-xs py-1 px-2"
                        aria-label={`Packet capture on ${host}`}
                        title="Request a bounded packet capture on this endpoint"
                      >
                        <Network size={12} aria-hidden="true" /> Capture
                      </button>
                    </PermissionGate>
                    <PermissionGate perms={['triage', 'deploy']}>
                      <button
                        type="button"
                        onClick={() => { if (confirm(`Revoke cert for ${host}?`)) revokeMut.mutate(a.agent_id) }}
                        className="btn btn-ghost text-xs py-1 px-2 severity-text-critical"
                        aria-label={`Revoke certificate for ${host}`}
                        title="Revoke mTLS cert"
                      >
                        <AlertTriangle size={12} aria-hidden="true" /> Revoke
                      </button>
                    </PermissionGate>
                  </div>
                  <div className="w-full text-[10px] text-muted-foreground">
                    cert: {a.capabilities?.device_cert_sha256 ? 'bound' : 'none'}
                    {a.quality ? ` · ${a.quality}` : ''}
                  </div>
                </li>
              )
            })}
          </ul>
        )}
      </div>
    </div>
  )
}
