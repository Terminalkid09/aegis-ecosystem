import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Globe, Search, History, ShieldAlert, Zap, MapPin, AlertCircle } from 'lucide-react'
import { osintAPI, sentinelxAPI, type SentinelXRule, type SentinelXProposal, type SentinelXVerdict, type SentinelXRuleProposal } from '@/services/api'
import { sentinelVerdictInfo, sentinelVerdictLines, formatTimestampFull } from '@/lib/alertQuality'
import { useRovingList } from '@/hooks/useRovingList'
import { useAppStore } from '@/store/appStore'

function severityClass(sev?: string) {
  const s = (sev || '').toUpperCase()
  if (s === 'CRITICAL') return 'bg-red-500/15 text-red-400 border-red-500/30'
  if (s === 'HIGH') return 'bg-orange-500/15 text-orange-400 border-orange-500/30'
  if (s === 'MEDIUM') return 'bg-yellow-500/15 text-yellow-400 border-yellow-500/30'
  return 'bg-[hsl(var(--secondary))] text-[hsl(var(--muted-foreground))] border-[hsl(var(--border))]'
}

function sourceFailure(source: unknown): string | null {
  if (!source || typeof source !== 'object' || Array.isArray(source)) return null
  const error = (source as { error?: unknown }).error
  return typeof error === 'string' && error ? error : null
}

function shortTime(ts?: string | null) {
  if (!ts) return 'Timestamp not collected'
  const d = new Date(ts)
  return Number.isNaN(d.getTime()) ? ts : d.toLocaleString()
}

export default function SentinelX() {
  const qc = useQueryClient()
  const user = useAppStore(s => s.user)
  const setCurrentPage = useAppStore(s => s.setCurrentPage)
  const canManage = (user?.role || '').toLowerCase() === 'admin'
  const [target, setTarget] = useState('')
  const [scanType, setScanType] = useState<'ip' | 'domain'>('ip')
  const [result, setResult] = useState<any>(null)
  const [resultCached, setResultCached] = useState<boolean | null>(null)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const [ruleNotice, setRuleNotice] = useState<string | null>(null)

  const { data: sxRulesData, isError: sxRulesError, isLoading: sxRulesLoading, refetch: refetchRules } = useQuery({
    queryKey: ['sentinelx-rules'],
    queryFn: () => sentinelxAPI.getRules().then(r => r.data),
    refetchInterval: 30000,
  })
  const sxRules: SentinelXRule[] = sxRulesData?.rules || []
  const sxProviders = sxRulesData?.providers || {}
  const sxProviderHealth = sxRulesData?.provider_health || {}
  const sxOsintStatus = sxRulesData?.osint_status

  const { data: sxVerdicts = [], isError: sxVerdictsError, isLoading: sxVerdictsLoading, refetch: refetchVerdicts } = useQuery({
    queryKey: ['sentinelx-verdicts'],
    queryFn: () => sentinelxAPI.getVerdicts({ limit: 12 }).then(r => r.data.items || []),
    refetchInterval: 15000,
  })
  const { data: sxProposals = [], isError: sxProposalsError, isLoading: sxProposalsLoading, refetch: refetchProposals } = useQuery({
    queryKey: ['sentinelx-proposals'],
    queryFn: () => sentinelxAPI.getProposals({ limit: 12 }).then(r => r.data.items || []),
    refetchInterval: 15000,
  })
  const { data: ruleProposalData, isError: ruleProposalsError, isLoading: ruleProposalsLoading, refetch: refetchRuleProposals } = useQuery({
    queryKey: ['sentinelx-rule-proposals'],
    queryFn: () => sentinelxAPI.getRuleProposals().then(r => r.data),
    refetchInterval: 30000,
  })
  const ruleProposals: SentinelXRuleProposal[] = ruleProposalData?.items || []

  const ruleMut = useMutation({
    mutationFn: (args: { id: string; changes: Partial<Pick<SentinelXRule, 'enabled' | 'auto_propose'>> }) =>
      sentinelxAPI.updateRule(args.id, args.changes),
    onSuccess: (res, args) => {
      setRuleNotice(`Rule ${args.id} updated`)
      qc.invalidateQueries({ queryKey: ['sentinelx-rules'] })
      return res
    },
    onError: (err: any) => {
      setRuleNotice(err?.response?.data?.detail || 'Rule update failed')
    },
  })

  const scanRuleProposalsMut = useMutation({
    mutationFn: () => sentinelxAPI.scanRuleProposals(),
    onSuccess: (res) => {
      const items = res.data?.items || []
      setRuleNotice(`Rule proposal scan complete: ${items.length} broad candidate(s).`)
      qc.invalidateQueries({ queryKey: ['sentinelx-rule-proposals'] })
    },
    onError: (err: any) => {
      setRuleNotice(err?.response?.data?.detail || 'Rule proposal scan failed')
    },
  })

  const approveRuleProposalMut = useMutation({
    mutationFn: (id: string) => sentinelxAPI.approveRuleProposal(id, {
      reason: 'analyst approved from SentinelX UI', activate: false,
    }),
    onSuccess: (res, id) => {
      const created = res.data?.created
      const rule = res.data?.rule
      setRuleNotice(created && rule
        ? `Proposal ${id} approved: inactive rule #${rule.id} created (${rule.name}).`
        : `Proposal ${id} was already approved; no duplicate rule created.`)
      qc.invalidateQueries({ queryKey: ['sentinelx-rule-proposals'] })
    },
    onError: (err: any) => {
      setRuleNotice(err?.response?.data?.detail || 'Rule proposal approval failed')
    },
  })

  const enabledCount = sxRules.filter(r => r.enabled).length
  const openProposals = (sxProposals as SentinelXProposal[]).filter(
    p => ['proposed', 'approved', 'delivering'].includes(p.state),
  ).length
  const providerEntries = Object.entries(sxProviders)
  const osintAbuse = result?.sources?.abuseipdb
  const osintShodan = result?.sources?.shodan
  const osintVirusTotal = result?.sources?.virustotal
  const abuseFailure = sourceFailure(osintAbuse)
  const shodanFailure = sourceFailure(osintShodan)
  const vtFailure = sourceFailure(osintVirusTotal)
  const providerStatus: Record<string, unknown> = result && typeof result.provider_status === 'object' && result.provider_status !== null
    ? result.provider_status
    : {}
  const providerStatusEntries = Object.entries(providerStatus)
  const providerStatusDegraded = providerStatusEntries.some(([, status]) => String(status).toLowerCase() !== 'ok')

  const { data: history = [], isLoading: historyLoading, isError: historyError, refetch: refetchHistory } = useQuery({
    queryKey: ['osint-history'],
    queryFn: () => osintAPI.getHistory({ limit: 10 }).then(r => r.data.items || []),
  })
  const engineBadge = sxRulesError
    ? { label: 'UNAVAILABLE', cls: 'bg-red-500/10 text-red-300 border-red-500/30' }
    : sxRulesLoading
      ? { label: 'CHECKING', cls: 'bg-[hsl(var(--secondary))] text-[hsl(var(--muted-foreground))] border-[hsl(var(--border))]' }
      : sxRules.length
        ? { label: 'CONFIGURED', cls: 'bg-purple-500/10 text-purple-300 border-purple-500/30' }
        : { label: 'NO RULES', cls: 'bg-[hsl(var(--secondary))] text-[hsl(var(--muted-foreground))] border-[hsl(var(--border))]' }

  const scanMut = useMutation({
    mutationFn: (args: { target: string, type: 'ip'|'domain' }) => {
      const forceScan = true
      return args.type === 'ip' ? osintAPI.ipLookup(args.target, forceScan) : osintAPI.domainLookup(args.target, forceScan)
    },
    onSuccess: (res) => {
      setResult(res.data.data)
      setResultCached(typeof res.data?.cached === 'boolean' ? res.data.cached : null)
      setErrorMsg(null)
      qc.invalidateQueries({ queryKey: ['osint-history'] })
    },
    onError: (err: any) => {
      setResult(null)
      setResultCached(null)
      const status = err?.response?.status
      if (status === 401) setErrorMsg('Authentication required to start live OSINT scans. Please log in.')
      else if (status === 403) setErrorMsg('Insufficient role to trigger live OSINT scans.')
      else if (status === 503) setErrorMsg(err?.response?.data?.detail || 'OSINT provider not configured. Check server .env for API keys.')
      else setErrorMsg(err?.response?.data?.detail || 'Scan failed. Check backend logs.')
    }
  })

  const handleScan = (e: React.FormEvent) => {
    e.preventDefault()
    if (!target.trim() || scanMut.isPending) return
    scanMut.mutate({ target, type: scanType })
  }

  const { containerRef: historyRef, getItemProps: historyItemProps } = useRovingList<HTMLDivElement>({
    count: history.length,
    onActivate: (index) => {
      const item = history[index] as { query?: string; source?: string } | undefined
      if (!item) return
      setTarget(String(item.query ?? ''))
      setScanType(item.source === 'domain' ? 'domain' : 'ip')
    },
  })

  return (
    <div className="space-y-8 animate-slide-in">
      <div>
        <h1 className="text-2xl font-bold flex items-center gap-2 text-foreground">
          <Globe className="text-purple-400" /> SentinelX Intelligence
        </h1>
        <p className="text-sm text-[hsl(var(--muted-foreground))] mt-0.5">Automatic enrichment, verdicts and draft network policy proposals — plus manual OSINT lookup</p>
      </div>

      {/* Automatic engine status */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6" data-testid="sentinel-automatic">
        <div className="card p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-bold text-[hsl(var(--muted-foreground))] uppercase tracking-widest">Automatic engine</h3>
            <span data-testid="sentinel-engine-state" className={`text-[10px] font-bold px-2 py-0.5 rounded border ${engineBadge.cls}`}>{engineBadge.label}</span>
          </div>
          <p className="text-xs text-[hsl(var(--muted-foreground))]">
            Alerts and NETWORK_FLOW events are enriched automatically from structured evidence and OSINT cache/providers. Malicious verdicts create SentinelX alerts and propose firewall/DNS rules that stay in <span className="font-mono text-foreground">proposed</span> until an admin approves them.
          </p>
          <div className="grid grid-cols-3 gap-2 text-center">
            <div className="bg-[hsl(var(--secondary))] rounded-lg p-2 border border-[hsl(var(--border))]">
              <div className="text-lg font-black text-foreground">{sxRulesError || sxRulesLoading ? '—' : `${enabledCount}/${sxRules.length}`}</div>
              <div className="text-[9px] uppercase font-bold text-[hsl(var(--muted-foreground))]">Rules on</div>
            </div>
            <div className="bg-[hsl(var(--secondary))] rounded-lg p-2 border border-[hsl(var(--border))]">
              <div className="text-lg font-black text-foreground">{sxVerdictsError || sxVerdictsLoading ? '—' : sxVerdicts.length}</div>
              <div className="text-[9px] uppercase font-bold text-[hsl(var(--muted-foreground))]">Verdicts (latest 12)</div>
            </div>
            <div className="bg-[hsl(var(--secondary))] rounded-lg p-2 border border-[hsl(var(--border))]">
              <div className="text-lg font-black text-foreground">{sxProposalsError || sxProposalsLoading ? '—' : openProposals}</div>
              <div className="text-[9px] uppercase font-bold text-[hsl(var(--muted-foreground))]">Open proposals (latest 12)</div>
            </div>
          </div>
          {sxRulesError && (
            <div role="alert" className="flex flex-wrap items-center gap-2 text-xs text-red-400">
              <span>SentinelX status unavailable. This is an error, not an empty rule set.</span>
              <button type="button" onClick={() => refetchRules()} className="btn btn-ghost py-1 px-2 text-xs">Retry</button>
            </div>
          )}
          <p className="text-[10px] text-[hsl(var(--muted-foreground))]">Counts cover only the latest loaded window (limit 12); the API exposes no total.</p>
        </div>

        <div className="card p-5 space-y-3" data-testid="sentinel-provider-status">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-xs font-bold text-[hsl(var(--muted-foreground))] uppercase tracking-widest">OSINT providers</h3>
            {sxOsintStatus && (
              <span
                data-testid="sentinel-osint-status-badge"
                title={sxOsintStatus.note}
                className={`text-[10px] font-bold px-2 py-0.5 rounded border ${
                  sxOsintStatus.badge === 'OK'
                    ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                    : sxOsintStatus.badge === 'LAB-ONLY'
                      ? 'bg-amber-500/10 text-amber-300 border-amber-500/30'
                      : 'bg-red-500/10 text-red-300 border-red-500/30'
                }`}
              >
                {sxOsintStatus.badge}
              </span>
            )}
          </div>
          {sxOsintStatus && (
            <p data-testid="sentinel-osint-status-note" role="status" className="text-[10px] text-amber-300">
              {sxOsintStatus.note}
            </p>
          )}
          {providerEntries.length === 0 && sxRulesLoading && <p className="text-xs text-[hsl(var(--muted-foreground))] italic">Loading provider status…</p>}
          {providerEntries.length === 0 && !sxRulesLoading && !sxRulesError && <p className="text-xs text-[hsl(var(--muted-foreground))] italic">No provider status reported.</p>}
          {providerEntries.length === 0 && sxRulesError && (
            <div role="alert" className="flex flex-wrap items-center gap-2 text-xs text-red-400">
              <span>Provider status unavailable.</span>
              <button type="button" onClick={() => refetchRules()} className="btn btn-ghost py-1 px-2 text-xs">Retry</button>
            </div>
          )}
          {providerEntries.map(([name, configured]) => {
            const health = sxProviderHealth[name]
            return (
              <div key={name} className="space-y-1 bg-[hsl(var(--secondary))] rounded-lg p-2.5 border border-[hsl(var(--border))]">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-mono text-foreground uppercase">{name}</span>
                  <div className="flex items-center gap-1.5">
                    {health && (
                      <span
                        data-testid={`sentinel-provider-health-${name}`}
                        className={`text-[10px] font-bold px-2 py-0.5 rounded border ${
                          health.badge === 'ok'
                            ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                            : health.badge === 'blocked'
                              ? 'bg-red-500/10 text-red-300 border-red-500/30'
                              : health.badge === 'degraded'
                                ? 'bg-amber-500/10 text-amber-300 border-amber-500/30'
                                : 'bg-[hsl(var(--background))] text-[hsl(var(--muted-foreground))] border-[hsl(var(--border))]'
                        }`}
                      >
                        {String(health.badge).toUpperCase()} · {health.status}
                      </span>
                    )}
                    <span className={`text-[10px] font-bold px-2 py-0.5 rounded border ${configured ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30' : 'bg-[hsl(var(--background))] text-[hsl(var(--muted-foreground))] border-[hsl(var(--border))]'}`}>
                      {configured ? 'CONFIGURED' : 'NOT CONFIGURED'}
                    </span>
                  </div>
                </div>
                {health?.note && (
                  <p data-testid={`sentinel-provider-note-${name}`} className="text-[10px] text-[hsl(var(--muted-foreground))]">
                    {health.note}
                  </p>
                )}
              </div>
            )
          })}
          <p className="text-[10px] text-[hsl(var(--muted-foreground))]">Cached reports and seeded reputation work even without live API keys.</p>
          <p data-testid="sentinel-provider-note" className="text-[10px] text-[hsl(var(--muted-foreground))]">
            Provider health reflects configuration plus the latest cached lookup; configured is not proof of health. LAB-ONLY, BLOCKED and DEGRADED badges are explicit and do not support production claims.
          </p>
        </div>

        <div className="card p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-bold text-[hsl(var(--muted-foreground))] uppercase tracking-widest">Automatic rules</h3>
            {!canManage && <span className="text-[10px] text-[hsl(var(--muted-foreground))]">Admin only</span>}
          </div>
          {ruleNotice && <div role="status" className="text-xs px-2 py-1.5 rounded bg-purple-500/10 border border-purple-500/20 text-purple-200">{ruleNotice}</div>}
          <div className="space-y-2 max-h-[280px] overflow-y-auto pr-1" data-testid="sentinel-rules">
            {sxRules.map((rule: SentinelXRule) => (
              <div key={rule.id} className="rounded-lg border border-[hsl(var(--border))] bg-[hsl(var(--secondary))] p-2.5 space-y-2">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="text-xs font-bold text-foreground truncate">{rule.name}</div>
                    <div className="text-[10px] font-mono text-[hsl(var(--muted-foreground))]">{rule.id} · {rule.kind} · {rule.match_label} ≥ {rule.min_confidence}%</div>
                  </div>
                  <span className={`text-[9px] font-bold px-1.5 py-0.5 rounded border shrink-0 ${severityClass(rule.severity)}`}>{rule.severity}</span>
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  <button
                    type="button"
                    data-testid={`sentinel-rule-toggle-${rule.id}`}
                    aria-pressed={rule.enabled}
                    disabled={!canManage || ruleMut.isPending}
                    onClick={() => ruleMut.mutate({ id: rule.id, changes: { enabled: !rule.enabled } })}
                    className={`text-[10px] font-bold px-2 py-1 rounded border transition-colors disabled:opacity-50 ${rule.enabled ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30' : 'bg-[hsl(var(--background))] text-[hsl(var(--muted-foreground))] border-[hsl(var(--border))]'}`}
                  >
                    {rule.enabled ? 'ENABLED' : 'DISABLED'}
                  </button>
                  <button
                    type="button"
                    data-testid={`sentinel-rule-propose-${rule.id}`}
                    aria-pressed={rule.auto_propose}
                    disabled={!canManage || ruleMut.isPending}
                    onClick={() => ruleMut.mutate({ id: rule.id, changes: { auto_propose: !rule.auto_propose } })}
                    className={`text-[10px] font-bold px-2 py-1 rounded border transition-colors disabled:opacity-50 ${rule.auto_propose ? 'bg-purple-500/10 text-purple-300 border-purple-500/30' : 'bg-[hsl(var(--background))] text-[hsl(var(--muted-foreground))] border-[hsl(var(--border))]'}`}
                  >
                    {rule.auto_propose ? `AUTO-PROPOSE ${rule.proposal_kind.toUpperCase()}` : 'ALERT ONLY'}
                  </button>
                  <span className="text-[10px] text-[hsl(var(--muted-foreground))] ml-auto">TTL {rule.ttl_s}s{rule.dns_action ? ` · ${rule.dns_action}` : ''}</span>
                </div>
              </div>
            ))}
            {sxRulesLoading && sxRules.length === 0 && <p className="text-xs text-[hsl(var(--muted-foreground))] italic">Loading automatic rules…</p>}
            {!sxRulesLoading && !sxRulesError && sxRules.length === 0 && <p className="text-xs text-[hsl(var(--muted-foreground))] italic">No automatic rules configured.</p>}
            {sxRulesError && sxRules.length === 0 && (
              <div role="alert" className="flex flex-wrap items-center gap-2 text-xs text-red-400">
                <span>Rules unavailable. This is an error, not an empty list.</span>
                <button type="button" onClick={() => refetchRules()} className="btn btn-ghost py-1 px-2 text-xs">Retry</button>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Recent automatic verdicts and draft proposals */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        <div className="card p-5">
          <h3 className="text-xs font-bold text-[hsl(var(--muted-foreground))] uppercase tracking-widest mb-3">Recent automatic verdicts</h3>
          <div className="space-y-2" data-testid="sentinel-verdicts">
            {sxVerdictsError && (
              <div role="alert" className="flex flex-wrap items-center gap-2 text-xs text-red-400">
                <span>Verdicts unavailable.</span>
                <button type="button" onClick={() => refetchVerdicts()} className="btn btn-ghost py-1 px-2 text-xs">Retry</button>
              </div>
            )}
            {sxVerdictsLoading && sxVerdicts.length === 0 && <p className="text-xs text-[hsl(var(--muted-foreground))] italic">Loading verdicts…</p>}
            {(sxVerdicts as SentinelXVerdict[]).map((v) => (
              <div key={v.id} className="rounded-lg border border-[hsl(var(--border))] bg-[hsl(var(--secondary))] p-2.5 space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-bold text-foreground truncate">{v.description}</span>
                  <span className={`text-[9px] font-bold px-1.5 py-0.5 rounded border shrink-0 ${severityClass(v.severity)}`}>{v.severity}</span>
                </div>
                <div className="flex flex-wrap gap-x-3 gap-y-1 text-[10px] text-[hsl(var(--muted-foreground))] font-mono">
                  <span>{shortTime(v.timestamp)}</span>
                  <span>{v.agent_hostname || v.agent_id}</span>
                  {v.evidence?.proposed_rule_id && <span>proposal: {v.evidence.proposed_rule_id}</span>}
                  {v.evidence?.proposed_state && <span>· {v.evidence.proposed_state}</span>}
                </div>
                {(() => {
                  const info = sentinelVerdictInfo(v)
                  if (!info) return <p className="text-[10px] text-muted-foreground">Verdict provenance not returned by API — unknown.</p>
                  return (
                    <div data-testid={`sentinel-verdict-provenance-${v.id}`} className="space-y-0.5 border-t border-border/60 pt-1 text-[10px] font-mono text-muted-foreground">
                      {sentinelVerdictLines(info).map((line) => <p key={line}>{line}</p>)}
                      {info.degraded === true && <p className="text-amber-300">Degraded verdict — not a clean result.</p>}
                      {info.degraded !== true && info.coverage?.complete === false && <p className="text-amber-300">Coverage incomplete — not a clean result.</p>}
                    </div>
                  )
                })()}
              </div>
            ))}
            {!sxVerdictsLoading && !sxVerdictsError && sxVerdicts.length === 0 && <p className="text-xs text-[hsl(var(--muted-foreground))] italic">No automatic verdicts yet.</p>}
            {sxVerdictsError && sxVerdicts.length === 0 && <p role="alert" className="text-xs text-red-400">Verdicts unavailable. This is an error, not zero verdicts.</p>}
          </div>
        </div>
        <div className="card p-5">
          <h3 className="text-xs font-bold text-[hsl(var(--muted-foreground))] uppercase tracking-widest mb-3">Draft block proposals</h3>
          <div className="space-y-2" data-testid="sentinel-proposals">
            {sxProposalsError && (
              <div role="alert" className="flex flex-wrap items-center gap-2 text-xs text-red-400">
                <span>Proposals unavailable.</span>
                <button type="button" onClick={() => refetchProposals()} className="btn btn-ghost py-1 px-2 text-xs">Retry</button>
              </div>
            )}
            {sxProposalsLoading && sxProposals.length === 0 && <p className="text-xs text-[hsl(var(--muted-foreground))] italic">Loading proposals…</p>}
            {(sxProposals as SentinelXProposal[]).map((p) => (
              <div key={p.id} data-testid={`sentinel-proposal-${p.id}`} className="rounded-lg border border-[hsl(var(--border))] bg-[hsl(var(--secondary))] p-2.5 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-mono text-foreground truncate">{p.provider} · {p.action} · {p.value}</span>
                  <span className="text-[9px] font-bold px-1.5 py-0.5 rounded border bg-blue-500/10 text-blue-300 border-blue-500/30 uppercase shrink-0">{p.state}</span>
                </div>
                <div className="flex flex-wrap gap-x-3 gap-y-1 text-[10px] text-[hsl(var(--muted-foreground))] font-mono">
                  <span>{p.id}</span>
                  <span>target: {p.target_label || p.target || 'resolver'}</span>
                  <span>scope: {p.scope}</span>
                  <span>TTL: {p.ttl_s}s</span>
                </div>
                {p.last_error && <p role="alert" className="text-[10px] text-red-400">Last error: {p.last_error}</p>}
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[10px] text-[hsl(var(--muted-foreground))] truncate" title={p.reason}>{p.ticket_ref || p.reason}</span>
                  <button
                    type="button"
                    onClick={() => setCurrentPage(p.provider === 'dns_sinkhole' ? 'dns' : 'firewall')}
                    className="text-[10px] font-bold px-2 py-1 rounded border border-[hsl(var(--border))] text-foreground hover:bg-[hsl(var(--background))] shrink-0"
                  >
                    Open {p.provider === 'dns_sinkhole' ? 'DNS' : 'Firewall'}
                  </button>
                </div>
              </div>
            ))}
            {!sxProposalsLoading && !sxProposalsError && sxProposals.length === 0 && <p className="text-xs text-[hsl(var(--muted-foreground))] italic">No draft proposals.</p>}
            {sxProposalsError && sxProposals.length === 0 && <p role="alert" className="text-xs text-red-400">Proposals unavailable. This is an error, not zero proposals.</p>}
          </div>
        </div>
      </div>

      <div className="card p-5 space-y-3" data-testid="sentinel-rule-proposals">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-xs font-bold text-[hsl(var(--muted-foreground))] uppercase tracking-widest">Custom rule proposals (broad-case validated)</h3>
            <p className="text-[10px] text-[hsl(var(--muted-foreground))]">Each proposal requires multiple hosts or days, at least two stable conditions and zero matches on benign controls. Approved rules are created inactive.</p>
          </div>
          {canManage && (
            <button
              type="button"
              data-testid="sentinel-rule-proposals-scan"
              disabled={scanRuleProposalsMut.isPending}
              onClick={() => scanRuleProposalsMut.mutate()}
              className="btn btn-ghost py-1 px-2 text-xs"
            >
              {scanRuleProposalsMut.isPending ? 'Scanning…' : 'Scan recent alerts'}
            </button>
          )}
        </div>
        {ruleNotice && <p role="status" className="text-[10px] text-amber-300">{ruleNotice}</p>}
        {ruleProposalsError && (
          <div role="alert" className="flex flex-wrap items-center gap-2 text-xs text-red-400">
            <span>Rule proposals unavailable.</span>
            <button type="button" onClick={() => refetchRuleProposals()} className="btn btn-ghost py-1 px-2 text-xs">Retry</button>
          </div>
        )}
        {ruleProposalsLoading && <p className="text-xs text-[hsl(var(--muted-foreground))] italic">Loading rule proposals…</p>}
        {ruleProposals.map((proposal) => (
          <div key={proposal.id} data-testid={`sentinel-rule-proposal-${proposal.id}`} className="rounded-lg border border-[hsl(var(--border))] bg-[hsl(var(--secondary))] p-2.5 space-y-1.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-bold text-foreground">{proposal.title}</span>
              <span className="text-[9px] font-bold px-1.5 py-0.5 rounded border bg-purple-500/10 text-purple-300 border-purple-500/30 uppercase">{proposal.status}</span>
            </div>
            <p className="text-[10px] text-[hsl(var(--muted-foreground))] font-mono break-words">
              {(proposal.conditions?.conditions || []).map(c => `${c.target_field} ${c.operator} ${c.pattern}`).join(' AND ')}
            </p>
            <p className="text-[10px] text-[hsl(var(--muted-foreground))]">
              {proposal.validation?.explanation || 'Validation summary unavailable.'}
            </p>
            {proposal.review?.rule_id && <p className="text-[10px] text-emerald-300">Created rule #{proposal.review.rule_id}</p>}
            {canManage && proposal.status === 'proposed' && (
              <button
                type="button"
                data-testid={`sentinel-rule-proposal-approve-${proposal.id}`}
                disabled={approveRuleProposalMut.isPending}
                onClick={() => approveRuleProposalMut.mutate(proposal.id)}
                className="btn btn-ghost py-1 px-2 text-xs"
              >
                Approve as inactive rule
              </button>
            )}
          </div>
        ))}
        {!ruleProposalsLoading && !ruleProposalsError && ruleProposals.length === 0 && (
          <p className="text-xs text-[hsl(var(--muted-foreground))] italic">No broad rule proposals yet. Run a scan or wait for the automatic SentinelX cycle.</p>
        )}
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-4 gap-6">
        {/* Search Panel */}
        <div className="xl:col-span-1 space-y-6">
          <div className="card p-5">
            <h3 className="text-xs font-bold text-[hsl(var(--muted-foreground))] uppercase tracking-widest mb-4">New Investigation</h3>
            <form onSubmit={handleScan} className="space-y-4">
              <div className="flex bg-[hsl(var(--secondary))] p-1 rounded-lg border border-[hsl(var(--border))]">
                <button
                  type="button"
                  onClick={() => setScanType('ip')}
                  className={`flex-1 py-1.5 text-xs font-bold rounded-md transition-all ${scanType === 'ip' ? 'bg-[hsl(var(--card))] text-foreground shadow' : 'text-[hsl(var(--muted-foreground))] hover:text-foreground'}`}
                >IP</button>
                <button
                  type="button"
                  onClick={() => setScanType('domain')}
                  className={`flex-1 py-1.5 text-xs font-bold rounded-md transition-all ${scanType === 'domain' ? 'bg-[hsl(var(--card))] text-foreground shadow' : 'text-[hsl(var(--muted-foreground))] hover:text-foreground'}`}
                >DOMAIN</button>
              </div>
              <div className="relative">
                <Search className="absolute left-3 top-1/2 -translate-y-1/2 text-[hsl(var(--muted-foreground))]" size={14}/>
                <input
                  data-testid="sentinel-target"
                  type="text"
                  aria-label="Indicator to investigate"
                  placeholder={scanType === 'ip' ? '8.8.8.8' : 'example.com'}
                  className="input pl-9"
                  value={target}
                  onChange={(e) => setTarget(e.target.value)}
                  required
                />
              </div>
              <button
                type="submit"
                disabled={scanMut.isPending}
                className="btn btn-primary w-full py-2.5 justify-center font-bold"
              >
                {scanMut.isPending ? (
                  <span className="flex items-center gap-2">
                    <svg className="animate-spin h-4 w-4" fill="none" viewBox="0 0 24 24">
                      <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
                      <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.4 0 0 5.4 0 12h4z" />
                    </svg>
                    Querying...
                  </span>
                ) : (
                  <span className="flex items-center gap-2"><Zap size={16}/> Start Scan</span>
                )}
              </button>
            </form>
          </div>

          <div className="card p-5">
            <h3 className="text-xs font-bold text-[hsl(var(--muted-foreground))] uppercase tracking-widest mb-1 flex items-center gap-2">
              <History size={14}/> Recent Queries
            </h3>
            <p className="text-[10px] text-[hsl(var(--muted-foreground))] mb-3">↑/↓ select a query · Enter loads it into the form</p>
            <div ref={historyRef} className="space-y-2" data-testid="sentinel-history">
              {historyLoading && <p className="text-xs text-[hsl(var(--muted-foreground))] italic">Loading recent queries…</p>}
              {historyError && (
                <div role="alert" className="flex flex-wrap items-center gap-2 text-xs text-red-400">
                  <span>Recent queries unavailable.</span>
                  <button type="button" onClick={() => refetchHistory()} className="btn btn-ghost py-1 px-2 text-xs">Retry</button>
                </div>
              )}
              {history.map((h: { query?: string; source?: string }, i: number) => (
                <button
                  type="button"
                  key={i}
                  {...historyItemProps(i)}
                  onClick={() => { setTarget(String(h.query ?? '')); setScanType(h.source === 'domain' ? 'domain' : 'ip') }}
                  className="w-full text-left flex items-center justify-between p-2 rounded-lg hover:bg-[hsl(var(--secondary))] transition-colors cursor-pointer border border-transparent hover:border-[hsl(var(--border))]"
                >
                  <span className="text-xs font-mono text-foreground truncate pr-2">{h.query}</span>
                  <span className="text-[9px] bg-[hsl(var(--background))] border border-[hsl(var(--border))] px-1.5 py-0.5 rounded text-[hsl(var(--muted-foreground))] uppercase font-bold shrink-0">{h.source}</span>
                </button>
              ))}
              {!historyLoading && !historyError && history.length === 0 && <p className="text-xs text-[hsl(var(--muted-foreground))] italic">No recent history.</p>}
            </div>
          </div>
        </div>

        {/* Results Panel */}
        <div className="xl:col-span-3">
          {!result && !scanMut.isPending ? (
            <div className="h-full min-h-[400px] border-2 border-dashed border-[hsl(var(--border))] rounded-xl flex flex-col items-center justify-center text-[hsl(var(--muted-foreground))] bg-[hsl(var(--secondary)/0.3)]">
              <Globe size={48} className="mb-4 opacity-20"/>
              {errorMsg ? (
                <div className="flex items-center gap-2 text-red-400 bg-red-500/10 px-4 py-2 rounded-lg border border-red-500/20"><AlertCircle size={16}/> {errorMsg}</div>
              ) : (
                <p>No active investigation. Enter an indicator to begin.</p>
              )}
            </div>
          ) : scanMut.isPending ? (
            <div className="h-full min-h-[400px] bg-[hsl(var(--secondary)/0.3)] border border-[hsl(var(--border))] rounded-xl flex flex-col items-center justify-center">
              <div className="relative">
                <div className="w-16 h-16 border-4 border-purple-500/20 border-t-purple-500 rounded-full animate-spin"/>
                <Globe className="absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 text-purple-400 animate-pulse" size={24}/>
              </div>
              <p className="mt-4 text-[hsl(var(--muted-foreground))] animate-pulse font-mono text-sm tracking-tighter">Querying Global OSINT Mesh...</p>
            </div>
          ) : (
            <div className="animate-fade-in space-y-6">
              {errorMsg && (
                <div role="alert" className="bg-red-500/10 border border-red-500/20 text-red-400 p-4 rounded-lg flex items-start gap-3">
                  <AlertCircle size={16} className="shrink-0 mt-0.5" />
                  <span className="text-sm font-medium">{errorMsg}</span>
                  {target.trim() && (
                    <button
                      type="button"
                      onClick={() => scanMut.mutate({ target: target.trim(), type: scanType })}
                      disabled={scanMut.isPending}
                      className="btn btn-ghost ml-auto py-1 px-2 text-xs"
                    >
                      Retry lookup
                    </button>
                  )}
                </div>
              )}
              
              <div className="card p-4" data-testid="osint-provider-status">
                <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                  <h4 className="text-xs font-bold text-[hsl(var(--muted-foreground))] uppercase tracking-widest">Provider status (returned by this lookup)</h4>
                  <div className="flex flex-wrap items-center gap-2">
                    {resultCached !== null && (
                      <span data-testid="osint-cache-state" className="text-[10px] font-bold uppercase px-2 py-0.5 rounded border border-[hsl(var(--border))] text-foreground">
                        {resultCached ? 'Cached response' : 'Fresh lookup'}
                      </span>
                    )}
                    {result?.fetched_at && (
                      <span className="text-[10px] font-mono text-muted-foreground">fetched: {formatTimestampFull(result.fetched_at)}</span>
                    )}
                  </div>
                </div>
                {providerStatusEntries.length ? (
                  <div className="flex flex-wrap gap-2">
                    {providerStatusEntries.map(([name, status]) => {
                      const statusText = String(status)
                      const ok = statusText.toLowerCase() === 'ok'
                      return (
                        <span
                          key={name}
                          data-testid={`osint-provider-${name}`}
                          className={`text-[10px] font-mono px-2 py-1 rounded border ${ok ? 'badge-ok' : 'severity-badge-medium'}`}
                        >
                          {name}: {statusText}
                        </span>
                      )
                    })}
                  </div>
                ) : (
                  <p className="text-xs text-muted-foreground">Provider status not returned by API — unknown.</p>
                )}
                {providerStatusDegraded && (
                  <p role="status" className="mt-2 text-[11px] text-amber-300">
                    One or more providers did not return data. Missing/unavailable provider data is not a clean verdict.
                  </p>
                )}
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                {/* AbuseIPDB Card */}
                <div className="card p-6">
                  <div className="flex justify-between items-center mb-6">
                    <h4 className="font-bold text-orange-400 flex items-center gap-2 uppercase text-xs tracking-widest">
                      <ShieldAlert size={16}/> AbuseIPDB Reputation
                    </h4>
                    <span className="text-[10px] uppercase font-bold text-[hsl(var(--muted-foreground))] bg-[hsl(var(--secondary))] px-2 py-1 rounded">
                      {osintAbuse && !abuseFailure ? `Conf: ${osintAbuse.abuseConfidenceScore ?? 'Not reported'}${osintAbuse.abuseConfidenceScore !== undefined ? '%' : ''}` : abuseFailure ? `Unavailable (${abuseFailure})` : 'Not queried'}
                    </span>
                  </div>
                  {!osintAbuse || abuseFailure ? (
                    <p data-testid="osint-abuseipdb-unavailable" className="text-xs text-amber-300 bg-amber-500/5 border border-amber-500/20 rounded-lg p-4">
                      {abuseFailure ? `No data — provider unavailable (${abuseFailure}). This is not a clean verdict.` : 'No data — provider returned no usable data. This is not a clean verdict.'}
                    </p>
                  ) : (
                    <>
                      <div className="text-center py-6">
                        <div className="text-6xl font-black text-foreground mb-2">
                          {osintAbuse.abuseConfidenceScore ?? 'Not reported'}<span className="text-2xl text-[hsl(var(--muted-foreground))]">{osintAbuse.abuseConfidenceScore !== undefined ? '%' : ''}</span>
                        </div>
                        <p className="text-[10px] text-[hsl(var(--muted-foreground))] uppercase font-bold tracking-[0.2em]">Malicious Confidence Score</p>
                      </div>
                      <div className="grid grid-cols-2 gap-4 mt-6 pt-4 border-t border-[hsl(var(--border))]">
                        <div className="bg-[hsl(var(--secondary))] p-3 rounded-lg border border-[hsl(var(--border))]">
                          <div className="text-[9px] font-bold text-[hsl(var(--muted-foreground))] uppercase mb-1">Country</div>
                          <div className="text-sm font-bold text-foreground flex items-center gap-1.5"><MapPin size={12}/> {osintShodan?.country || 'N/A'}</div>
                        </div>
                        <div className="bg-[hsl(var(--secondary))] p-3 rounded-lg border border-[hsl(var(--border))]">
                          <div className="text-[9px] font-bold text-[hsl(var(--muted-foreground))] uppercase mb-1">Total Reports</div>
                          <div className="text-sm font-bold text-foreground">{osintAbuse.totalReports ?? 'Not reported'}</div>
                        </div>
                      </div>
                    </>
                  )}
                </div>

                {/* Shodan Card */}
                <div className="card p-6">
                  <div className="flex justify-between items-center mb-6">
                    <h4 className="font-bold text-cyan-400 flex items-center gap-2 uppercase text-xs tracking-widest">
                      <Globe size={16}/> Shodan Intelligence
                    </h4>
                    <span className="text-[10px] uppercase font-bold text-[hsl(var(--muted-foreground))] bg-[hsl(var(--secondary))] px-2 py-1 rounded">
                      {osintShodan && !shodanFailure ? 'Indexed via API' : shodanFailure ? `Unavailable (${shodanFailure})` : 'Not queried'}
                    </span>
                  </div>
                  {!osintShodan || shodanFailure ? (
                    <p data-testid="osint-shodan-unavailable" className="text-xs text-amber-300 bg-amber-500/5 border border-amber-500/20 rounded-lg p-4">
                      {shodanFailure ? `No data — provider unavailable (${shodanFailure}). Not a clean verdict.` : 'No data — provider returned no usable data. Not a clean verdict.'}
                    </p>
                  ) : (
                    <div className="space-y-4">
                      <div className="flex justify-between items-center bg-[hsl(var(--secondary))] p-3 rounded-lg border border-[hsl(var(--border))]">
                        <span className="text-[10px] font-bold text-[hsl(var(--muted-foreground))] uppercase">ISP / Org</span>
                        <span className="text-sm font-bold text-foreground">{osintShodan.isp || 'Not reported'}</span>
                      </div>
                      <div className="flex justify-between items-center bg-[hsl(var(--secondary))] p-3 rounded-lg border border-[hsl(var(--border))]">
                        <span className="text-[10px] font-bold text-[hsl(var(--muted-foreground))] uppercase">OS</span>
                        <span className="text-sm font-bold text-foreground">{osintShodan.os || 'Not reported'}</span>
                      </div>
                      <div className="flex justify-between items-center bg-[hsl(var(--secondary))] p-3 rounded-lg border border-[hsl(var(--border))]">
                        <span className="text-[10px] font-bold text-[hsl(var(--muted-foreground))] uppercase shrink-0">Open Ports</span>
                        <div className="flex gap-1 flex-wrap justify-end pl-4">
                          {(osintShodan.ports || []).map((p: string | number) => (
                            <span key={p} className="px-2 py-0.5 bg-cyan-500/10 text-cyan-400 rounded text-[10px] font-mono font-bold border border-cyan-500/20">{p}</span>
                          ))}
                          {!(osintShodan.ports?.length) && <span className="text-xs text-[hsl(var(--muted-foreground))] italic">No ports reported</span>}
                        </div>
                      </div>
                    </div>
                  )}
                </div>

                {/* VirusTotal Card */}
                <div className="md:col-span-2 card p-6">
                  <div className="flex justify-between items-center mb-6">
                    <h4 className="font-bold text-emerald-400 flex items-center gap-2 uppercase text-xs tracking-widest">
                      <svg className="w-4 h-4" viewBox="0 0 24 24" fill="currentColor"><path d="M12 2L2 7l10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5"/></svg> VirusTotal Analysis
                    </h4>
                    <span className={`text-[10px] font-bold uppercase tracking-wider px-2 py-1 rounded ${osintVirusTotal?.malicious ? 'bg-red-500/10 text-red-400 border border-red-500/20' : 'bg-[hsl(var(--secondary))] text-[hsl(var(--muted-foreground))]'}`}>
                      {osintVirusTotal && !vtFailure ? 'Scanned' : vtFailure ? `Unavailable (${vtFailure})` : 'Not queried'}
                    </span>
                  </div>
                  {!osintVirusTotal || vtFailure ? (
                    <p data-testid="osint-virustotal-unavailable" className="text-xs text-amber-300 bg-amber-500/5 border border-amber-500/20 rounded-lg p-4">
                      {vtFailure ? `No data — provider unavailable (${vtFailure}). This is not a clean verdict.` : 'No data — provider returned no usable data. This is not a clean verdict.'}
                    </p>
                  ) : (
                    <>
                      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                        <div className="text-center p-4 rounded-xl bg-red-500/5 border border-red-500/20">
                          <div className="text-3xl font-black text-red-400 mb-1">{osintVirusTotal.malicious ?? 'n/a'}</div>
                          <div className="text-[10px] font-bold text-red-400/80 uppercase tracking-widest">Malicious</div>
                        </div>
                        <div className="text-center p-4 rounded-xl bg-orange-500/5 border border-orange-500/20">
                          <div className="text-3xl font-black text-orange-400 mb-1">{osintVirusTotal.suspicious ?? 'n/a'}</div>
                          <div className="text-[10px] font-bold text-orange-400/80 uppercase tracking-widest">Suspicious</div>
                        </div>
                        <div className="text-center p-4 rounded-xl bg-emerald-500/5 border border-emerald-500/20">
                          <div className="text-3xl font-black text-emerald-400 mb-1">{osintVirusTotal.harmless ?? 'n/a'}</div>
                          <div className="text-[10px] font-bold text-emerald-400/80 uppercase tracking-widest">Harmless</div>
                        </div>
                        <div className="text-center p-4 rounded-xl bg-[hsl(var(--secondary))] border border-[hsl(var(--border))]">
                          <div className="text-3xl font-black text-foreground mb-1">{osintVirusTotal.undetected ?? 'n/a'}</div>
                          <div className="text-[10px] font-bold text-[hsl(var(--muted-foreground))] uppercase tracking-widest">Undetected</div>
                        </div>
                      </div>
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mt-4 pt-4 border-t border-[hsl(var(--border))]">
                        {osintVirusTotal.reputation !== undefined && (
                          <div className="flex justify-between items-center bg-[hsl(var(--secondary))] p-3 rounded-lg border border-[hsl(var(--border))]">
                            <span className="text-[10px] font-bold text-[hsl(var(--muted-foreground))] uppercase">Reputation</span>
                            <span className={`text-sm font-bold ${osintVirusTotal.reputation >= 0 ? 'text-emerald-400' : 'text-red-400'}`}>
                              {osintVirusTotal.reputation}
                            </span>
                          </div>
                        )}
                        {osintVirusTotal.as_owner && (
                          <div className="flex justify-between items-center bg-[hsl(var(--secondary))] p-3 rounded-lg border border-[hsl(var(--border))]">
                            <span className="text-[10px] font-bold text-[hsl(var(--muted-foreground))] uppercase">AS Owner</span>
                            <span className="text-sm font-bold text-foreground truncate ml-4" title={osintVirusTotal.as_owner}>{osintVirusTotal.as_owner}</span>
                          </div>
                        )}
                      </div>
                    </>
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
