import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock3,
  Loader2,
  Play,
  Plus,
  RefreshCw,
  ShieldCheck,
  Sparkles,
} from 'lucide-react'
import {
  socAPI,
  type SocCorrelationEvaluation,
  type SocDetectionProposal,
  type SocHuntingCase,
  type SocHuntRunNowResponse,
} from '@/services/api'
import { cn, severityBadge } from '@/lib/utils'
import { apiErrorMessage } from '@/lib/apiError'
import { formatTimestampFull } from '@/lib/alertQuality'
import { useRovingList } from '@/hooks/useRovingList'
import { EmptyState, ErrorState, LoadingState } from '@/components/common/PageState'
import { PermissionGate } from '@/components/common/PermissionGate'

const TABS = [
  { id: 'correlation', label: 'Correlation' },
  { id: 'hunts', label: 'Scheduled Hunts' },
  { id: 'proposals', label: 'Detection Proposals' },
] as const
type TabId = (typeof TABS)[number]['id']

function fmtTime(value?: string | null) {
  return value ? formatTimestampFull(value) : '—'
}

function shortHash(value?: string | null) {
  if (!value) return '—'
  return value.length > 16 ? `${value.slice(0, 16)}…` : value
}

function fmtInterval(seconds?: number | null) {
  if (seconds === null || seconds === undefined) return '—'
  if (seconds < 60) return `${seconds}s`
  if (seconds < 3600) return `${Math.round(seconds / 60)}m`
  if (seconds < 86400) return `${Math.round(seconds / 3600)}h`
  return `${Math.round(seconds / 86400)}d`
}

function proposalTone(status: string) {
  if (status === 'approved') return 'badge-ok'
  if (status === 'reviewed') return 'badge-info'
  return 'severity-badge-low'
}

const PROPOSAL_FALLBACK_NEXT: Record<string, string[]> = {
  draft: ['reviewed'],
  reviewed: ['approved'],
  approved: ['inactive'],
  inactive: [],
}

function btnText(value: unknown) {
  if (value === null || value === undefined || value === '') return '—'
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') return String(value)
  try {
    return JSON.stringify(value)
  } catch {
    return 'unavailable'
  }
}

// ─── Correlation rules & matches (API 0036) ─────────────────────────────────

function CorrelationPanel() {
  const qc = useQueryClient()
  const [evalResult, setEvalResult] = useState<SocCorrelationEvaluation | null>(null)
  const [evalError, setEvalError] = useState<string | null>(null)
  const [ruleError, setRuleError] = useState<string | null>(null)
  const [selectedRuleId, setSelectedRuleId] = useState<number | null>(null)

  const rulesQuery = useQuery({
    queryKey: ['soc-correlation-rules'],
    queryFn: () => socAPI.correlationRules().then(r => r.data),
  })
  const matchesQuery = useQuery({
    queryKey: ['soc-correlation-matches'],
    queryFn: () => socAPI.correlationMatches({ limit: 50 }).then(r => r.data),
  })
  const rules = rulesQuery.data?.items ?? []
  const matches = matchesQuery.data?.items ?? []
  const ruleNames = new Map<number, string>()
  for (const rule of rules) ruleNames.set(rule.id, `${rule.name} v${rule.version}`)
  const selectedRule = rules.find(rule => rule.id === selectedRuleId) ?? null

  const evaluate = useMutation({
    mutationFn: (dryRun: boolean) =>
      socAPI.evaluateCorrelation({ dry_run: dryRun, limit_rules: 100, max_events: 5000 }).then(r => r.data),
    onSuccess: (result) => {
      setEvalResult(result)
      setEvalError(null)
      if (!result.dry_run) qc.invalidateQueries({ queryKey: ['soc-correlation-matches'] })
    },
    onError: (error: unknown) => setEvalError(apiErrorMessage(error)),
  })

  const patchRule = useMutation({
    mutationFn: ({ ruleId, enabled }: { ruleId: number; enabled: boolean }) =>
      socAPI.patchCorrelationRule(ruleId, { enabled }).then(r => r.data),
    onSuccess: () => {
      setRuleError(null)
      qc.invalidateQueries({ queryKey: ['soc-correlation-rules'] })
    },
    onError: (error: unknown) => setRuleError(apiErrorMessage(error)),
  })

  const { containerRef: rulesRef, getItemProps: ruleItemProps } = useRovingList<HTMLTableSectionElement>({
    count: rules.length,
    onActivate: (index) => {
      const rule = rules[index]
      if (rule) setSelectedRuleId(current => current === rule.id ? null : rule.id)
    },
    onEscape: () => setSelectedRuleId(null),
  })

  return (
    <div className="space-y-4" data-testid="soc-panel-correlation">
      <div className="card p-4 space-y-3" data-testid="correlation-evaluate-panel">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="font-semibold text-foreground flex items-center gap-2">
              <Activity size={16} className="text-cyan-400" /> Correlation rules &amp; matches
            </h2>
            <p className="mt-1 text-xs text-[hsl(var(--muted-foreground))]">
              Rule definitions are immutable per version; only enabled versions are evaluated.
              Dry-run previews matches without writing alerts or match rows.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <PermissionGate perms={['triage']} mode="disable">
              <button
                type="button"
                className="btn btn-outline py-1.5 px-3 text-xs"
                onClick={() => evaluate.mutate(true)}
                disabled={evaluate.isPending}
                data-testid="correlation-dry-run"
              >
                {evaluate.isPending ? <Loader2 size={14} className="animate-spin" /> : <Sparkles size={14} />}
                Dry-run evaluation
              </button>
              <button
                type="button"
                className="btn btn-primary py-1.5 px-3 text-xs"
                onClick={() => evaluate.mutate(false)}
                disabled={evaluate.isPending}
                data-testid="correlation-run"
              >
                {evaluate.isPending ? <Loader2 size={14} className="animate-spin" /> : <Play size={14} />}
                Run and record
              </button>
            </PermissionGate>
          </div>
        </div>
        <p className="text-[11px] text-[hsl(var(--muted-foreground))]">
          Run and record writes emitted alerts and match rows only. It does not run playbooks, suppressions or any response action.
        </p>
        {evalError && (
          <div role="alert" data-testid="correlation-eval-error" className="rounded-md border border-red-500/30 bg-red-500/5 px-3 py-2 text-xs text-red-400">
            {evalError}
          </div>
        )}
        {evalResult && (
          <div data-testid="correlation-eval-result" className="rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--background))] p-3 text-xs space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className={cn('badge', evalResult.dry_run ? 'badge-info' : 'badge-ok')}>
                {evalResult.dry_run ? 'dry-run · preview only' : 'recorded'}
              </span>
              <span>rules scanned: <strong className="text-foreground">{evalResult.rules_scanned}</strong></span>
              <span>rules skipped: <strong className="text-foreground">{evalResult.rules_skipped}</strong></span>
              <span>events scanned: <strong className="text-foreground">{evalResult.events_scanned}</strong></span>
              <span>matches: <strong className="text-foreground">{evalResult.match_count}</strong></span>
              <span>alerts emitted: <strong className="text-foreground">{evalResult.emitted_alert_count}</strong></span>
              {evalResult.events_truncated && (
                <span className="badge severity-badge-medium">event scan truncated at limit</span>
              )}
            </div>
            {evalResult.note && <p className="text-[11px] text-[hsl(var(--muted-foreground))]">{evalResult.note}</p>}
            {evalResult.matches.length > 0 && (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-[11px]" aria-label="Evaluation match preview">
                  <thead>
                    <tr className="border-b border-[hsl(var(--border))] text-[10px] uppercase tracking-wider text-muted-foreground">
                      <th className="p-2 font-medium">Rule</th>
                      <th className="p-2 font-medium">Entity</th>
                      <th className="p-2 font-medium">Alert</th>
                      <th className="p-2 font-medium">Emitted</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[hsl(var(--border))]">
                    {evalResult.matches.slice(0, 20).map((match, index) => (
                      <tr key={`${btnText(match.id)}-${index}`}>
                        <td className="p-2 font-mono">#{btnText(match.rule_id)} v{btnText(match.rule_version)}</td>
                        <td className="p-2">{btnText(match.entity_type)}: {btnText(match.entity_value)}</td>
                        <td className="p-2 font-mono">{match.alert_id ? `#${match.alert_id}` : '—'}</td>
                        <td className="p-2">{btnText(match.emitted ?? (evalResult.dry_run ? 'preview' : 'no'))}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </div>

      <div className="card p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-foreground">Correlation rules ({rules.length})</h3>
          <button
            type="button"
            className="btn btn-ghost py-1 px-2 text-xs"
            onClick={() => rulesQuery.refetch()}
            aria-label="Refresh correlation rules"
          >
            <RefreshCw size={12} className={rulesQuery.isFetching ? 'animate-spin' : undefined} /> Refresh
          </button>
        </div>
        {ruleError && <div role="alert" className="text-xs text-red-400">{ruleError}</div>}
        {rulesQuery.isLoading ? (
          <LoadingState label="Loading correlation rules…" />
        ) : rulesQuery.isError ? (
          <ErrorState
            message={`Correlation rules unavailable: ${apiErrorMessage(rulesQuery.error)}`}
            onRetry={() => rulesQuery.refetch()}
          />
        ) : rules.length === 0 ? (
          <EmptyState
            title="No correlation rules"
            hint="No correlation rule definitions are published on this Brain. Nothing is evaluated until a rule is created and enabled."
            testId="correlation-rules-empty"
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs" aria-label="Correlation rules">
              <thead>
                <tr className="border-b border-[hsl(var(--border))] text-[10px] uppercase tracking-wider text-muted-foreground">
                  <th className="p-3 font-medium">Rule</th>
                  <th className="p-3 font-medium">Severity</th>
                  <th className="p-3 font-medium">Entity / window</th>
                  <th className="p-3 font-medium">MITRE</th>
                  <th className="p-3 font-medium">State</th>
                  <th className="p-3 font-medium">Action</th>
                </tr>
              </thead>
              <tbody ref={rulesRef} className="divide-y divide-[hsl(var(--border))]">
                {rules.map((rule, index) => (
                  <tr
                    key={rule.id}
                    {...ruleItemProps(index)}
                    aria-selected={selectedRuleId === rule.id}
                    onClick={() => setSelectedRuleId(current => current === rule.id ? null : rule.id)}
                    className={cn(
                      'cursor-pointer align-top hover:bg-[hsl(var(--secondary)/50)] transition-colors',
                      selectedRuleId === rule.id && 'bg-[hsl(var(--primary)/0.08)]',
                    )}
                  >
                    <td className="p-3">
                      <div className="font-medium text-foreground">{rule.name}</div>
                      <div className="text-[10px] font-mono text-muted-foreground">#{rule.id} · v{rule.version} · {rule.stages?.length ?? 0} stage(s)</div>
                    </td>
                    <td className="p-3">
                      <span className={cn('badge', severityBadge(rule.severity || 'medium'))}>{rule.severity || 'MEDIUM'}</span>
                    </td>
                    <td className="p-3 font-mono text-[11px]">
                      {rule.entity_type} · {fmtInterval(rule.window_seconds)}
                    </td>
                    <td className="p-3 font-mono text-[11px]">{rule.mitre_technique_id || '—'}</td>
                    <td className="p-3">
                      <span className={cn('badge', rule.enabled ? 'badge-ok' : 'severity-badge-low')}>
                        {rule.enabled ? 'enabled' : 'disabled'}
                      </span>
                    </td>
                    <td className="p-3">
                      <PermissionGate perms={['triage']} mode="disable">
                        <button
                          type="button"
                          className={cn('btn py-1 px-2 text-[11px]', rule.enabled ? 'btn-outline' : 'btn-primary')}
                          onClick={(event) => {
                            event.stopPropagation()
                            patchRule.mutate({ ruleId: rule.id, enabled: !rule.enabled })
                          }}
                          disabled={patchRule.isPending}
                          aria-label={`${rule.enabled ? 'Disable' : 'Enable'} correlation rule ${rule.name} version ${rule.version}`}
                        >
                          {patchRule.isPending ? <Loader2 size={12} className="animate-spin" /> : rule.enabled ? 'Disable' : 'Enable'}
                        </button>
                      </PermissionGate>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {selectedRule && (
          <div data-testid="correlation-rule-detail" className="rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--background))] p-3 text-xs space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold text-foreground">{selectedRule.name} v{selectedRule.version}</span>
              <span className="badge severity-badge-low font-mono" title="Rule definitions are immutable per version">
                immutable definition
              </span>
            </div>
            <p className="text-[hsl(var(--muted-foreground))]">{selectedRule.description || 'No description provided by the API.'}</p>
            <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-[hsl(var(--muted-foreground))]">
              <span>entity: <span className="font-mono text-foreground">{selectedRule.entity_type}</span></span>
              <span>window: <span className="font-mono text-foreground">{selectedRule.window_seconds}s</span></span>
              <span>MITRE: <span className="font-mono text-foreground">{selectedRule.mitre_technique_id || '—'}</span></span>
              <span>updated: <span className="font-mono text-foreground">{fmtTime(selectedRule.updated_at)}</span></span>
            </div>
            <div>
              <p className="text-[10px] uppercase tracking-wider text-muted-foreground mb-1">Stages</p>
              <pre className="max-h-48 overflow-auto rounded bg-[hsl(var(--secondary))] p-2 font-mono text-[10px] text-foreground">
                {JSON.stringify(selectedRule.stages ?? [], null, 2)}
              </pre>
            </div>
          </div>
        )}
      </div>

      <div className="card p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-foreground">Correlation matches ({matches.length})</h3>
          <button
            type="button"
            className="btn btn-ghost py-1 px-2 text-xs"
            onClick={() => matchesQuery.refetch()}
            aria-label="Refresh correlation matches"
          >
            <RefreshCw size={12} className={matchesQuery.isFetching ? 'animate-spin' : undefined} /> Refresh
          </button>
        </div>
        {matchesQuery.isLoading ? (
          <LoadingState label="Loading correlation matches…" />
        ) : matchesQuery.isError ? (
          <ErrorState
            message={`Correlation matches unavailable: ${apiErrorMessage(matchesQuery.error)}`}
            onRetry={() => matchesQuery.refetch()}
          />
        ) : matches.length === 0 ? (
          <p className="text-xs text-[hsl(var(--muted-foreground))]" data-testid="correlation-matches-empty">
            No correlation matches recorded. Matches are written only by a live evaluation; dry-run does not persist rows.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs" aria-label="Correlation matches">
              <thead>
                <tr className="border-b border-[hsl(var(--border))] text-[10px] uppercase tracking-wider text-muted-foreground">
                  <th className="p-3 font-medium">Matched at</th>
                  <th className="p-3 font-medium">Rule</th>
                  <th className="p-3 font-medium">Entity</th>
                  <th className="p-3 font-medium">Alert</th>
                  <th className="p-3 font-medium">Dedupe key</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[hsl(var(--border))]">
                {matches.map(match => (
                  <tr key={match.id} className="align-top">
                    <td className="p-3 font-mono text-[11px] text-[hsl(var(--muted-foreground))]">{fmtTime(match.matched_at)}</td>
                    <td className="p-3">
                      <div className="text-foreground">{ruleNames.get(match.rule_id ?? -1) ?? `#${match.rule_id ?? '?'}`}</div>
                      <div className="text-[10px] font-mono text-muted-foreground">match #{match.id} · v{btnText(match.rule_version)}</div>
                    </td>
                    <td className="p-3 font-mono text-[11px]">{match.entity_type || '—'}: {match.entity_value || '—'}</td>
                    <td className="p-3 font-mono text-[11px]">{match.alert_id ? `#${match.alert_id}` : 'not linked'}</td>
                    <td className="p-3 font-mono text-[10px] text-muted-foreground break-all">{match.dedupe_key || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  )
}

// ─── Scheduled hunts (API 0038) ─────────────────────────────────────────────

function HuntsPanel({ caseId }: { caseId: number }) {
  const qc = useQueryClient()
  const [selectedScheduleId, setSelectedScheduleId] = useState<number | null>(null)
  const [runResult, setRunResult] = useState<SocHuntRunNowResponse | null>(null)
  const [runDueResult, setRunDueResult] = useState<any>(null)
  const [actionError, setActionError] = useState<string | null>(null)
  const [queryFormOpen, setQueryFormOpen] = useState(false)
  const [queryForm, setQueryForm] = useState({
    name: '',
    kind: 'search',
    paramsText: '{"text":"","hours":24,"limit":50}',
    isShared: true,
  })
  const [queryFormError, setQueryFormError] = useState<string | null>(null)
  const [scheduleForm, setScheduleForm] = useState({
    savedQueryId: '',
    name: '',
    interval: '3600',
    enabled: false,
  })
  const [scheduleFormError, setScheduleFormError] = useState<string | null>(null)

  const schedulesQuery = useQuery({
    queryKey: ['soc-hunt-schedules', caseId],
    queryFn: () => socAPI.huntSchedules(caseId).then(r => r.data),
  })
  const savedQueriesQuery = useQuery({
    queryKey: ['soc-saved-queries'],
    queryFn: () => socAPI.savedQueries({ include_shared: true }).then(r => r.data),
  })
  const schedules = schedulesQuery.data?.items ?? []
  const savedQueries = savedQueriesQuery.data?.items ?? []
  const activeSchedule = schedules.find(schedule => schedule.id === selectedScheduleId) ?? null
  const effectiveSavedQueryId = scheduleForm.savedQueryId || (savedQueries[0] ? String(savedQueries[0].id) : '')

  const runsQuery = useQuery({
    queryKey: ['soc-hunt-schedule-runs', activeSchedule?.id],
    queryFn: () => socAPI.huntScheduleRuns(activeSchedule!.id, { limit: 25 }).then(r => r.data),
    enabled: activeSchedule !== null,
  })

  const createSavedQuery = useMutation({
    mutationFn: () => {
      let params: unknown
      try {
        params = JSON.parse(queryForm.paramsText)
      } catch {
        throw new Error('Params must be valid JSON.')
      }
      if (!params || typeof params !== 'object' || Array.isArray(params)) {
        throw new Error('Params must be a JSON object.')
      }
      return socAPI.createSavedQuery({
        name: queryForm.name.trim(),
        kind: queryForm.kind,
        params: params as Record<string, unknown>,
        is_shared: queryForm.isShared,
      }).then(r => r.data)
    },
    onSuccess: () => {
      setQueryFormError(null)
      setQueryForm({ name: '', kind: 'search', paramsText: '{"text":"","hours":24,"limit":50}', isShared: true })
      setQueryFormOpen(false)
      qc.invalidateQueries({ queryKey: ['soc-saved-queries'] })
    },
    onError: (error: unknown) => setQueryFormError(apiErrorMessage(error)),
  })

  const createSchedule = useMutation({
    mutationFn: () => {
      const interval = Number(scheduleForm.interval)
      if (!Number.isInteger(interval) || interval < 60 || interval > 604800) {
        throw new Error('Interval must be an integer between 60 and 604800 seconds.')
      }
      if (!effectiveSavedQueryId) throw new Error('Select a saved query first.')
      return socAPI.createHuntSchedule(caseId, {
        saved_query_id: Number(effectiveSavedQueryId),
        name: scheduleForm.name.trim() || undefined,
        interval_seconds: interval,
        enabled: scheduleForm.enabled,
      }).then(r => r.data)
    },
    onSuccess: (created) => {
      setScheduleFormError(null)
      setScheduleForm(form => ({ ...form, name: '', enabled: false }))
      setSelectedScheduleId(created.id)
      setRunResult(null)
      qc.invalidateQueries({ queryKey: ['soc-hunt-schedules', caseId] })
    },
    onError: (error: unknown) => setScheduleFormError(apiErrorMessage(error)),
  })

  const patchSchedule = useMutation({
    mutationFn: ({ scheduleId, enabled }: { scheduleId: number; enabled: boolean }) =>
      socAPI.patchHuntSchedule(scheduleId, { enabled }).then(r => r.data),
    onSuccess: () => {
      setActionError(null)
      qc.invalidateQueries({ queryKey: ['soc-hunt-schedules', caseId] })
    },
    onError: (error: unknown) => setActionError(apiErrorMessage(error)),
  })

  const runNow = useMutation({
    mutationFn: (scheduleId: number) => socAPI.runHuntSchedule(scheduleId).then(r => r.data),
    onSuccess: (result) => {
      setRunResult(result)
      setActionError(null)
      setSelectedScheduleId(result.schedule.id)
      qc.invalidateQueries({ queryKey: ['soc-hunt-schedules', caseId] })
      qc.invalidateQueries({ queryKey: ['soc-hunt-schedule-runs', result.schedule.id] })
      qc.invalidateQueries({ queryKey: ['soc-hunting-cases'] })
    },
    onError: (error: unknown) => setActionError(apiErrorMessage(error)),
  })

  const runDue = useMutation({
    mutationFn: () => socAPI.runDueHuntSchedules({ limit: 20 }).then(r => r.data),
    onSuccess: (result: any) => {
      setRunDueResult(result)
      setActionError(null)
      qc.invalidateQueries({ queryKey: ['soc-hunt-schedules', caseId] })
      qc.invalidateQueries({ queryKey: ['soc-hunt-schedule-runs'] })
      qc.invalidateQueries({ queryKey: ['soc-hunting-cases'] })
    },
    onError: (error: unknown) => setActionError(apiErrorMessage(error)),
  })

  const { containerRef: schedulesRef, getItemProps: scheduleItemProps } = useRovingList<HTMLTableSectionElement>({
    count: schedules.length,
    onActivate: (index) => {
      const schedule = schedules[index]
      if (schedule) setSelectedScheduleId(current => current === schedule.id ? null : schedule.id)
    },
    onEscape: () => setSelectedScheduleId(null),
  })

  const showQueryForm = queryFormOpen || (!savedQueriesQuery.isLoading && !savedQueriesQuery.isError && savedQueries.length === 0)

  return (
    <div className="space-y-4" data-testid="soc-panel-hunts">
      <div className="card p-4 space-y-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="font-semibold text-foreground flex items-center gap-2">
              <Clock3 size={16} className="text-cyan-400" /> Scheduled hunts
            </h2>
            <p className="mt-1 text-xs text-[hsl(var(--muted-foreground))]">
              Schedules are opt-in. Each run reuses the bounded hunting query executor and records a comparable run.
              Change detection writes draft case notes only; no alert is created, nothing is suppressed and no response action runs.
            </p>
          </div>
          <PermissionGate perms={['triage']} mode="disable">
            <button
              type="button"
              className="btn btn-outline py-1.5 px-3 text-xs"
              onClick={() => runDue.mutate()}
              disabled={runDue.isPending}
              data-testid="hunt-run-due"
            >
              {runDue.isPending ? <Loader2 size={14} className="animate-spin" /> : <Play size={14} />}
              Run due schedules
            </button>
          </PermissionGate>
        </div>
        {actionError && (
          <div role="alert" data-testid="hunt-action-error" className="rounded-md border border-red-500/30 bg-red-500/5 px-3 py-2 text-xs text-red-400">
            {actionError}
          </div>
        )}
        {runDueResult && (
          <div data-testid="hunt-run-due-result" className="rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--background))] p-3 text-xs space-y-2">
            <div className="flex flex-wrap gap-2 items-center">
              <span className="badge badge-info">run-due summary</span>
              <span>due: <strong className="text-foreground">{runDueResult.due ?? 0}</strong></span>
              <span>ran: <strong className="text-foreground">{runDueResult.ran ?? 0}</strong></span>
              <span>changed: <strong className="text-foreground">{runDueResult.changed ?? 0}</strong></span>
              <span>errors: <strong className="text-foreground">{runDueResult.error_count ?? 0}</strong></span>
              {runDueResult.generated_at && <span className="ml-auto font-mono text-[10px] text-muted-foreground">{fmtTime(runDueResult.generated_at)}</span>}
            </div>
            {runDueResult.note && <p className="text-[11px] text-[hsl(var(--muted-foreground))]">{runDueResult.note}</p>}
            {Array.isArray(runDueResult.results) && runDueResult.results.length > 0 && (
              <ul className="space-y-1 text-[11px]">
                {runDueResult.results.map((item: any, index: number) => (
                  <li key={`${item?.schedule_id ?? 'schedule'}-${index}`} className="flex flex-wrap gap-x-3 gap-y-1">
                    <span className="font-mono">schedule #{item?.schedule_id ?? '?'}</span>
                    <span>outcome: <span className="font-mono">{item?.schedule_run?.outcome ?? 'unknown'}</span></span>
                    <span>change detected: <span className="font-mono">{String(Boolean(item?.schedule_run?.change_detected))}</span></span>
                    {item?.schedule_run?.evidence_id ? <span>note evidence #{item.schedule_run.evidence_id}</span> : null}
                    {item?.schedule_run?.error ? <span className="text-red-400">{item.schedule_run.error}</span> : null}
                  </li>
                ))}
              </ul>
            )}
            <div className="flex gap-2">
              <button type="button" className="btn btn-ghost py-1 px-2 text-[11px]" onClick={() => setRunDueResult(null)}>Dismiss</button>
            </div>
          </div>
        )}
      </div>

      <div className="card p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-foreground">Saved queries ({savedQueries.length})</h3>
          <button
            type="button"
            className="btn btn-ghost py-1 px-2 text-xs"
            onClick={() => setQueryFormOpen(open => !open)}
          >
            <Plus size={12} /> {showQueryForm && !savedQueries.length ? 'Create saved query' : (queryFormOpen ? 'Cancel' : 'New saved query')}
          </button>
        </div>
        {savedQueriesQuery.isLoading ? (
          <LoadingState label="Loading saved queries…" />
        ) : savedQueriesQuery.isError ? (
          <ErrorState
            message={`Saved queries unavailable: ${apiErrorMessage(savedQueriesQuery.error)}`}
            onRetry={() => savedQueriesQuery.refetch()}
          />
        ) : savedQueries.length === 0 && !showQueryForm ? (
          <p className="text-xs text-[hsl(var(--muted-foreground))]">No saved queries available for this account.</p>
        ) : savedQueries.length > 0 ? (
          <div className="flex flex-wrap gap-2">
            {savedQueries.map(query => (
              <span key={query.id} className="badge severity-badge-low font-mono flex items-center gap-1">
                #{query.id} {query.name} · {query.kind} · {query.is_shared ? 'shared' : 'private'}
              </span>
            ))}
          </div>
        ) : null}
        {showQueryForm && (
          <div className="rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--background))] p-3 space-y-2" data-testid="saved-query-form">
            <div className="grid sm:grid-cols-2 gap-2">
              <input
                className="input"
                placeholder="Saved query name"
                aria-label="Saved query name"
                value={queryForm.name}
                onChange={event => setQueryForm(form => ({ ...form, name: event.target.value }))}
              />
              <select
                className="input"
                aria-label="Saved query kind"
                value={queryForm.kind}
                onChange={event => setQueryForm(form => ({ ...form, kind: event.target.value }))}
              >
                {['search', 'entity_pivot', 'entity_aggregate', 'investigation'].map(kind => (
                  <option key={kind} value={kind}>{kind}</option>
                ))}
              </select>
            </div>
            <textarea
              className="input font-mono text-xs h-20"
              aria-label="Saved query params JSON"
              placeholder='{"text":"","hours":24,"limit":50}'
              value={queryForm.paramsText}
              onChange={event => setQueryForm(form => ({ ...form, paramsText: event.target.value }))}
            />
            <div className="flex flex-wrap items-center gap-3">
              <label className="flex items-center gap-2 text-xs text-foreground">
                <input
                  type="checkbox"
                  checked={queryForm.isShared}
                  onChange={event => setQueryForm(form => ({ ...form, isShared: event.target.checked }))}
                />
                Shared
              </label>
              <PermissionGate perms={['triage']} mode="disable">
                <button
                  type="button"
                  className="btn btn-primary py-1.5 px-3 text-xs"
                  onClick={() => createSavedQuery.mutate()}
                  disabled={!queryForm.name.trim() || createSavedQuery.isPending}
                >
                  {createSavedQuery.isPending ? <Loader2 size={14} className="animate-spin" /> : <Plus size={14} />}
                  Save query
                </button>
              </PermissionGate>
            </div>
            {queryFormError && <div role="alert" className="text-xs text-red-400">{queryFormError}</div>}
          </div>
        )}
      </div>

      <div className="card p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-foreground">Schedules for this case ({schedules.length})</h3>
          <button
            type="button"
            className="btn btn-ghost py-1 px-2 text-xs"
            onClick={() => schedulesQuery.refetch()}
            aria-label="Refresh hunt schedules"
          >
            <RefreshCw size={12} className={schedulesQuery.isFetching ? 'animate-spin' : undefined} /> Refresh
          </button>
        </div>
        {schedulesQuery.isLoading ? (
          <LoadingState label="Loading hunt schedules…" />
        ) : schedulesQuery.isError ? (
          <ErrorState
            message={`Hunt schedules unavailable: ${apiErrorMessage(schedulesQuery.error)}`}
            onRetry={() => schedulesQuery.refetch()}
          />
        ) : schedules.length === 0 ? (
          <p className="text-xs text-[hsl(var(--muted-foreground))]" data-testid="hunt-schedules-empty">
            No schedules for this case yet. Create one below from a saved query.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs" aria-label="Scheduled hunts">
              <thead>
                <tr className="border-b border-[hsl(var(--border))] text-[10px] uppercase tracking-wider text-muted-foreground">
                  <th className="p-3 font-medium">Schedule</th>
                  <th className="p-3 font-medium">Saved query</th>
                  <th className="p-3 font-medium">Interval</th>
                  <th className="p-3 font-medium">State</th>
                  <th className="p-3 font-medium">Last / next run</th>
                  <th className="p-3 font-medium">Last result</th>
                  <th className="p-3 font-medium">Actions</th>
                </tr>
              </thead>
              <tbody ref={schedulesRef} className="divide-y divide-[hsl(var(--border))]">
                {schedules.map((schedule, index) => (
                  <tr
                    key={schedule.id}
                    {...scheduleItemProps(index)}
                    aria-selected={selectedScheduleId === schedule.id}
                    onClick={() => setSelectedScheduleId(current => current === schedule.id ? null : schedule.id)}
                    className={cn(
                      'cursor-pointer align-top hover:bg-[hsl(var(--secondary)/50)] transition-colors',
                      selectedScheduleId === schedule.id && 'bg-[hsl(var(--primary)/0.08)]',
                    )}
                  >
                    <td className="p-3">
                      <div className="font-medium text-foreground">{schedule.name || `Schedule #${schedule.id}`}</div>
                      <div className="text-[10px] font-mono text-muted-foreground">#{schedule.id}</div>
                    </td>
                    <td className="p-3 font-mono text-[11px]">#{schedule.saved_query_id}</td>
                    <td className="p-3 font-mono text-[11px]">{fmtInterval(schedule.interval_seconds)}</td>
                    <td className="p-3">
                      <span className={cn('badge', schedule.enabled ? 'badge-ok' : 'severity-badge-low')}>
                        {schedule.enabled ? 'enabled' : 'disabled'}
                      </span>
                    </td>
                    <td className="p-3 font-mono text-[10px] text-muted-foreground">
                      <div>last: {fmtTime(schedule.last_run_at)}</div>
                      <div>next: {fmtTime(schedule.next_run_at)}</div>
                    </td>
                    <td className="p-3 font-mono text-[10px] text-muted-foreground">
                      <div>count: {schedule.last_result_count !== null && schedule.last_result_count !== undefined ? schedule.last_result_count : '—'}</div>
                      <div title={schedule.last_result_hash || undefined}>hash: {shortHash(schedule.last_result_hash)}</div>
                    </td>
                    <td className="p-3">
                      <div className="flex flex-wrap gap-1">
                        <PermissionGate perms={['triage']} mode="disable">
                          <button
                            type="button"
                            className="btn btn-primary py-1 px-2 text-[11px]"
                            onClick={(event) => {
                              event.stopPropagation()
                              runNow.mutate(schedule.id)
                            }}
                            disabled={runNow.isPending}
                            aria-label={`Run schedule ${schedule.id} now`}
                          >
                            {runNow.isPending ? <Loader2 size={12} className="animate-spin" /> : <Play size={12} />}
                            Run now
                          </button>
                          <button
                            type="button"
                            className="btn btn-outline py-1 px-2 text-[11px]"
                            onClick={(event) => {
                              event.stopPropagation()
                              patchSchedule.mutate({ scheduleId: schedule.id, enabled: !schedule.enabled })
                            }}
                            disabled={patchSchedule.isPending}
                            aria-label={`${schedule.enabled ? 'Disable' : 'Enable'} schedule ${schedule.id}`}
                          >
                            {schedule.enabled ? 'Disable' : 'Enable'}
                          </button>
                        </PermissionGate>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <div className="rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--background))] p-3 space-y-2" data-testid="hunt-schedule-form">
          <h4 className="text-xs font-semibold text-foreground">New schedule</h4>
          <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-2">
            <select
              className="input"
              aria-label="Saved query for new schedule"
              value={effectiveSavedQueryId}
              onChange={event => setScheduleForm(form => ({ ...form, savedQueryId: event.target.value }))}
              disabled={savedQueries.length === 0}
            >
              {savedQueries.length === 0 && <option value="">No saved queries</option>}
              {savedQueries.map(query => (
                <option key={query.id} value={query.id}>#{query.id} {query.name} ({query.kind})</option>
              ))}
            </select>
            <input
              className="input"
              placeholder="Schedule name (optional)"
              aria-label="New schedule name"
              value={scheduleForm.name}
              onChange={event => setScheduleForm(form => ({ ...form, name: event.target.value }))}
            />
            <input
              className="input"
              type="number"
              min={60}
              max={604800}
              aria-label="New schedule interval seconds"
              value={scheduleForm.interval}
              onChange={event => setScheduleForm(form => ({ ...form, interval: event.target.value }))}
            />
            <div className="flex items-center justify-between gap-2">
              <label className="flex items-center gap-2 text-xs text-foreground">
                <input
                  type="checkbox"
                  checked={scheduleForm.enabled}
                  onChange={event => setScheduleForm(form => ({ ...form, enabled: event.target.checked }))}
                />
                Enabled
              </label>
              <PermissionGate perms={['triage']} mode="disable">
                <button
                  type="button"
                  className="btn btn-primary py-1.5 px-3 text-xs"
                  onClick={() => createSchedule.mutate()}
                  disabled={savedQueries.length === 0 || createSchedule.isPending}
                >
                  {createSchedule.isPending ? <Loader2 size={14} className="animate-spin" /> : <Plus size={14} />}
                  Create
                </button>
              </PermissionGate>
            </div>
          </div>
          {scheduleFormError && <div role="alert" className="text-xs text-red-400">{scheduleFormError}</div>}
          <p className="text-[11px] text-[hsl(var(--muted-foreground))]">
            Interval accepts 60–604800 seconds. Disabled schedules keep a null next run time.
          </p>
        </div>
      </div>

      {runResult && (
        <div data-testid="hunt-run-result" className="card p-4 space-y-2 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-foreground">Run result · schedule #{runResult.schedule.id}</h3>
            <button type="button" className="btn btn-ghost py-1 px-2 text-[11px]" onClick={() => setRunResult(null)}>Dismiss</button>
          </div>
          <div className="flex flex-wrap gap-2 items-center">
            <span className={cn('badge', runResult.schedule_run.change_detected ? 'severity-badge-medium' : 'badge-ok')}>
              {runResult.schedule_run.outcome || 'unknown'}
            </span>
            <span>change detected: <strong className="text-foreground">{String(Boolean(runResult.schedule_run.change_detected))}</strong></span>
            <span>result count: <strong className="text-foreground">{btnText(runResult.schedule_run.result_count)}</strong></span>
            <span>previous count: <strong className="text-foreground">{btnText(runResult.schedule_run.previous_count)}</strong></span>
            <span className="font-mono text-[10px]">hash {shortHash(runResult.schedule_run.result_hash)} · previous {shortHash(runResult.schedule_run.previous_hash)}</span>
            {runResult.schedule_run.evidence_id ? <span>change-note evidence #{runResult.schedule_run.evidence_id}</span> : <span>no change note written</span>}
          </div>
          {runResult.run && (
            <div className="text-[11px] text-[hsl(var(--muted-foreground))]">
              run #{btnText(runResult.run.id)} · query type {btnText(runResult.run.query_type)} · refs truncated {btnText(runResult.run.refs_truncated)}
            </div>
          )}
          {runResult.evidence && typeof runResult.evidence.note === 'string' && runResult.evidence.note && (
            <div className="rounded bg-[hsl(var(--secondary))] p-2 font-mono text-[10px] text-foreground break-words" data-testid="hunt-change-note">
              {runResult.evidence.note}
            </div>
          )}
          <p className="text-[11px] text-[hsl(var(--muted-foreground))]">
            Automatic suppression: {String(Boolean(runResult.automatic_suppression))} · automatic actions: {String(Boolean(runResult.automatic_actions))}
          </p>
        </div>
      )}

      <div className="card p-4 space-y-3" data-testid="hunt-run-history">
        <h3 className="text-sm font-semibold text-foreground">
          {activeSchedule ? `Run history · ${activeSchedule.name || `schedule #${activeSchedule.id}`}` : 'Run history'}
        </h3>
        {!activeSchedule ? (
          <p className="text-xs text-[hsl(var(--muted-foreground))]">Select a schedule above to view its runs and change notes.</p>
        ) : runsQuery.isLoading ? (
          <LoadingState label="Loading schedule runs…" />
        ) : runsQuery.isError ? (
          <ErrorState
            message={`Schedule runs unavailable: ${apiErrorMessage(runsQuery.error)}`}
            onRetry={() => runsQuery.refetch()}
          />
        ) : (runsQuery.data?.items?.length ?? 0) === 0 ? (
          <p className="text-xs text-[hsl(var(--muted-foreground))]" data-testid="hunt-runs-empty">
            No runs recorded for this schedule yet. Use Run now or Run due schedules to create the first baseline.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs" aria-label="Schedule run history">
              <thead>
                <tr className="border-b border-[hsl(var(--border))] text-[10px] uppercase tracking-wider text-muted-foreground">
                  <th className="p-2 font-medium">Run at</th>
                  <th className="p-2 font-medium">Outcome</th>
                  <th className="p-2 font-medium">Change</th>
                  <th className="p-2 font-medium">Counts</th>
                  <th className="p-2 font-medium">Hash</th>
                  <th className="p-2 font-medium">Evidence</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[hsl(var(--border))]">
                {(runsQuery.data?.items ?? []).map(item => (
                  <tr key={item.id} className="align-top">
                    <td className="p-2 font-mono text-[10px] text-muted-foreground">{fmtTime(item.created_at)}</td>
                    <td className="p-2">
                      <span className={cn('badge', item.outcome === 'error' ? 'badge-critical' : item.change_detected ? 'severity-badge-medium' : 'severity-badge-low')}>
                        {item.outcome || 'unknown'}
                      </span>
                    </td>
                    <td className="p-2 font-mono">{String(Boolean(item.change_detected))}</td>
                    <td className="p-2 font-mono text-[11px]">{btnText(item.previous_count)} → {btnText(item.result_count)}</td>
                    <td className="p-2 font-mono text-[10px] text-muted-foreground" title={item.result_hash || undefined}>
                      {shortHash(item.result_hash)}
                    </td>
                    <td className="p-2 font-mono text-[11px]">
                      {item.evidence_id ? `#${item.evidence_id}` : '—'}
                      {item.error && <div className="text-red-400">{item.error}</div>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  )
}

// ─── Detection proposal lifecycle (API 0037) ────────────────────────────────

function ProposalTransitionPanel({
  caseId,
  proposal,
  onChanged,
}: {
  caseId: number
  proposal: SocDetectionProposal
  onChanged: () => void
}) {
  const qc = useQueryClient()
  const [targetStatus, setTargetStatus] = useState('')
  const [note, setNote] = useState('')
  const [report, setReport] = useState({
    corpus: '',
    corpus_sha256: '',
    rule_version: '',
    tp: '0',
    fp: '0',
    fn: '0',
    tn: '0',
    notes: '',
  })
  const [formError, setFormError] = useState<string | null>(null)
  const [success, setSuccess] = useState<string | null>(null)

  const transitionsQuery = useQuery({
    queryKey: ['soc-proposal-transitions', caseId, proposal.id],
    queryFn: () => socAPI.proposalTransitions(caseId, proposal.id).then(r => r.data),
  })
  const allowedNext = transitionsQuery.data?.allowed_next ?? PROPOSAL_FALLBACK_NEXT[proposal.status] ?? []
  const effectiveTarget = allowedNext.includes(targetStatus) ? targetStatus : (allowedNext[0] ?? '')

  const transition = useMutation({
    mutationFn: () => {
      if (!effectiveTarget) throw new Error('This proposal has no allowed next status.')
      let backtestReport: Record<string, unknown> | undefined
      if (effectiveTarget === 'approved') {
        const corpus = report.corpus.trim()
        const sha = report.corpus_sha256.trim().toLowerCase()
        const ruleVersion = report.rule_version.trim()
        if (!corpus) throw new Error('Backtest corpus is required for approval.')
        if (!/^[0-9a-f]{64}$/.test(sha)) throw new Error('Backtest corpus_sha256 must be a 64-character hex SHA-256.')
        if (!ruleVersion) throw new Error('Backtest rule_version is required for approval.')
        const parseCount = (value: string, field: string) => {
          const parsed = Number(value)
          if (!Number.isInteger(parsed) || parsed < 0) throw new Error(`Backtest ${field} must be a non-negative integer.`)
          return parsed
        }
        const tp = parseCount(report.tp, 'tp')
        const fp = parseCount(report.fp, 'fp')
        const fn = parseCount(report.fn, 'fn')
        const tn = parseCount(report.tn, 'tn')
        if (tp + fp + fn + tn <= 0) throw new Error('Backtest report must contain at least one labelled sample.')
        backtestReport = {
          corpus,
          corpus_sha256: sha,
          rule_version: ruleVersion,
          tp,
          fp,
          fn,
          tn,
          ...(report.notes.trim() ? { notes: report.notes.trim() } : {}),
        }
      }
      return socAPI.transitionProposal(caseId, proposal.id, {
        to_status: effectiveTarget,
        ...(note.trim() ? { note: note.trim() } : {}),
        ...(backtestReport ? { backtest_report: backtestReport } : {}),
      }).then(r => r.data)
    },
    onSuccess: (result) => {
      setFormError(null)
      setSuccess(`Transitioned ${result.transition.from_status} → ${result.transition.to_status}; live rule created/activated: false.`)
      setNote('')
      setTargetStatus('')
      qc.invalidateQueries({ queryKey: ['soc-proposals', caseId] })
      qc.invalidateQueries({ queryKey: ['soc-proposal-transitions', caseId, proposal.id] })
      onChanged()
    },
    onError: (error: unknown) => {
      setSuccess(null)
      setFormError(apiErrorMessage(error))
    },
  })

  const inputClass = 'input'
  const countField = (key: 'tp' | 'fp' | 'fn' | 'tn', label: string) => (
    <label className="flex flex-col gap-1 text-[11px] text-[hsl(var(--muted-foreground))]">
      {label}
      <input
        className={inputClass}
        type="number"
        min={0}
        aria-label={`Backtest ${label}`}
        value={report[key]}
        onChange={event => setReport(form => ({ ...form, [key]: event.target.value }))}
      />
    </label>
  )

  return (
    <div data-testid="proposal-detail" className="card p-4 space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h3 className="text-sm font-semibold text-foreground">{proposal.title}</h3>
          <p className="mt-1 text-xs text-[hsl(var(--muted-foreground))]">{proposal.description || 'No description provided by the API.'}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <span className={cn('badge', proposalTone(proposal.status))}>{proposal.status}</span>
          <span className={cn('badge', severityBadge(proposal.severity || 'medium'))}>{proposal.severity || 'MEDIUM'}</span>
        </div>
      </div>
      <div className="grid sm:grid-cols-2 gap-2 text-xs">
        <div className="min-w-0">
          <p className="text-[10px] uppercase tracking-wider text-muted-foreground">Target field</p>
          <p className="font-mono text-foreground break-all">{proposal.target_field}</p>
        </div>
        <div className="min-w-0">
          <p className="text-[10px] uppercase tracking-wider text-muted-foreground">Pattern</p>
          <p className="font-mono text-foreground break-all">{proposal.pattern || 'Not provided'}</p>
        </div>
      </div>
      <p className="text-[11px] text-[hsl(var(--muted-foreground))]">
        Advisory lifecycle only: transitions never create, edit or activate a detection rule (rule_created: {String(Boolean(proposal.rule_created))}, rule_activated: {String(Boolean(proposal.rule_activated))}).
      </p>

      {allowedNext.length === 0 ? (
        <p className="text-xs text-[hsl(var(--muted-foreground))]" data-testid="proposal-terminal">
          Terminal state: no further transitions are allowed for status “{proposal.status}”.
        </p>
      ) : (
        <div className="rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--background))] p-3 space-y-3" data-testid="proposal-transition-form">
          <h4 className="text-xs font-semibold text-foreground">Transition proposal</h4>
          <div className="grid sm:grid-cols-2 gap-2">
            <label className="flex flex-col gap-1 text-[11px] text-[hsl(var(--muted-foreground))]">
              Next status
              <select
                className={inputClass}
                aria-label="Proposal next status"
                value={effectiveTarget}
                onChange={event => {
                  setTargetStatus(event.target.value)
                  setFormError(null)
                  setSuccess(null)
                }}
              >
                {allowedNext.map(status => (
                  <option key={status} value={status}>{status}</option>
                ))}
              </select>
            </label>
            <label className="flex flex-col gap-1 text-[11px] text-[hsl(var(--muted-foreground))]">
              Transition note (optional)
              <input
                className={inputClass}
                aria-label="Transition note"
                value={note}
                onChange={event => setNote(event.target.value)}
              />
            </label>
          </div>
          {effectiveTarget === 'approved' && (
            <div className="space-y-2">
              <div className="flex flex-wrap items-center gap-2 text-[11px] text-amber-300">
                <AlertTriangle size={12} aria-hidden="true" />
                Approval requires an admin role and a validated corpus backtest report. It does not create or activate a live rule.
              </div>
              <div className="grid sm:grid-cols-3 gap-2">
                <label className="flex flex-col gap-1 text-[11px] text-[hsl(var(--muted-foreground))]">
                  Corpus
                  <input
                    className={inputClass}
                    aria-label="Backtest corpus"
                    placeholder="e.g. corpus-24h"
                    value={report.corpus}
                    onChange={event => setReport(form => ({ ...form, corpus: event.target.value }))}
                  />
                </label>
                <label className="flex flex-col gap-1 text-[11px] text-[hsl(var(--muted-foreground))]">
                  Corpus SHA-256 (64 hex)
                  <input
                    className={inputClass}
                    aria-label="Backtest corpus SHA-256"
                    placeholder="64-character hex digest"
                    value={report.corpus_sha256}
                    onChange={event => setReport(form => ({ ...form, corpus_sha256: event.target.value }))}
                  />
                </label>
                <label className="flex flex-col gap-1 text-[11px] text-[hsl(var(--muted-foreground))]">
                  Rule version
                  <input
                    className={inputClass}
                    aria-label="Backtest rule version"
                    placeholder="proposal-v1"
                    value={report.rule_version}
                    onChange={event => setReport(form => ({ ...form, rule_version: event.target.value }))}
                  />
                </label>
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                {countField('tp', 'tp')}
                {countField('fp', 'fp')}
                {countField('fn', 'fn')}
                {countField('tn', 'tn')}
              </div>
              <label className="flex flex-col gap-1 text-[11px] text-[hsl(var(--muted-foreground))]">
                Backtest notes (optional)
                <input
                  className={inputClass}
                  aria-label="Backtest notes"
                  value={report.notes}
                  onChange={event => setReport(form => ({ ...form, notes: event.target.value }))}
                />
              </label>
            </div>
          )}
          {formError && <div role="alert" data-testid="proposal-transition-error" className="text-xs text-red-400">{formError}</div>}
          {success && <div role="status" data-testid="proposal-transition-success" className="text-xs text-emerald-400">{success}</div>}
          <PermissionGate perms={effectiveTarget === 'approved' ? ['manage'] : ['triage']} mode="disable">
            <button
              type="button"
              className="btn btn-primary py-1.5 px-3 text-xs"
              onClick={() => transition.mutate()}
              disabled={transition.isPending}
              data-testid="proposal-transition-submit"
            >
              {transition.isPending ? <Loader2 size={14} className="animate-spin" /> : <CheckCircle2 size={14} />}
              Apply transition to {effectiveTarget}
            </button>
          </PermissionGate>
        </div>
      )}

      <div className="space-y-2" data-testid="proposal-transitions-history">
        <h4 className="text-xs font-semibold text-foreground">Transition history</h4>
        {transitionsQuery.isLoading ? (
          <LoadingState label="Loading transition history…" />
        ) : transitionsQuery.isError ? (
          <ErrorState
            message={`Transition history unavailable: ${apiErrorMessage(transitionsQuery.error)}`}
            onRetry={() => transitionsQuery.refetch()}
          />
        ) : (transitionsQuery.data?.items?.length ?? 0) === 0 ? (
          <p className="text-xs text-[hsl(var(--muted-foreground))]" data-testid="proposal-transitions-empty">
            No transitions recorded for this proposal yet.
          </p>
        ) : (
          <ul className="space-y-2">
            {(transitionsQuery.data?.items ?? []).map(item => (
              <li key={item.id} className="rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--background))] p-3 text-xs space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-foreground">{item.from_status} → {item.to_status}</span>
                  <span className="font-mono text-[10px] text-muted-foreground">{fmtTime(item.created_at)}</span>
                  <span className="font-mono text-[10px] text-muted-foreground">actor #{item.actor_id ?? '?'}</span>
                </div>
                {item.note && <p className="text-foreground">{item.note}</p>}
                {item.backtest_report && (
                  <div className="text-[11px] text-[hsl(var(--muted-foreground))] font-mono">
                    corpus {String(item.backtest_report.corpus ?? '—')} · sha256 {shortHash(String(item.backtest_report.corpus_sha256 ?? ''))} · rule_version {String(item.backtest_report.rule_version ?? '—')} · tp/fp/fn/tn {String(item.backtest_report.tp ?? '—')}/{String(item.backtest_report.fp ?? '—')}/{String(item.backtest_report.fn ?? '—')}/{String(item.backtest_report.tn ?? '—')}
                  </div>
                )}
                {item.rule_diff && (
                  <div className="text-[11px] text-[hsl(var(--muted-foreground))]">
                    rule diff: rule_created {String(Boolean((item.rule_diff as Record<string, unknown>).rule_created))} · rule_activated {String(Boolean((item.rule_diff as Record<string, unknown>).rule_activated))}
                    {typeof (item.rule_diff as Record<string, unknown>).note === 'string' ? ` · ${String((item.rule_diff as Record<string, unknown>).note)}` : ''}
                  </div>
                )}
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  )
}

function ProposalsPanel({ caseId }: { caseId: number }) {
  const qc = useQueryClient()
  const [selectedProposalId, setSelectedProposalId] = useState<number | null>(null)
  const [createOpen, setCreateOpen] = useState(false)
  const [form, setForm] = useState({
    title: '',
    description: '',
    severity: 'MEDIUM',
    target_field: '',
    pattern: '',
  })
  const [formError, setFormError] = useState<string | null>(null)

  const proposalsQuery = useQuery({
    queryKey: ['soc-proposals', caseId],
    queryFn: () => socAPI.proposals(caseId).then(r => r.data),
  })
  const proposals = proposalsQuery.data?.items ?? []
  const activeProposal = proposals.find(proposal => proposal.id === selectedProposalId) ?? null
  const showCreateForm = createOpen || (!proposalsQuery.isLoading && !proposalsQuery.isError && proposals.length === 0)

  const createProposal = useMutation({
    mutationFn: () => {
      if (!form.title.trim()) throw new Error('Title is required.')
      if (!form.target_field.trim()) throw new Error('Target field is required.')
      return socAPI.createProposal(caseId, {
        title: form.title.trim(),
        description: form.description.trim() || undefined,
        severity: form.severity,
        target_field: form.target_field.trim(),
        pattern: form.pattern.trim() || undefined,
      }).then(r => r.data)
    },
    onSuccess: (created) => {
      setFormError(null)
      setForm({ title: '', description: '', severity: 'MEDIUM', target_field: '', pattern: '' })
      setCreateOpen(false)
      setSelectedProposalId(created.id)
      qc.invalidateQueries({ queryKey: ['soc-proposals', caseId] })
    },
    onError: (error: unknown) => setFormError(apiErrorMessage(error)),
  })

  const { containerRef: proposalsRef, getItemProps: proposalItemProps } = useRovingList<HTMLTableSectionElement>({
    count: proposals.length,
    onActivate: (index) => {
      const proposal = proposals[index]
      if (proposal) setSelectedProposalId(current => current === proposal.id ? null : proposal.id)
    },
    onEscape: () => setSelectedProposalId(null),
  })

  return (
    <div className="space-y-4" data-testid="soc-panel-proposals">
      <div className="card p-4 space-y-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="font-semibold text-foreground flex items-center gap-2">
              <ShieldCheck size={16} className="text-cyan-400" /> Detection proposal lifecycle
            </h2>
            <p className="mt-1 text-xs text-[hsl(var(--muted-foreground))]">
              Advisory proposals follow draft → reviewed → approved → inactive. Approval requires an admin and a validated corpus backtest report;
              it never creates or activates a live detection rule.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              className="btn btn-ghost py-1 px-2 text-xs"
              onClick={() => proposalsQuery.refetch()}
              aria-label="Refresh detection proposals"
            >
              <RefreshCw size={12} className={proposalsQuery.isFetching ? 'animate-spin' : undefined} /> Refresh
            </button>
            <button
              type="button"
              className="btn btn-ghost py-1 px-2 text-xs"
              onClick={() => setCreateOpen(open => !open)}
            >
              <Plus size={12} /> {createOpen ? 'Cancel' : 'New proposal'}
            </button>
          </div>
        </div>

        {showCreateForm && (
          <div className="rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--background))] p-3 space-y-2" data-testid="proposal-create-form">
            <h3 className="text-xs font-semibold text-foreground">New detection proposal</h3>
            <div className="grid sm:grid-cols-2 gap-2">
              <input
                className="input"
                placeholder="Proposal title"
                aria-label="Proposal title"
                value={form.title}
                onChange={event => setForm(current => ({ ...current, title: event.target.value }))}
              />
              <input
                className="input"
                placeholder="Target field (e.g. process.name)"
                aria-label="Proposal target field"
                value={form.target_field}
                onChange={event => setForm(current => ({ ...current, target_field: event.target.value }))}
              />
              <input
                className="input"
                placeholder="Pattern (optional)"
                aria-label="Proposal pattern"
                value={form.pattern}
                onChange={event => setForm(current => ({ ...current, pattern: event.target.value }))}
              />
              <select
                className="input"
                aria-label="Proposal severity"
                value={form.severity}
                onChange={event => setForm(current => ({ ...current, severity: event.target.value }))}
              >
                {['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].map(level => (
                  <option key={level} value={level}>{level}</option>
                ))}
              </select>
            </div>
            <textarea
              className="input text-xs h-16"
              placeholder="Description (optional)"
              aria-label="Proposal description"
              value={form.description}
              onChange={event => setForm(current => ({ ...current, description: event.target.value }))}
            />
            {formError && <div role="alert" className="text-xs text-red-400">{formError}</div>}
            <PermissionGate perms={['triage']} mode="disable">
              <button
                type="button"
                className="btn btn-primary py-1.5 px-3 text-xs"
                onClick={() => createProposal.mutate()}
                disabled={createProposal.isPending}
              >
                {createProposal.isPending ? <Loader2 size={14} className="animate-spin" /> : <Plus size={14} />}
                Create proposal
              </button>
            </PermissionGate>
          </div>
        )}

        {proposalsQuery.isLoading ? (
          <LoadingState label="Loading detection proposals…" />
        ) : proposalsQuery.isError ? (
          <ErrorState
            message={`Detection proposals unavailable: ${apiErrorMessage(proposalsQuery.error)}`}
            onRetry={() => proposalsQuery.refetch()}
          />
        ) : proposals.length === 0 ? (
          <p className="text-xs text-[hsl(var(--muted-foreground))]" data-testid="proposals-empty">
            No detection proposals for this case yet.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs" aria-label="Detection proposals">
              <thead>
                <tr className="border-b border-[hsl(var(--border))] text-[10px] uppercase tracking-wider text-muted-foreground">
                  <th className="p-3 font-medium">Proposal</th>
                  <th className="p-3 font-medium">Status</th>
                  <th className="p-3 font-medium">Severity</th>
                  <th className="p-3 font-medium">Target / pattern</th>
                  <th className="p-3 font-medium">Updated</th>
                </tr>
              </thead>
              <tbody ref={proposalsRef} className="divide-y divide-[hsl(var(--border))]">
                {proposals.map((proposal, index) => (
                  <tr
                    key={proposal.id}
                    {...proposalItemProps(index)}
                    aria-selected={selectedProposalId === proposal.id}
                    onClick={() => setSelectedProposalId(current => current === proposal.id ? null : proposal.id)}
                    className={cn(
                      'cursor-pointer align-top hover:bg-[hsl(var(--secondary)/50)] transition-colors',
                      selectedProposalId === proposal.id && 'bg-[hsl(var(--primary)/0.08)]',
                    )}
                  >
                    <td className="p-3">
                      <div className="font-medium text-foreground">{proposal.title}</div>
                      <div className="text-[10px] font-mono text-muted-foreground">#{proposal.id}</div>
                    </td>
                    <td className="p-3">
                      <span className={cn('badge', proposalTone(proposal.status))}>{proposal.status}</span>
                    </td>
                    <td className="p-3">
                      <span className={cn('badge', severityBadge(proposal.severity || 'medium'))}>{proposal.severity || 'MEDIUM'}</span>
                    </td>
                    <td className="p-3 font-mono text-[11px]">
                      <div>{proposal.target_field}</div>
                      <div className="text-muted-foreground truncate max-w-xs" title={proposal.pattern || ''}>{proposal.pattern || '—'}</div>
                    </td>
                    <td className="p-3 font-mono text-[10px] text-muted-foreground">{fmtTime(proposal.updated_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {activeProposal ? (
        <ProposalTransitionPanel
          key={activeProposal.id}
          caseId={caseId}
          proposal={activeProposal}
          onChanged={() => qc.invalidateQueries({ queryKey: ['soc-proposals', caseId] })}
        />
      ) : proposals.length > 0 ? (
        <p className="text-xs text-[hsl(var(--muted-foreground))]">Select a proposal to inspect its lifecycle, backtest requirements and transition history.</p>
      ) : null}
    </div>
  )
}

// ─── Page shell ─────────────────────────────────────────────────────────────

export default function SocWorkbench() {
  const qc = useQueryClient()
  const [tab, setTab] = useState<TabId>('correlation')
  const [selectedCaseId, setSelectedCaseId] = useState<number | null>(null)
  const [caseFormOpen, setCaseFormOpen] = useState(false)
  const [caseTitle, setCaseTitle] = useState('')
  const [caseDescription, setCaseDescription] = useState('')
  const [caseError, setCaseError] = useState<string | null>(null)

  const { containerRef: tabsRef, getItemProps: tabItemProps } = useRovingList<HTMLDivElement>({
    count: TABS.length,
    onActivate: (index) => setTab(TABS[index].id),
  })

  const casesQuery = useQuery({
    queryKey: ['soc-hunting-cases'],
    queryFn: () => socAPI.huntingCases({ limit: 100 }).then(r => r.data),
    enabled: tab !== 'correlation',
  })
  const cases: SocHuntingCase[] = casesQuery.data?.items ?? []
  const activeCaseId = selectedCaseId !== null && cases.some(item => item.id === selectedCaseId)
    ? selectedCaseId
    : (cases[0]?.id ?? null)
  const activeCase = cases.find(item => item.id === activeCaseId) ?? null

  const createCase = useMutation({
    mutationFn: () => {
      if (!caseTitle.trim()) throw new Error('Case title is required.')
      return socAPI.createHuntingCase({
        title: caseTitle.trim(),
        description: caseDescription.trim() || undefined,
      }).then(r => r.data)
    },
    onSuccess: (created) => {
      setCaseError(null)
      setCaseTitle('')
      setCaseDescription('')
      setCaseFormOpen(false)
      setSelectedCaseId(created.id)
      qc.invalidateQueries({ queryKey: ['soc-hunting-cases'] })
    },
    onError: (error: unknown) => setCaseError(apiErrorMessage(error)),
  })

  const refreshAll = () => {
    qc.invalidateQueries({ queryKey: ['soc-correlation-rules'] })
    qc.invalidateQueries({ queryKey: ['soc-correlation-matches'] })
    qc.invalidateQueries({ queryKey: ['soc-hunting-cases'] })
    qc.invalidateQueries({ queryKey: ['soc-saved-queries'] })
    qc.invalidateQueries({ queryKey: ['soc-hunt-schedules'] })
    qc.invalidateQueries({ queryKey: ['soc-proposals'] })
  }

  const showCaseForm = caseFormOpen || (!casesQuery.isLoading && !casesQuery.isError && cases.length === 0)

  return (
    <div className="space-y-5 animate-slide-in" data-testid="soc-workbench">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2 text-foreground">
            <Activity className="text-cyan-400" /> SOC Workbench
          </h1>
          <p className="text-sm text-[hsl(var(--muted-foreground))] mt-0.5">
            Correlation rules, scheduled hunting change detection and detection proposal lifecycle.
            No screen here creates or activates a live detection rule, and no run triggers automatic response.
          </p>
        </div>
        <button
          type="button"
          className="btn btn-ghost py-1.5 px-3 border border-[hsl(var(--border))]"
          onClick={refreshAll}
        >
          <RefreshCw size={14} /> Refresh
        </button>
      </div>

      <div
        ref={tabsRef}
        role="tablist"
        aria-label="SOC Workbench sections"
        className="flex flex-wrap gap-1 border-b border-[hsl(var(--border))]"
      >
        {TABS.map((item, index) => (
          <button
            key={item.id}
            {...tabItemProps(index)}
            type="button"
            role="tab"
            id={`soc-tab-${item.id}`}
            aria-selected={tab === item.id}
            aria-controls={`soc-panel-${item.id}`}
            onClick={() => setTab(item.id)}
            className={cn(
              '-mb-px border-b-2 px-3 py-2 text-xs font-semibold transition-colors',
              tab === item.id
                ? 'border-cyan-400 text-foreground'
                : 'border-transparent text-muted-foreground hover:text-foreground',
            )}
          >
            {item.label}
          </button>
        ))}
      </div>

      {tab !== 'correlation' && (
        <>
          <div className="card p-4 flex flex-wrap items-end gap-3" data-testid="soc-case-bar">
            <label className="flex flex-col gap-1 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
              Hunting case
              <select
                className="input min-w-64 normal-case tracking-normal font-normal text-xs"
                aria-label="Select hunting case"
                value={activeCaseId ?? ''}
                onChange={event => setSelectedCaseId(event.target.value ? Number(event.target.value) : null)}
                disabled={casesQuery.isLoading || cases.length === 0}
              >
                {cases.length === 0 && <option value="">No hunting cases</option>}
                {cases.map(item => (
                  <option key={item.id} value={item.id}>#{item.id} {item.title} ({item.status})</option>
                ))}
              </select>
            </label>
            {activeCase && (
              <span className="badge badge-info font-mono" title="Current hunting case status">
                {activeCase.status} · case #{activeCase.id}
              </span>
            )}
            <button
              type="button"
              className="btn btn-ghost py-1.5 px-3 text-xs"
              onClick={() => setCaseFormOpen(open => !open)}
            >
              <Plus size={14} /> {caseFormOpen ? 'Cancel' : 'New case'}
            </button>
          </div>
          {showCaseForm && (
            <div className="card p-4 space-y-2" data-testid="soc-new-case-form">
              <h2 className="text-sm font-semibold text-foreground">Create hunting case</h2>
              <div className="grid sm:grid-cols-2 gap-2">
                <input
                  className="input"
                  placeholder="Case title"
                  aria-label="New hunting case title"
                  value={caseTitle}
                  onChange={event => setCaseTitle(event.target.value)}
                />
                <input
                  className="input"
                  placeholder="Description (optional)"
                  aria-label="New hunting case description"
                  value={caseDescription}
                  onChange={event => setCaseDescription(event.target.value)}
                />
              </div>
              {caseError && <div role="alert" className="text-xs text-red-400">{caseError}</div>}
              <PermissionGate perms={['triage']} mode="disable">
                <button
                  type="button"
                  className="btn btn-primary py-1.5 px-3 text-xs"
                  onClick={() => createCase.mutate()}
                  disabled={!caseTitle.trim() || createCase.isPending}
                >
                  {createCase.isPending ? <Loader2 size={14} className="animate-spin" /> : <Plus size={14} />}
                  Create case
                </button>
              </PermissionGate>
            </div>
          )}
        </>
      )}

      {tab === 'correlation' ? (
        <div role="tabpanel" id="soc-panel-correlation" aria-labelledby="soc-tab-correlation">
          <CorrelationPanel />
        </div>
      ) : casesQuery.isLoading ? (
        <LoadingState label="Loading hunting cases…" />
      ) : casesQuery.isError ? (
        <ErrorState
          message={`Hunting cases unavailable: ${apiErrorMessage(casesQuery.error)}`}
          onRetry={() => casesQuery.refetch()}
        />
      ) : activeCaseId === null ? (
        <EmptyState
          title="No hunting case selected"
          hint="Create a hunting case above to manage scheduled hunts and detection proposals."
          testId="soc-case-empty"
        />
      ) : (
        <div
          role="tabpanel"
          id={`soc-panel-${tab}`}
          aria-labelledby={`soc-tab-${tab}`}
        >
          {tab === 'hunts' && <HuntsPanel caseId={activeCaseId} />}
          {tab === 'proposals' && <ProposalsPanel caseId={activeCaseId} />}
        </div>
      )}
    </div>
  )
}
