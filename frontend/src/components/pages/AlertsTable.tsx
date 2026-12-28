import { useRef, useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { AlertTriangle, CheckCircle2, Trash2, RefreshCw, ChevronDown, ChevronUp, Search } from 'lucide-react'
import { alertsAPI, type AlertDispositionPayload } from '@/services/api'
import { PermissionGate } from '@/components/common/PermissionGate'
import { EmptyState, ErrorState, LoadingState, Pager, PermissionDeniedState, StaleBanner } from '@/components/common/PageState'
import { analystDisposition, canDecideApproval, canVerifyRemediation, correlationInfo, dispositionLabel, dispositionOf, evidenceQuality, formatTimestampFull, rawEvidenceInfo, recommendationInfo, remediationOutcome, remediationRequiredApprover, remediationStatusInfo, remediationVerificationFields, sensorHealth, sentinelVerdictInfo, sentinelVerdictLines, staleDetail, timestampSeparationInfo } from '@/lib/alertQuality'
import { apiErrorMessage } from '@/lib/apiError'
import { hasAnyPerm } from '@/lib/permissions'
import { cn, severityBadge, timeAgo } from '@/lib/utils'
import { useAppStore } from '@/store/appStore'

type EvidenceRow = [string, string]

function isObject(value: unknown): value is Record<string, any> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function scalarText(value: unknown): string {
  if (value === null || value === undefined || value === '') return ''
  if (typeof value === 'string' || typeof value === 'number') return String(value)
  if (typeof value === 'boolean') return value ? 'yes' : 'no'
  if (Array.isArray(value)) return value.map(scalarText).filter(Boolean).join(', ')
  try {
    return JSON.stringify(value)
  } catch {
    return 'unavailable'
  }
}

function apiDetail(error: unknown): string {
  const detail = (error as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  if (typeof detail === 'string') return detail
  if (detail && typeof detail === 'object') {
    const obj = detail as { message?: unknown; current_revision?: unknown }
    if (typeof obj.message === 'string') {
      return obj.current_revision !== undefined
        ? `${obj.message} (current revision ${String(obj.current_revision)})`
        : obj.message
    }
  }
  return ''
}

function alertDisplayDescription(alert: any): string {
  const raw = String(alert?.description || '')
  // Alert storici (pre-fix) contengono `| Reason: <descrizione> | ... Prevalence={dict}`.
  // La UI mostra la descrizione pulita dalla regola; i dettagli sono in Evidence.
  if (!raw.includes(' | Reason:')) return raw
  const rules = Array.isArray(alert?.evidence?.rules)
    ? alert.evidence.rules.filter(isObject)
    : []
  const fromRules = rules.map((r: any) => scalarText(r.description)).filter(Boolean)
  if (fromRules.length) return fromRules.join(' | ')
  return raw.split(' | Reason:', 1)[0]
}

function alertRuleInfo(alert: any): { ruleId: string; confidence: string; severityRationale: string; confidenceRationale: string } {
  const evidence = isObject(alert?.evidence) ? alert.evidence : {}
  const rules = Array.isArray(evidence.rules) ? evidence.rules.filter(isObject) : []
  const first = rules[0] || {}
  const explanation = isObject(evidence.explanation) ? evidence.explanation : {}
  const explanationConfidence = isObject(explanation.confidence) ? explanation.confidence : {}
  const explanationSeverity = isObject(explanation.severity) ? explanation.severity : {}
  const fromDescription = String(alert?.description || '').match(/Confidence=([a-z]+)/i)
  // Never default missing confidence to "medium": an invented certainty is a
  // false positive risk. The Brain detail endpoint falls back from rule to
  // evidence to explanation.confidence.level; absent stays unknown.
  return {
    ruleId: String(first.id || alert?.rule_id || evidence.rule_id || alert?.mitre_technique_id || 'N/A'),
    confidence: String(first.confidence || alert?.confidence || evidence.confidence || explanationConfidence.level || (fromDescription ? fromDescription[1] : 'unknown')),
    severityRationale: scalarText(explanationSeverity.rationale),
    confidenceRationale: scalarText(explanationConfidence.rationale),
  }
}

type ExplanationLines = { facts: string[]; inferences: string[]; unknowns: string[]; contributors: string[] }

function explanationLines(alert: any): ExplanationLines | null {
  const evidence = isObject(alert?.evidence) ? alert.evidence : {}
  const explanation = isObject(evidence.explanation) ? evidence.explanation : null
  if (!explanation) return null
  const facts: string[] = (Array.isArray(explanation.facts) ? explanation.facts : []).filter(isObject).map((fact: any) => {
    const value = scalarText(fact.value)
    const source = scalarText(fact.source)
    return `${scalarText(fact.name) || 'fact'}${value ? ` = ${value}` : ''}${source ? ` (source=${source})` : ''}`
  })
  const inferences: string[] = (Array.isArray(explanation.inferences) ? explanation.inferences : []).filter(isObject).map((inf: any) => {
    const kind = scalarText(inf.type)
    return `${kind ? `[${kind}] ` : ''}${scalarText(inf.statement) || scalarText(inf.detail) || scalarText(inf.text)}`
  }).filter(Boolean)
  const unknowns: string[] = (Array.isArray(explanation.unknowns) ? explanation.unknowns : []).filter(isObject).map((u: any) => {
    const field = scalarText(u.field) || 'unknown field'
    const reason = scalarText(u.reason)
    return `${field}: ${reason || 'reason not reported'}`
  })
  const contributors: string[] = (Array.isArray(explanation.contributors) ? explanation.contributors : []).filter(isObject).map((c: any) => {
    const bits = [
      scalarText(c.id) || 'contributor',
      scalarText(c.kind) ? `kind=${scalarText(c.kind)}` : '',
      scalarText(c.severity) ? `severity=${scalarText(c.severity)}` : '',
      scalarText(c.confidence) ? `confidence=${scalarText(c.confidence)}` : '',
      c.contribution != null ? `contribution=${scalarText(c.contribution)}` : '',
      scalarText(c.description),
    ].filter(Boolean)
    return bits.join(' · ')
  })
  return { facts, inferences, unknowns, contributors }
}

function profileAdjustmentInfo(alert: any) {
  const evidence = isObject(alert?.evidence) ? alert.evidence : null
  // Brain stores the dev-profile adjustment inside evidence (evidence.detection_profile,
  // evidence.profile_adjustment); also accept a top-level field for forward compatibility.
  const raw = (isObject(alert?.profile_adjustment) ? alert.profile_adjustment : null)
    || (evidence && isObject(evidence.profile_adjustment) ? evidence.profile_adjustment : null)
  const evidenceProfile = evidence ? scalarText(evidence.detection_profile) : ''
  if (!raw && !evidenceProfile) return null
  const profile = scalarText(raw?.detection_profile) || evidenceProfile || scalarText(alert?.detection_profile) || 'unknown'
  const applied = raw?.profile_applied === true ? 'yes' : raw?.profile_applied === false ? 'no' : 'not reported'
  const original = scalarText(raw?.original_severity) || 'not reported'
  const reason = scalarText(raw?.profile_reason) || (raw ? 'not reported' : 'profile_adjustment not reported by API')
  return { profile, applied, original, reason }
}

function buildEvidenceRows(alert: any): EvidenceRow[] {
  const ev = isObject(alert?.evidence) ? alert.evidence : null
  if (!ev) return []
  const rows: EvidenceRow[] = []
  const seen = new Set<string>()
  const add = (label: string, value: unknown) => {
    if (seen.has(label)) return
    const text = scalarText(value)
    if (!text) return
    seen.add(label)
    rows.push([label, text])
  }

  const proc = isObject(ev.process) ? ev.process : null
  const identity = isObject(ev.identity) ? ev.identity : null
  const network = isObject(ev.network) ? ev.network : null
  const provenance = isObject(ev.provenance) ? ev.provenance : null
  const prevalence = isObject(ev.prevalence) ? ev.prevalence : null
  const sxContext = isObject(ev.context) ? ev.context : null

  // Processo: dall'evidenza strutturata (o forma legacy con process stringa).
  const processName = proc?.name ?? (typeof ev.process === 'string' ? ev.process : null) ?? alert.process_name
  const processPath = proc?.path ?? ev.process_path ?? alert.process_path
  const pid = proc?.pid ?? ev.pid
  const parent = proc?.parent ?? ev.parent_process_name
  const parentPid = proc?.parent_pid ?? ev.parent_pid
  const user = proc?.user ?? ev.user
  const role = proc?.role
  const cmd = proc?.cmdline ?? ev.command_line ?? ev.cmdline
  const hasProcessEvidence = Boolean(
    proc || typeof ev.process === 'string' || ev.command_line || ev.user || ev.pid != null
  )
  if (hasProcessEvidence) {
    if (processName) add('Process', processName)
    if (pid != null) add('Process PID', pid)
    if (parent) add('Parent process', `${parent}${parentPid != null ? ` (PID ${parentPid})` : ''}`)
    if (processPath) add('Process path', processPath)
    add('User', user ? `${user}${role ? ` (${role})` : ''}` : 'Not collected')
    add('Command line', cmd || 'Not collected')
  }

  if (identity || ev.signature || ev.publisher || ev.file_hash) {
    const sig = identity?.signature ?? ev.signature
    const pub = identity?.publisher ?? ev.publisher
    const trusted = identity?.trusted
    if (sig) {
      add('Signature', `${sig}${pub ? ` · ${pub}` : ''}${trusted === true ? ' · trusted' : trusted === false ? ' · not trusted' : ''}`)
    } else if (pub || trusted !== undefined) {
      add('Signature', `${pub || 'publisher unknown'}${trusted === true ? ' · trusted' : trusted === false ? ' · not trusted' : ''}`)
    }
    const hash = identity?.hash ?? ev.file_hash
    if (hash) add('File hash', hash)
  }

  if (provenance) {
    const parts = [
      provenance.provenance ? `provenance=${provenance.provenance}` : '',
      provenance.quality ? `quality=${provenance.quality}` : '',
      provenance.sampling != null ? `sampling=${provenance.sampling}` : '',
    ].filter(Boolean)
    if (parts.length) add('Collection', parts.join(' · '))
  }

  const rules = Array.isArray(ev.rules) ? ev.rules.filter(isObject) : []
  if (rules.length) {
    add('Rules', rules.map((r: any) => {
      const bits = [String(r.id || 'custom')]
      if (r.version) bits.push(`v${r.version}`)
      if (r.severity) bits.push(String(r.severity))
      if (r.confidence) bits.push(`confidence=${r.confidence}`)
      if (r.mitre) bits.push(String(r.mitre))
      return bits.join(' ')
    }).join(' | '))
    const descriptions = rules.map((r: any) => scalarText(r.description)).filter(Boolean)
    if (descriptions.length) add('Rule reason', descriptions.join(' | '))
  }

  if (prevalence) {
    const bits: string[] = []
    if (prevalence.process) bits.push(`process=${prevalence.process}`)
    if (prevalence.seen_count != null) bits.push(`seen=${prevalence.seen_count}`)
    if (prevalence.hash) bits.push(`hash=${prevalence.hash}`)
    if (bits.length) add('Prevalence', bits.join(' · '))
  }

  // Rete: src/dst possono arrivare da eventi connessione o dal blocco network.
  const connections = Array.isArray(network?.connections) ? network.connections : []
  const connText = connections.map((c: any) => {
    if (!isObject(c)) return scalarText(c)
    const host = c.dst_ip || c.dest_ip || c.remote || c.ip || ''
    const port = c.dst_port ?? c.port
    const proto = c.proto || c.protocol || ''
    const state = c.state || c.status || ''
    return `${host}${port !== undefined && port !== null ? `:${port}` : ''}${proto ? ` ${proto}` : ''}${state ? ` (${state})` : ''}`.trim()
  }).filter(Boolean)
  const srcIp = network?.src_ip ?? network?.source_ip ?? ev.src_ip ?? sxContext?.src_ip ?? alert.src_ip
  const dstIp = network?.dst_ip ?? network?.dest_ip ?? network?.destination_ip ?? ev.dst_ip ?? ev.dest_ip ?? sxContext?.dst_ip ?? alert.dst_ip
  const srcPort = network?.src_port ?? ev.src_port ?? sxContext?.src_port ?? alert.src_port
  const dstPort = network?.dst_port ?? ev.dst_port ?? sxContext?.dst_port ?? alert.dst_port
  const proto = network?.proto ?? network?.protocol ?? ev.proto ?? sxContext?.flow_proto
  const direction = network?.direction ?? ev.direction
  const endpoint = ev.ip ?? ev.endpoint ?? ev.remote
  if (srcIp || srcPort != null) add('Source IP / port', `${srcIp || 'unknown'}${srcPort != null ? `:${srcPort}` : ''}`)
  if (dstIp || dstPort != null || endpoint) add('Destination IP / port', `${dstIp || endpoint || 'unknown'}${dstPort != null ? `:${dstPort}` : ''}`)
  if (connText.length) add('Network connections', connText.join(' ; '))
  if (proto) add('Network protocol', proto)
  if (direction) add('Network direction', direction)
  if (ev.connection_count != null) add('Connections in window', ev.connection_count)
  const owners = Array.isArray(ev.processes) ? ev.processes.filter(isObject) : []
  if (owners.length) add('Owning processes', owners.map((o: any) => `${o.name}${o.connections != null ? ` (${o.connections})` : ''}`).join(', '))
  const hasNetwork = Boolean(
    srcIp || dstIp || srcPort != null || dstPort != null || endpoint || connections.length ||
    proto || direction || ev.connection_count != null || owners.length
  )
  if (!hasNetwork) add('Network', 'Not collected for this event (process telemetry only)')

  // Campi legacy di altri rilevatori (anomalie, sensori).
  if (ev.pid != null && !seen.has('Process PID') && !seen.has('PID')) {
    if (!hasProcessEvidence) add('PID', ev.pid)
  }
  if (ev.memory_percent != null || ev.cpu_percent != null) {
    add('Resource usage', [
      ev.memory_percent != null ? `memory ${ev.memory_percent}%` : '',
      ev.cpu_percent != null ? `CPU ${ev.cpu_percent}%` : '',
    ].filter(Boolean).join(' · '))
  }
  if (ev.user && !seen.has('User')) add('User', ev.user)
  if (ev.detail) add('Detail', ev.detail)

  if (sxContext) {
    if (sxContext.trigger) add('SentinelX trigger', sxContext.trigger)
    if (sxContext.flow_id) add('SentinelX flow id', sxContext.flow_id)
    if (sxContext.owner_process) add('SentinelX owner process', sxContext.owner_process)
    if (sxContext.dns_qname) add('SentinelX DNS query', sxContext.dns_qname)
  }
  if (ev.proposed_rule_id) {
    add('SentinelX proposed rule', `${ev.proposed_rule_id}${ev.proposed_state ? ` (${ev.proposed_state})` : ''}`)
  }

  // SentinelX verdict evidence is nested under evidence.verdict in the real API.
  const sentinel = sentinelVerdictInfo(ev)
  if (sentinel) {
    sentinelVerdictLines(sentinel).forEach((line) => {
      const idx = line.indexOf(': ')
      add(idx > 0 ? `SentinelX ${line.slice(0, idx)}` : 'SentinelX verdict', idx > 0 ? line.slice(idx + 2) : line)
    })
  }

  return rows
}

function DispositionPanel({ alert, canTriage }: { alert: any; canTriage: boolean }) {
  const qc = useQueryClient()
  const current = dispositionOf(alert)
  const [verdict, setVerdict] = useState<'true_positive' | 'false_positive' | 'inconclusive'>('inconclusive')
  const [reason, setReason] = useState('')
  const [evidenceText, setEvidenceText] = useState('')
  const [notice, setNotice] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const mut = useMutation({
    mutationFn: (payload: AlertDispositionPayload) => alertsAPI.setDisposition(alert.id, payload),
    onSuccess: (res) => {
      const saved = res.data
      setError(null)
      const extras = [
        saved.correction ? 'correction' : '',
        saved.idempotent ? 'identical replay' : '',
      ].filter(Boolean).join(', ')
      setNotice(
        `Triage classification saved: ${dispositionLabel(saved.disposition)} (revision ${saved.revision}${extras ? `, ${extras}` : ''}). `
        + 'This does not resolve the alert, suppress detections or change rules/policies. Audit action: alert_disposition.',
      )
      setReason('')
      setEvidenceText('')
      qc.invalidateQueries({ queryKey: ['alerts'] })
      qc.invalidateQueries({ queryKey: ['alert-detail', alert.id] })
    },
    onError: (err: unknown) => {
      setNotice(null)
      const detail = apiDetail(err)
      setError(detail ? `Disposition not saved: ${detail}` : 'Disposition not saved. Reload the alert and retry.')
    },
  })

  function submit(event: React.FormEvent) {
    event.preventDefault()
    const trimmed = reason.trim()
    if (trimmed.length < 3) {
      setError('Reason is required (at least 3 characters after redaction).')
      return
    }
    let evidence: Record<string, unknown> | undefined
    if (evidenceText.trim()) {
      try {
        const parsed = JSON.parse(evidenceText)
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          setError('Evidence must be a JSON object, for example {"ticket":"CHG-1234"}.')
          return
        }
        evidence = parsed as Record<string, unknown>
      } catch {
        setError('Evidence is not valid JSON. Use an object, for example {"ticket":"CHG-1234"}.')
        return
      }
    }
    setError(null)
    setNotice(null)
    mut.mutate({
      disposition: verdict,
      reason: trimmed,
      ...(evidence ? { evidence } : {}),
      expected_revision: current?.revision ?? 0,
    })
  }

  return (
    <div className="mt-3 pt-3 border-t border-[hsl(var(--border))]" data-testid="alert-triage-disposition">
      <p className="text-[hsl(var(--muted-foreground))] text-xs uppercase tracking-wider mb-1">Analyst disposition (triage classification)</p>
      <p className="text-xs text-foreground" data-testid="alert-disposition-current">{analystDisposition(alert)}</p>
      {current?.reason && (
        <p className="mt-1 text-[11px] text-muted-foreground">
          Reason: {current.reason}
          {current.evidence ? ` · Evidence: ${JSON.stringify(current.evidence)}` : ''}
        </p>
      )}
      {current?.actor?.username && (
        <p className="mt-0.5 text-[11px] text-muted-foreground">
          By {current.actor.username} · revision {current.revision}{current.correction && current.previous_disposition ? ` · correction from ${dispositionLabel(current.previous_disposition)}` : ''}
        </p>
      )}
      <p className="mt-1 text-[11px] text-muted-foreground">
        Triage only: this does not resolve the alert, creates no suppression and changes no rule or policy. History is append-only in the audit log (alert_disposition).
      </p>
      {canTriage ? (
        <form onSubmit={submit} className="mt-2 flex flex-wrap items-end gap-2" aria-label="Save analyst disposition">
          <label className="text-[10px] uppercase tracking-wider text-muted-foreground">
            Classification
            <select
              aria-label="Disposition classification"
              value={verdict}
              onChange={(e) => setVerdict(e.target.value as 'true_positive' | 'false_positive' | 'inconclusive')}
              className="input mt-0.5 block py-1 text-xs"
            >
              <option value="true_positive">True positive</option>
              <option value="false_positive">False positive</option>
              <option value="inconclusive">Inconclusive</option>
            </select>
          </label>
          <label className="text-[10px] uppercase tracking-wider text-muted-foreground flex-1 min-w-48">
            Reason (required)
            <input
              aria-label="Disposition reason"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              maxLength={2000}
              placeholder="Why this classification is justified"
              className="input mt-0.5 block w-full py-1 text-xs"
            />
          </label>
          <label className="text-[10px] uppercase tracking-wider text-muted-foreground flex-1 min-w-48">
            Evidence JSON (optional)
            <input
              aria-label="Disposition evidence JSON"
              value={evidenceText}
              onChange={(e) => setEvidenceText(e.target.value)}
              placeholder='{"ticket":"CHG-1234"}'
              className="input mt-0.5 block w-full py-1 text-xs font-mono"
            />
          </label>
          <button type="submit" disabled={mut.isPending} className="btn btn-primary py-1 px-2 text-xs">
            {mut.isPending ? 'Saving…' : 'Save triage classification'}
          </button>
        </form>
      ) : (
        <p className="mt-1 text-[11px] text-muted-foreground">Read-only: changing disposition requires analyst or admin (triage permission).</p>
      )}
      {error && <p role="alert" data-testid="disposition-error" className="mt-2 text-xs text-red-300">{error}</p>}
      {notice && <p role="status" data-testid="disposition-notice" className="mt-2 text-xs text-[hsl(var(--severity-ok))]">{notice}</p>}
    </div>
  )
}

function RemediationPanel({ alert, role }: { alert: any; role?: string }) {
  const qc = useQueryClient()
  const [reasons, setReasons] = useState<Record<number, string>>({})
  const [verifyOutcomes, setVerifyOutcomes] = useState<Record<number, 'attested' | 'failed'>>({})
  const [verifyReasons, setVerifyReasons] = useState<Record<number, string>>({})
  const [verifyObservedStates, setVerifyObservedStates] = useState<Record<number, string>>({})
  const [verifyMethods, setVerifyMethods] = useState<Record<number, string>>({})
  const [verifyObservedAt, setVerifyObservedAt] = useState<Record<number, string>>({})
  const [verifyEvidence, setVerifyEvidence] = useState<Record<number, string>>({})
  const [notice, setNotice] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const decideMut = useMutation({
    mutationFn: ({ remediationId, decision }: { remediationId: number; decision: 'approved' | 'rejected' }) => {
      const reason = (reasons[remediationId] || '').trim()
      return alertsAPI.decideRemediation(remediationId, reason ? { decision, reason } : { decision })
    },
    onSuccess: (res) => {
      const saved = res.data
      const info = remediationStatusInfo(saved)
      setError(null)
      setNotice(
        saved.status === 'rejected'
          ? `Remediation #${saved.id} rejected: no command executed; alert remains unresolved.`
          : `Remediation #${saved.id} decision saved: status=${saved.status} (${info.label}). ${info.resolutionSatisfied ? 'Outcome is already resolution-satisfied.' : 'Alert remains unresolved until an execution ACK followed by a valid operator attestation (or technical verification).'}`,
      )
      setReasons(prev => {
        const next = { ...prev }
        delete next[saved.id]
        return next
      })
      qc.invalidateQueries({ queryKey: ['alerts'] })
      qc.invalidateQueries({ queryKey: ['alert-detail', alert.id] })
      qc.invalidateQueries({ queryKey: ['remediations'] })
    },
    onError: (err: unknown) => {
      setNotice(null)
      setError(apiErrorMessage(err))
    },
  })
  const verifyMut = useMutation({
    mutationFn: ({ remediationId, outcome, reason, evidence }: { remediationId: number; outcome: 'attested' | 'failed'; reason: string; evidence?: Record<string, unknown> }) =>
      alertsAPI.verifyRemediation(remediationId, { outcome, reason, ...(evidence ? { evidence } : {}) }),
    onSuccess: (res, vars) => {
      const saved = res.data
      const verification = saved?.verification
      const outcome = verification?.outcome || vars.outcome
      const fields = remediationVerificationFields(saved)
      setError(null)
      setNotice(
        `Remediation #${vars.remediationId} outcome recorded by operator attestation: ${outcome} `
        + `(status=${fields.status}, verified=${String(fields.verified)}, attested=${String(fields.attested)}, `
        + `resolution_satisfied=${String(fields.resolutionSatisfied)}, verification_basis=${fields.verificationBasis || 'none'}${verification?.idempotent ? ', identical replay' : ''}). `
        + 'This is an operator-recorded attestation, not a device verification. Audit: remediation_outcome_'
        + `${outcome}.`,
      )
      const clear = <T,>(prev: Record<number, T>): Record<number, T> => {
        const next = { ...prev }
        delete next[vars.remediationId]
        return next
      }
      setVerifyReasons(clear)
      setVerifyObservedStates(clear)
      setVerifyMethods(clear)
      setVerifyObservedAt(clear)
      setVerifyEvidence(clear)
      qc.invalidateQueries({ queryKey: ['alerts'] })
      qc.invalidateQueries({ queryKey: ['alert-detail', alert.id] })
      qc.invalidateQueries({ queryKey: ['remediations'] })
    },
    onError: (err: unknown) => {
      setNotice(null)
      setError(apiErrorMessage(err))
    },
  })
  const remediations = Array.isArray(alert.remediations) ? alert.remediations : null
  const roleNorm = String(role || '').trim().toLowerCase()
  const canAttest = hasAnyPerm(role, 'triage')

  function submitVerification(remediation: any) {
    const remediationId = remediation.id as number
    const status = String(remediation.status || '').trim().toLowerCase()
    const target = typeof remediation.target === 'string' ? remediation.target.trim() : ''
    const canAttested = canVerifyRemediation(status, 'attested') && Boolean(target)
    const canFailed = canVerifyRemediation(status, 'failed')
    const outcome: 'attested' | 'failed' = verifyOutcomes[remediationId]
      || (canAttested ? 'attested' : 'failed')
    const reason = (verifyReasons[remediationId] || '').trim()
    if (reason.length < 3) {
      setNotice(null)
      setError('Verification reason is required (at least 3 characters after redaction).')
      return
    }
    let extraEvidence: Record<string, unknown> = {}
    const evidenceText = (verifyEvidence[remediationId] || '').trim()
    if (evidenceText) {
      try {
        const parsed = JSON.parse(evidenceText)
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          setNotice(null)
          setError('Additional evidence must be a JSON object, for example {"ticket":"CHG-1234"}.')
          return
        }
        extraEvidence = parsed as Record<string, unknown>
      } catch {
        setNotice(null)
        setError('Additional evidence is not valid JSON. Use an object, for example {"ticket":"CHG-1234"}.')
        return
      }
    }
    let evidence: Record<string, unknown> | undefined
    if (outcome === 'attested') {
      if (!target) {
        setNotice(null)
        setError('Positive operator attestation requires a non-empty remediation target returned by the API.')
        return
      }
      const observedState = (verifyObservedStates[remediationId] || '').trim()
      const method = (verifyMethods[remediationId] || '').trim()
      const observedAt = (verifyObservedAt[remediationId] || '').trim()
      if (!observedState) {
        setNotice(null)
        setError('Observed state is required for an operator attestation (evidence.observed_state).')
        return
      }
      if (!method) {
        setNotice(null)
        setError('Verification method is required for an operator attestation (evidence.method).')
        return
      }
      if (!observedAt) {
        setNotice(null)
        setError('Observed-at time is required for an operator attestation (evidence.observed_at, ISO-8601 with timezone).')
        return
      }
      if (Number.isNaN(new Date(observedAt).getTime()) || !/(Z|[+-]\d{2}:\d{2})$/i.test(observedAt)) {
        setNotice(null)
        setError('Observed-at must be an ISO-8601 timestamp with timezone, for example 2026-12-27T18:30:00+00:00.')
        return
      }
      evidence = {
        ...extraEvidence,
        target,
        observed_state: observedState,
        method,
        observed_at: observedAt,
        ...(typeof alert.id === 'number' ? { alert_id: alert.id } : {}),
        remediation_id: remediationId,
      }
    } else if (!canFailed) {
      setNotice(null)
      setError(`Attestation is not available for remediation status=${status || 'unknown'}: an execution ACK (or failed execution attempt) is required first.`)
      return
    } else if (Object.keys(extraEvidence).length > 0) {
      evidence = { ...extraEvidence, ...(target ? { target } : {}), ...(typeof alert.id === 'number' ? { alert_id: alert.id } : {}), remediation_id: remediationId }
    }
    setNotice(null)
    setError(null)
    verifyMut.mutate({ remediationId, outcome, reason, ...(evidence ? { evidence } : {}) })
  }

  return (
    <div className="mt-3 pt-3 border-t border-[hsl(var(--border))]" data-testid="alert-remediation">
      <p className="text-[hsl(var(--muted-foreground))] text-xs uppercase tracking-wider mb-1">Remediation actions — technical verification and operator attestation are shown separately (verified vs attested)</p>
      {remediations === null ? (
        <p className="text-xs text-muted-foreground">Remediation detail not loaded — outcome stays not verified.</p>
      ) : remediations.length === 0 ? (
        <p data-testid="alert-no-remediation" className="text-xs text-muted-foreground">
          No remediation actions recorded — outcome not verified.
        </p>
      ) : (
        <ul aria-label="Remediation actions" className="space-y-1">
          {remediations.map((r: any, idx: number) => {
            const fields = remediationVerificationFields(r)
            const info = remediationStatusInfo(r)
            const required = remediationRequiredApprover(r.action)
            const canDecide = canDecideApproval(role, required.role)
            const isPending = String(r.status || '').trim().toLowerCase() === 'pending_approval'
            const statusKey = fields.status
            const target = typeof r.target === 'string' ? r.target.trim() : ''
            const canRecordAttested = canVerifyRemediation(statusKey, 'attested') && Boolean(target)
            const canRecordFailed = canVerifyRemediation(statusKey, 'failed')
            const canRecordOutcome = !fields.verified && !fields.attested && (canRecordAttested || canRecordFailed)
            const selectedOutcome = verifyOutcomes[r.id] || (canRecordAttested ? 'attested' : 'failed')
            const outcomeOptions = [...(canRecordAttested ? ['attested'] : []), ...(canRecordFailed ? ['failed'] : [])]
            const disabledReason = canDecide
              ? ''
              : `Approval disabled: required role ${required.role}${required.role === 'admin' ? ' (admin only)' : ' or admin'}; your role is ${roleNorm || 'unknown'}.`
            const toneClass = info.tone === 'verified'
              ? 'text-emerald-400'
              : info.tone === 'attested'
                ? 'text-violet-300'
                : info.tone === 'rejected' || info.tone === 'failed'
                  ? 'text-red-400'
                  : info.tone === 'completed'
                    ? 'text-sky-300'
                    : 'text-amber-300'
            return (
              <li key={r.id ?? idx} className="flex flex-wrap items-center gap-2 bg-[hsl(var(--background))] rounded p-2 text-xs">
                <span className="font-mono text-foreground">{r.action || 'action'} → {r.target || 'no target'}</span>
                <span
                  data-testid={`remediation-outcome-badge-${r.id}`}
                  className={cn('badge', fields.verified ? 'badge-ok' : fields.attested ? 'badge-info' : 'severity-badge-medium')}
                >
                  {fields.verified ? 'Technically verified' : fields.attested ? 'Operator-attested' : 'Not verified'}
                </span>
                <span className="font-mono text-muted-foreground">status={r.status || 'unknown'}</span>
                <span data-testid={`remediation-status-${r.id}`} className={cn('text-[11px] font-semibold', toneClass)}>
                  {info.label}
                </span>
                <span data-testid={`remediation-verification-fields-${r.id}`} className="font-mono text-[11px] text-muted-foreground">
                  verified={String(fields.verified)} · attested={String(fields.attested)} · resolution_satisfied={String(fields.resolutionSatisfied)} · verification_basis={fields.verificationBasis || 'none'}
                </span>
                <span className="text-muted-foreground">{r.executed_at ? formatTimestampFull(r.executed_at) : 'not executed'}</span>
                {r.details && <span className="w-full text-[11px] text-muted-foreground">{r.details}</span>}
                {fields.verified && (
                  <p data-testid={`remediation-technical-note-${r.id}`} className="w-full text-[11px] text-emerald-300/90">
                    Independently verified on device: resolution_satisfied=true, basis=independent_technical. This state is reserved to technical verification, not to operator attestation.
                  </p>
                )}
                {fields.attested && (
                  <p data-testid={`remediation-attested-note-${r.id}`} className="w-full text-[11px] text-violet-300/90">
                    Operator-attested: resolution_satisfied={String(fields.resolutionSatisfied)}, basis=operator_attestation. Human attestation is not a device-side verification and is not shown as “verified”.
                  </p>
                )}
                {canRecordOutcome && (
                  <div data-testid={`remediation-verify-controls-${r.id}`} className="mt-1 w-full rounded border border-violet-500/25 bg-violet-500/5 p-2 space-y-2">
                    <p className="text-[11px] text-muted-foreground">
                      <span className="font-semibold text-foreground">Operator attestation</span> — human-recorded outcome, not a device-side verification.
                      A positive attestation is saved by the backend as operator_attested (attested=true, verified=false, resolution_satisfied=true, basis=operator_attestation) only with target-bound, fresh evidence. Failed attestations record an attempted remediation that did not reach the observed state.
                    </p>
                    <p className="text-[11px] text-muted-foreground">
                      Target (from API): <span data-testid={`remediation-target-${r.id}`} className="font-mono text-foreground">{target || 'not reported'}</span>
                      {!target && ' — positive attestation unavailable without a target.'}
                    </p>
                    {canAttest ? (
                      <div className="space-y-2">
                        <div className="flex flex-wrap items-end gap-2">
                          <label className="text-[10px] uppercase tracking-wider text-muted-foreground">
                            Outcome
                            <select
                              aria-label={`Attestation outcome for remediation ${r.id}`}
                              value={selectedOutcome}
                              onChange={e => setVerifyOutcomes(prev => ({ ...prev, [r.id]: e.target.value as 'attested' | 'failed' }))}
                              className="input mt-0.5 block py-1 text-xs"
                            >
                              {outcomeOptions.includes('attested') && <option value="attested">Attested — observed state matches target (operator attestation)</option>}
                              {outcomeOptions.includes('failed') && <option value="failed">Failed — observed outcome not achieved</option>}
                            </select>
                          </label>
                          <label className="text-[10px] uppercase tracking-wider text-muted-foreground flex-1 min-w-48">
                            Reason (required)
                            <input
                              aria-label={`Verification reason for remediation ${r.id}`}
                              value={verifyReasons[r.id] || ''}
                              onChange={e => setVerifyReasons(prev => ({ ...prev, [r.id]: e.target.value }))}
                              maxLength={500}
                              placeholder="Why is this attestation justified?"
                              className="input mt-0.5 block w-full py-1 text-xs"
                            />
                          </label>
                        </div>
                        {selectedOutcome === 'attested' && (
                          <div className="grid gap-2 sm:grid-cols-3">
                            <label className="text-[10px] uppercase tracking-wider text-muted-foreground">
                              Observed state (required)
                              <input
                                aria-label={`Observed state for remediation ${r.id}`}
                                value={verifyObservedStates[r.id] || ''}
                                onChange={e => setVerifyObservedStates(prev => ({ ...prev, [r.id]: e.target.value }))}
                                placeholder="e.g. process no longer running"
                                className="input mt-0.5 block w-full py-1 text-xs"
                              />
                            </label>
                            <label className="text-[10px] uppercase tracking-wider text-muted-foreground">
                              Method (required)
                              <input
                                aria-label={`Verification method for remediation ${r.id}`}
                                value={verifyMethods[r.id] || ''}
                                onChange={e => setVerifyMethods(prev => ({ ...prev, [r.id]: e.target.value }))}
                                placeholder="e.g. EDR console check"
                                className="input mt-0.5 block w-full py-1 text-xs"
                              />
                            </label>
                            <label className="text-[10px] uppercase tracking-wider text-muted-foreground">
                              Observed at (ISO with timezone, fresh)
                              <input
                                aria-label={`Observed at timestamp for remediation ${r.id}`}
                                value={verifyObservedAt[r.id] || ''}
                                onChange={e => setVerifyObservedAt(prev => ({ ...prev, [r.id]: e.target.value }))}
                                placeholder="2026-12-27T18:30:00+00:00"
                                className="input mt-0.5 block w-full py-1 text-xs font-mono"
                              />
                            </label>
                          </div>
                        )}
                        <label className="block text-[10px] uppercase tracking-wider text-muted-foreground">
                          Additional evidence JSON (optional)
                          <input
                            aria-label={`Additional verification evidence JSON for remediation ${r.id}`}
                            value={verifyEvidence[r.id] || ''}
                            onChange={e => setVerifyEvidence(prev => ({ ...prev, [r.id]: e.target.value }))}
                            placeholder='{"ticket":"CHG-1234"}'
                            className="input mt-0.5 block w-full py-1 text-xs font-mono"
                          />
                        </label>
                        <div className="flex flex-wrap items-center gap-2">
                          <button
                            type="button"
                            data-testid={`remediation-verify-${r.id}`}
                            aria-label={`Record operator outcome for remediation ${r.id}`}
                            disabled={verifyMut.isPending || outcomeOptions.length === 0}
                            title={target || selectedOutcome === 'failed' ? 'Record the operator-attested outcome (not a device verification)' : 'Positive attestation needs a remediation target'}
                            onClick={() => submitVerification(r)}
                            className="btn btn-primary py-1 px-2 text-xs"
                          >
                            {verifyMut.isPending ? 'Recording…' : 'Record operator outcome'}
                          </button>
                          <span className="text-[11px] text-muted-foreground">Recorded fields: verified=false, attested=true/false, verification_basis=operator_attestation or null.</span>
                        </div>
                        <p data-testid={`remediation-attestation-note-${r.id}`} className="text-[11px] text-muted-foreground">
                          Your role: <span className="font-mono text-foreground">{roleNorm || 'unknown'}</span> — allowed to record operator attestation (triage permission).
                        </p>
                      </div>
                    ) : (
                      <p data-testid={`remediation-attestation-readonly-${r.id}`} className="text-[11px] text-muted-foreground">
                        Read-only: recording an operator attestation requires analyst or admin (triage permission). Your role is {roleNorm || 'unknown'}.
                      </p>
                    )}
                  </div>
                )}
                {!canRecordOutcome && !fields.verified && !fields.attested && (
                  <p data-testid={`remediation-verify-blocked-${r.id}`} className="w-full text-[11px] text-muted-foreground">
                    Operator attestation not available for status={r.status || 'unknown'}: an execution ACK (or failed execution attempt) is required first.
                  </p>
                )}
                {fields.verified && !fields.resolutionSatisfied && (
                  <p data-testid={`remediation-not-satisfied-${r.id}`} className="w-full text-[11px] text-amber-300">
                    API flags are inconsistent: verified=true but resolution_satisfied=false. Resolve remains blocked.
                  </p>
                )}
                {fields.attested && !fields.resolutionSatisfied && (
                  <p data-testid={`remediation-not-satisfied-${r.id}`} className="w-full text-[11px] text-amber-300">
                    API flags are inconsistent: attested=true but resolution_satisfied=false. Resolve remains blocked.
                  </p>
                )}
                {isPending && (
                  <div data-testid={`remediation-approval-controls-${r.id}`} className="mt-1 w-full rounded border border-amber-500/25 bg-amber-500/5 p-2 space-y-2">
                    <p data-testid={`remediation-required-role-${r.id}`} className="text-[11px] text-muted-foreground">
                      Required role: <span className="font-mono text-foreground">{required.role}</span>
                      {required.role === 'analyst' ? ' (admin always allowed)' : ' (admin only)'}
                      {' · '}{required.basis}
                    </p>
                    <p data-testid={`remediation-role-note-${r.id}`} className="text-[11px] text-muted-foreground">
                      Your role: <span className="font-mono text-foreground">{roleNorm || 'unknown'}</span>
                      {canDecide ? ' — allowed to decide.' : ` — ${disabledReason}`}
                    </p>
                    <label className="block text-[10px] uppercase tracking-wider text-muted-foreground">
                      Reason for remediation #{r.id} (optional, max 500)
                      <textarea
                        aria-label={`Reason for remediation ${r.id}`}
                        value={reasons[r.id] || ''}
                        onChange={e => setReasons(prev => ({ ...prev, [r.id]: e.target.value }))}
                        maxLength={500}
                        rows={2}
                        placeholder="Why this decision is justified"
                        className="input mt-0.5 block w-full py-1 text-xs"
                      />
                    </label>
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        data-testid={`remediation-approve-${r.id}`}
                        aria-label={`Approve remediation #${r.id}`}
                        disabled={!canDecide || decideMut.isPending}
                        title={canDecide ? 'Approve and queue the command (still not verified)' : disabledReason}
                        onClick={() => decideMut.mutate({ remediationId: r.id, decision: 'approved' })}
                        className="btn btn-primary py-1 px-2 text-xs"
                      >
                        Approve
                      </button>
                      <button
                        type="button"
                        data-testid={`remediation-reject-${r.id}`}
                        aria-label={`Reject remediation #${r.id}`}
                        disabled={!canDecide || decideMut.isPending}
                        title={canDecide ? 'Reject without sending any command' : disabledReason}
                        onClick={() => decideMut.mutate({ remediationId: r.id, decision: 'rejected' })}
                        className="btn btn-ghost py-1 px-2 text-xs border border-[hsl(var(--border))]"
                      >
                        Reject
                      </button>
                      {!canDecide && <span className="text-[11px] text-amber-300">{disabledReason}</span>}
                    </div>
                  </div>
                )}
              </li>
            )
          })}
        </ul>
      )}
      {notice && <p role="status" data-testid="remediation-approval-notice" className="mt-2 text-xs text-[hsl(var(--severity-ok))]">{notice}</p>}
      {error && <p role="alert" data-testid="remediation-approval-error" className="mt-2 text-xs text-red-300">{error}</p>}
      <p className="mt-2 text-[11px] text-[hsl(var(--muted-foreground))]">
        Remediation approval required role is derived from the canonical action classification because the remediation object exposes no required_approver field; the audit entry records required_approver. Approval queues a command. An agent execution ACK proves execution only; resolve is accepted only when every remediation has resolution_satisfied=true (technical verification: verified=true, or operator attestation: attested=true). Operator attestation is human evidence bound to the remediation target, not a device-side verification; the alert detail shows verified, attested, resolution_satisfied and verification_basis from the API.
      </p>
    </div>
  )
}

export default function AlertsTable() {
  const qc = useQueryClient()
  const userRole = useAppStore(state => state.user?.role)
  const hasTriagePermission = hasAnyPerm(userRole, 'triage')
  const [expandedId, setExpandedId] = useState<number | null>(null)
  const [search, setSearch] = useState('')
  const [filterSeverity, setFilterSeverity] = useState<string>('ALL')
  const [filterResolved, setFilterResolved] = useState<string>('UNRESOLVED')
  const [resolveFeedback, setResolveFeedback] = useState<string | null>(null)
  const [focusedId, setFocusedId] = useState<number | null>(null)
  const [lastResolved, setLastResolved] = useState<{ id: number; resolved: boolean } | null>(null)
  const [resolveError, setResolveError] = useState<string | null>(null)
  const [page, setPage] = useState(0)
  const rowRefs = useRef<Map<number, HTMLButtonElement>>(new Map())

  const ALERTS_PAGE_SIZE = 50
  const { data: alerts = [], isLoading, isFetching, isError, refetch, dataUpdatedAt } = useQuery({
    queryKey: ['alerts', filterSeverity, filterResolved, page],
    queryFn: () => alertsAPI.getAlerts({
      severity: filterSeverity !== 'ALL' ? filterSeverity : undefined,
      is_resolved: filterResolved === 'RESOLVED' ? true : filterResolved === 'UNRESOLVED' ? false : undefined,
      skip: page * ALERTS_PAGE_SIZE,
      limit: ALERTS_PAGE_SIZE,
    }).then(r => r.data?.items ?? r.data ?? []),
    refetchInterval: 20000,
  })

  const { data: activeAlert = null, isLoading: detailLoading } = useQuery({
    queryKey: ['alert-detail', expandedId],
    queryFn: () => alertsAPI.getAlert(expandedId as number).then(r => r.data),
    enabled: expandedId !== null,
    refetchInterval: expandedId !== null ? 15000 : false,
  })

  // Resolve/open is confirmed by the backend only: no optimistic row removal or
  // counter change, so the UI never shows "resolved" before Brain accepts it.
  const resolveMut = useMutation({
    mutationFn: ({ id, resolved }: { id: number; resolved: boolean }) =>
      alertsAPI.resolveAlert(id, resolved),
    onMutate: () => {
      setResolveError(null)
    },
    onSuccess: (res, { id, resolved }) => {
      const data = res?.data
      setLastResolved({ id, resolved })
      if (!resolved) {
        setResolveFeedback('Alert re-opened — similar detections can appear again.')
        return
      }
      const days = data?.triage_muted_seconds
        ? Math.round(data.triage_muted_seconds / 86400)
        : 0
      const killed = data?.process_killed
      const parts = ['Marked resolved. Triage state only — resolve is not a remediation outcome.']
      if (days > 0) parts.push(`Similar alerts muted ~${days} days on this host.`)
      if (killed) parts.push('Legacy process_killed flag is set — not verified remediation.')

      setResolveFeedback(parts.join(' '))
    },
    onError: (error: unknown) => {
      setResolveError(apiDetail(error) || 'Resolve was not accepted by the backend; the alert remains unresolved. Reload and retry.')
    },
    onSettled: () => {
      qc.invalidateQueries({ queryKey: ['alerts'] })
      qc.invalidateQueries({ queryKey: ['stats'] })
    },
  })

  const resolveAllMut = useMutation({
    mutationFn: () => alertsAPI.resolveAll(),
    onMutate: () => {
      setResolveError(null)
    },
    onError: (error: unknown) => {
      setResolveError(apiDetail(error) || 'Bulk resolve was not accepted by the backend.')
    },
    onSuccess: (res) => {
      const n = res?.data?.resolved
      const detail = res?.data?.detail
      setResolveFeedback(
        typeof detail === 'string' && detail
          ? detail
          : (typeof n === 'number'
            ? `Resolved ${n} alerts. Alerts with unverified remediation stay open.`
            : 'Bulk resolve accepted. Alerts with unverified remediation stay open.')
      )
    },
    onSettled: () => {
      qc.invalidateQueries({ queryKey: ['alerts'] })
      qc.invalidateQueries({ queryKey: ['stats'] })
    },
  })

  const deleteAllMut = useMutation({
    mutationFn: () => alertsAPI.deleteAll(),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['alerts'] }),
  })

  const filtered = (alerts as any[]).filter(a => {
    if (!search) return true
    const q = search.toLowerCase()
    return (
      (a.process_name ?? '').toLowerCase().includes(q) ||
      (a.description ?? '').toLowerCase().includes(q) ||
      (a.mitre_tactic_name ?? '').toLowerCase().includes(q)
    )
  })
  const activeId = focusedId !== null && filtered.some(a => a.id === focusedId)
    ? focusedId
    : filtered[0]?.id ?? null

  const SEVERITIES = ['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
  const RESOLVED_FILTERS = [
    { value: 'UNRESOLVED', label: 'Unresolved' },
    { value: 'RESOLVED', label: 'Resolved' },
    { value: 'ALL', label: 'All' },
  ]

  return (
    <div className="space-y-5 animate-slide-in">
      {/* Header */}
      <div className="flex items-end justify-between">
        <div>
          <h1 className="text-2xl font-bold text-foreground flex items-center gap-2">
            <AlertTriangle size={20} className="text-red-400" /> Alerts
          </h1>
          <p className="text-sm text-[hsl(var(--muted-foreground))] mt-0.5">{filtered.length} matching alerts</p>
        </div>
        <div className="flex gap-2">
          <button
            onClick={() => refetch()}
            disabled={isFetching}
            className="btn btn-ghost"
            aria-label="Refresh alerts"
            title="Refresh alerts"
          >
            <RefreshCw size={14} className={isFetching ? 'animate-spin' : undefined} />
          </button>
          <PermissionGate perms={['triage', 'rules']} mode="hide">
            <button
              onClick={() => { if (confirm('Resolve all unresolved alerts?')) resolveAllMut.mutate() }}
              disabled={resolveAllMut.isPending}
              className="btn btn-ghost disabled:opacity-50"
            >
              <CheckCircle2 size={14} className={resolveAllMut.isPending ? 'animate-pulse' : undefined} />
              {resolveAllMut.isPending ? 'Resolving…' : 'Resolve All'}
            </button>
          </PermissionGate>
          <PermissionGate perms={['manage']} mode="hide">
            <button
              onClick={() => { if (confirm('Delete ALL alerts? This is irreversible.')) deleteAllMut.mutate() }}
              className="btn btn-danger"
            >
              <Trash2 size={14} /> Clear
            </button>
          </PermissionGate>
        </div>
      </div>

      {isError && (alerts as unknown[]).length > 0 ? (
        <StaleBanner detail={staleDetail(dataUpdatedAt)} onRetry={() => refetch()} />
      ) : isError ? (
        <ErrorState message="Alerts could not be loaded. Showing the last known data if available." onRetry={() => refetch()} />
      ) : null}
      {!hasTriagePermission && <PermissionDeniedState required="triage (analyst or admin)" />}
      {(resolveMut.isError || resolveAllMut.isError) && (
        <div className="rounded-lg border border-red-500/20 bg-red-500/5 px-3 py-2 text-xs text-red-300">
          {resolveError || 'The change could not be saved. The alert state was restored.'}
        </div>
      )}
      {resolveFeedback && (
        <div role="status" aria-live="polite" className="flex items-center justify-between gap-3 rounded-lg border border-[hsl(var(--severity-ok)/0.35)] bg-[hsl(var(--severity-ok)/0.08)] px-3 py-2 text-xs">
          <span>{resolveFeedback}</span>
          <span className="flex items-center gap-2">
            {lastResolved?.resolved && (
              <button
                type="button"
                onClick={() => resolveMut.mutate({ id: lastResolved.id, resolved: false })}
                className="btn btn-ghost py-1 px-2 text-xs"
              >
                Undo
              </button>
            )}
            <button type="button" onClick={() => setResolveFeedback(null)} className="text-muted-foreground hover:text-foreground">
              Dismiss
            </button>
          </span>
        </div>
      )}

      <p className="text-xs text-muted-foreground">
        Keyboard triage: ↑/↓ select a row · Enter reads the evidence · R resolves/reopens · U undoes the last resolve.
      </p>

      {/* Filters */}
      <div className="card p-4 flex flex-wrap gap-3 items-center">
        <div className="relative flex-1 min-w-48">
          <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-[hsl(var(--muted-foreground))]" />
          <input
            className="input pl-9"
            placeholder="Search by process, description, MITRE…"
            value={search}
            onChange={e => { setSearch(e.target.value); setPage(0) }}
          />
        </div>

        <div className="flex gap-1" role="group" aria-label="Filter by severity">
          {SEVERITIES.map(s => (
            <button
              key={s}
              type="button"
              aria-pressed={filterSeverity === s}
              onClick={() => { setFilterSeverity(s); setPage(0) }}
              className={cn(
                'px-3 py-1 rounded text-xs font-semibold uppercase border transition-all',
                filterSeverity === s
                  ? s === 'ALL' ? 'bg-secondary border-border text-foreground' : cn(severityBadge(s))
                  : 'border-transparent text-muted-foreground hover:border-border'
              )}
            >
              {s}
            </button>
          ))}
        </div>

        <div className="flex gap-1" role="group" aria-label="Filter by resolution">
          {RESOLVED_FILTERS.map(f => (
            <button
              key={f.value}
              type="button"
              aria-pressed={filterResolved === f.value}
              onClick={() => { setFilterResolved(f.value); setPage(0) }}
              className={cn(
                'px-3 py-1 rounded text-xs font-medium border transition-all',
                filterResolved === f.value
                  ? 'bg-secondary border-border text-foreground'
                  : 'border-transparent text-muted-foreground hover:border-border'
              )}
            >
              {f.label}
            </button>
          ))}
        </div>
      </div>

      {/* Table */}
      <div className="card overflow-hidden">
        {isLoading ? (
          <LoadingState label="Loading alerts…" />
        ) : isError && filtered.length === 0 ? (
          <div className="p-6">
            <ErrorState message="Alerts could not be loaded. This is an error, not an empty queue." onRetry={() => refetch()} />
          </div>
        ) : filtered.length === 0 ? (
          <EmptyState title="No alerts matching current filters." hint="Change the severity/resolution filter or clear the search." />
        ) : (
          <div className="divide-y divide-border">
            {filtered.map((alert: any, rowIndex: number) => {
              const viewAlert = expandedId === alert.id && activeAlert && activeAlert.id === alert.id
                ? { ...alert, ...activeAlert }
                : alert
              return (
              <div key={alert.id} className="group">
                <div
                  className={cn(
                    'flex items-center gap-2 px-4 py-3 transition-colors hover:bg-secondary',
                    alert.is_resolved && 'opacity-60'
                  )}
                >
                  <button
                    type="button"
                    ref={el => {
                      if (el) rowRefs.current.set(alert.id, el)
                      else rowRefs.current.delete(alert.id)
                    }}
                    aria-expanded={expandedId === alert.id}
                    aria-controls={`alert-detail-${alert.id}`}
                    aria-label={`${alert.process_name || 'Unknown process'} alert ${alert.id}`}
                    tabIndex={activeId === alert.id ? 0 : -1}
                    onClick={() => {
                      setFocusedId(alert.id)
                      setExpandedId(expandedId === alert.id ? null : alert.id)
                    }}
                    onFocus={() => setFocusedId(alert.id)}
                    onKeyDown={(event) => {
                      if (event.key === 'ArrowDown') {
                        event.preventDefault()
                        const next = filtered[rowIndex + 1]
                        if (next) { setFocusedId(next.id); rowRefs.current.get(next.id)?.focus() }
                      } else if (event.key === 'ArrowUp') {
                        event.preventDefault()
                        const prev = filtered[rowIndex - 1]
                        if (prev) { setFocusedId(prev.id); rowRefs.current.get(prev.id)?.focus() }
                      } else if (event.key === 'Home') {
                        event.preventDefault()
                        const first = filtered[0]
                        if (first) { setFocusedId(first.id); rowRefs.current.get(first.id)?.focus() }
                      } else if (event.key === 'End') {
                        event.preventDefault()
                        const last = filtered[filtered.length - 1]
                        if (last) { setFocusedId(last.id); rowRefs.current.get(last.id)?.focus() }
                      } else if (event.key === 'Escape') {
                        setExpandedId(null)
                      } else if (event.key.toLowerCase() === 'r') {
                        event.preventDefault()
                        resolveMut.mutate({ id: alert.id, resolved: !alert.is_resolved })
                      } else if (event.key.toLowerCase() === 'u' && lastResolved?.resolved) {
                        event.preventDefault()
                        resolveMut.mutate({ id: lastResolved.id, resolved: false })
                      }
                    }}
                    className="flex flex-1 min-w-0 items-center gap-3 text-left bg-transparent border-0 p-0 cursor-pointer"
                  >
                    {/* Severity */}
                    <span className={cn('badge shrink-0', severityBadge(alert.severity))}>
                      {alert.severity}
                    </span>

                    {/* Process + description */}
                    <span className="flex-1 min-w-0">
                      <span className="block text-sm font-semibold text-foreground truncate">
                        {alert.process_name || 'Unknown process'}
                      </span>
                      <span className="block text-xs text-muted-foreground truncate">
                        {alertDisplayDescription(alert)}
                      </span>
                    </span>

                    {/* MITRE */}
                    {alert.mitre_technique_id && (
                      <span className="badge badge-info shrink-0 hidden lg:inline-flex">
                        {alert.mitre_technique_id}
                      </span>
                    )}

                    {/* Collection quality: degraded sensors must be visible in triage, not assumed healthy. */}
                    {(() => {
                      const sensor = sensorHealth({
                        sensor_mode: alert.sensor_mode ?? alert.capabilities?.sensor_mode ?? alert.evidence?.provenance?.sensor_mode,
                        provenance: alert.provenance ?? alert.evidence?.provenance?.provenance,
                        quality: alert.quality ?? alert.evidence?.provenance?.quality,
                        status: alert.agent_status,
                      })
                      return (
                        <span
                          className={cn('badge shrink-0 hidden md:inline-flex', sensor.badgeClass)}
                          title={sensor.note}
                          data-testid={`alert-sensor-${alert.id}`}
                        >
                          {sensor.label}
                        </span>
                      )
                    })()}

                    {/* Time */}
                    <span className="text-xs text-muted-foreground shrink-0" title={formatTimestampFull(alert.timestamp)}>
                      {timeAgo(alert.timestamp)}
                    </span>
                  </button>

                  {/* Actions: always visible and reachable by keyboard. */}
                  <div className="flex items-center gap-1 shrink-0">
                    <PermissionGate perms={['triage']} mode="disable">
                      <button
                        type="button"
                        onClick={() => resolveMut.mutate({ id: alert.id, resolved: !alert.is_resolved })}
                        className={cn(
                          'p-1.5 rounded text-xs transition-colors border border-transparent',
                          alert.is_resolved
                            ? 'text-muted-foreground hover:text-foreground hover:bg-secondary'
                            : 'severity-text-ok hover:bg-secondary'
                        )}
                        aria-label={alert.is_resolved ? `Reopen alert ${alert.id}` : `Resolve alert ${alert.id}`}
                        title={alert.is_resolved ? 'Re-open' : 'Resolve'}
                      >
                        <CheckCircle2 size={14} aria-hidden="true" />
                      </button>
                    </PermissionGate>
                  </div>
                  {expandedId === alert.id ? <ChevronUp size={14} className="text-muted-foreground shrink-0" aria-hidden="true" /> : <ChevronDown size={14} className="text-muted-foreground shrink-0" aria-hidden="true" />}
                </div>

                {/* Expanded detail */}
                {expandedId === alert.id && (
                  <div
                    id={`alert-detail-${alert.id}`}
                    role="region"
                    aria-label={`Alert ${alert.id} details`}
                    className="px-4 pb-4 bg-secondary border-t border-border animate-fade-in"
                  >
                    <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-4 gap-4 pt-3 text-xs">
                      {[
                        ['Alert ID', viewAlert.id],
                        ['Host', viewAlert.agent_hostname || viewAlert.hostname || 'Unknown (not in API)'],
                        ['Agent ID', viewAlert.agent_id],
                        ['PID', viewAlert.pid ?? 'Not collected'],
                        ['Parent PID', viewAlert.parent_pid ?? 'Not collected'],
                        ['Parent Process', viewAlert.parent_process_name || 'Not collected'],
                        ['Process Path', viewAlert.process_path || 'Not collected'],
                        ['Event Type', viewAlert.event_type || 'Not collected'],
                        ['Rule', alertRuleInfo(viewAlert).ruleId],
                        ['Severity (impact)', viewAlert.severity],
                        ...(profileAdjustmentInfo(viewAlert) ? [
                          ['Detection profile (server-reported)', profileAdjustmentInfo(viewAlert)!.profile],
                          ['Profile adjustment applied', profileAdjustmentInfo(viewAlert)!.applied],
                          ['Original severity (before profile adjustment)', profileAdjustmentInfo(viewAlert)!.original],
                          ['Profile reason', profileAdjustmentInfo(viewAlert)!.reason],
                        ] : []),
                        ['Confidence (certainty)', alertRuleInfo(viewAlert).confidence],
                        ...(alertRuleInfo(viewAlert).severityRationale ? [['Severity rationale (evidence.explanation)', alertRuleInfo(viewAlert).severityRationale]] : []),
                        ...(alertRuleInfo(viewAlert).confidenceRationale ? [['Confidence rationale (evidence.explanation)', alertRuleInfo(viewAlert).confidenceRationale]] : []),
                        ['Analyst disposition', analystDisposition(viewAlert)],
                        ['Recommendation (API)', recommendationInfo(viewAlert)],
                        ['Remediation outcome (verified vs operator-attested)', remediationOutcome(viewAlert)],
                        ['Correlation / dedup', correlationInfo(viewAlert)],
                        ['MITRE Tactic', `${viewAlert.mitre_tactic_id ?? ''} ${viewAlert.mitre_tactic_name ?? ''}`.trim() || 'Not collected'],
                        ['MITRE Technique', `${viewAlert.mitre_technique_id ?? ''} ${viewAlert.mitre_technique_name ?? ''}`.trim() || 'Not collected'],
                        ['Timestamp (local + ISO)', formatTimestampFull(viewAlert.timestamp)],
                        ['Event / received timestamp', timestampSeparationInfo(viewAlert)],
                        ['Raw evidence link / hash', rawEvidenceInfo(viewAlert)],
                        ['Triage status', viewAlert.is_resolved ? 'Resolved (triage only)' : 'Unresolved'],
                      ].map(([k, v]) => (
                        <div key={String(k)} className="min-w-0">
                          <p className="text-[hsl(var(--muted-foreground))] uppercase tracking-wider mb-0.5">{k}</p>
                          <p className="text-foreground font-mono break-words">{String(v)}</p>
                        </div>
                      ))}
                    </div>
                    {detailLoading && expandedId === alert.id && (
                      <p role="status" data-testid="alert-detail-loading" className="mt-2 text-[11px] text-muted-foreground">
                        Loading alert detail (disposition, remediation, threat report)…
                      </p>
                    )}
                    {(() => {
                      const explanation = explanationLines(viewAlert)
                      if (!explanation) {
                        return (
                          <div className="mt-3 pt-3 border-t border-[hsl(var(--border))]">
                            <p className="text-[hsl(var(--muted-foreground))] text-xs uppercase tracking-wider mb-1">Explanation (facts / inferences / unknowns)</p>
                            <p data-testid="alert-explanation-missing" className="text-xs text-muted-foreground">
                              evidence.explanation not returned by the API — facts, inferences and unknowns are not available.
                            </p>
                          </div>
                        )
                      }
                      const rationale = alertRuleInfo(viewAlert)
                      return (
                        <div data-testid="alert-explanation" className="mt-3 pt-3 border-t border-[hsl(var(--border))] space-y-2">
                          <p className="text-[hsl(var(--muted-foreground))] text-xs uppercase tracking-wider">Explanation (evidence.explanation) — facts, inferences, unknowns</p>
                          {(rationale.severityRationale || rationale.confidenceRationale) && (
                            <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-xs">
                              {rationale.severityRationale && (
                                <div data-testid="alert-severity-rationale" className="bg-[hsl(var(--background))] rounded p-2">
                                  <p className="text-[10px] uppercase tracking-wider text-muted-foreground">Severity rationale → {String(viewAlert.severity ?? 'unknown')}</p>
                                  <p className="text-foreground">{rationale.severityRationale}</p>
                                </div>
                              )}
                              {rationale.confidenceRationale && (
                                <div data-testid="alert-confidence-rationale" className="bg-[hsl(var(--background))] rounded p-2">
                                  <p className="text-[10px] uppercase tracking-wider text-muted-foreground">Confidence rationale → {rationale.confidence}</p>
                                  <p className="text-foreground">{rationale.confidenceRationale}</p>
                                </div>
                              )}
                            </div>
                          )}
                          <div className="grid grid-cols-1 md:grid-cols-3 gap-2 text-xs">
                            <div data-testid="alert-explanation-facts" className="bg-[hsl(var(--background))] rounded p-2">
                              <p className="text-[10px] uppercase tracking-wider text-muted-foreground">Facts ({explanation.facts.length})</p>
                              {explanation.facts.length === 0 ? <p className="text-muted-foreground">No facts reported.</p> : (
                                <ul className="list-disc pl-4 space-y-1">{explanation.facts.map((line, i) => <li key={i} className="font-mono break-words">{line}</li>)}</ul>
                              )}
                            </div>
                            <div data-testid="alert-explanation-inferences" className="bg-[hsl(var(--background))] rounded p-2">
                              <p className="text-[10px] uppercase tracking-wider text-muted-foreground">Inferences ({explanation.inferences.length})</p>
                              {explanation.inferences.length === 0 ? <p className="text-muted-foreground">No inferences reported.</p> : (
                                <ul className="list-disc pl-4 space-y-1">{explanation.inferences.map((line, i) => <li key={i} className="break-words">{line}</li>)}</ul>
                              )}
                            </div>
                            <div data-testid="alert-explanation-unknowns" className="bg-[hsl(var(--background))] rounded p-2">
                              <p className="text-[10px] uppercase tracking-wider text-muted-foreground">Unknowns ({explanation.unknowns.length})</p>
                              {explanation.unknowns.length === 0 ? <p className="text-muted-foreground">No unknowns reported.</p> : (
                                <ul className="list-disc pl-4 space-y-1">{explanation.unknowns.map((line, i) => <li key={i} className="font-mono break-words">{line}</li>)}</ul>
                              )}
                            </div>
                          </div>
                          {explanation.contributors.length > 0 && (
                            <div data-testid="alert-explanation-contributors" className="bg-[hsl(var(--background))] rounded p-2 text-xs">
                              <p className="text-[10px] uppercase tracking-wider text-muted-foreground">Contributors ({explanation.contributors.length})</p>
                              <ul className="list-disc pl-4 space-y-1">{explanation.contributors.map((line, i) => <li key={i} className="font-mono break-words">{line}</li>)}</ul>
                            </div>
                          )}
                        </div>
                      )
                    })()}
                    <DispositionPanel alert={viewAlert} canTriage={hasTriagePermission} />
                    <RemediationPanel alert={viewAlert} role={userRole} />
                    <p className="mt-2 text-[11px] text-[hsl(var(--muted-foreground))]">
                      Severity describes impact if true. Confidence describes certainty. They are not the same field.
                      Resolved is a triage state, not proof that remediation succeeded. Disposition is triage classification only.
                      Real resolve criterion: every remediation must have resolution_satisfied=true (technical verification verified=true, or operator attestation attested=true); execution ACK, queued, rejected, failed or pending actions block resolve.
                    </p>
                    {(() => {
                      const quality = evidenceQuality(viewAlert)
                      return quality.warning ? (
                        <div role="status" data-testid="alert-incomplete-evidence" className="mt-2 rounded-md border border-amber-500/25 bg-amber-500/5 px-3 py-2 text-xs text-amber-200">
                          {quality.warning}
                        </div>
                      ) : null
                    })()}
                    {/* Evidenza strutturata: process, identity, network, rules,
                        provenance e prevalence sono resi come testo leggibile.
                        Mai String(oggetto) => [object Object]. */}
                    {(() => {
                      const rows = buildEvidenceRows(viewAlert)
                      if (!rows.length) return null
                      return (
                        <div className="mt-3 pt-3 border-t border-[hsl(var(--border))]">
                          <p className="text-[hsl(var(--muted-foreground))] text-xs uppercase tracking-wider mb-1">Evidence (observations)</p>
                          <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                            {rows.map(([k, v]) => (
                              <div key={k} className="bg-[hsl(var(--background))] rounded p-2">
                                <p className="text-[hsl(var(--muted-foreground))] text-[10px] uppercase tracking-wider mb-0.5">{k}</p>
                                <p className="text-foreground font-mono text-xs break-words">{v}</p>
                              </div>
                            ))}
                          </div>
                        </div>
                      )
                    })()}
                    <div className="mt-3 pt-3 border-t border-[hsl(var(--border))]">
                      <p className="text-[hsl(var(--muted-foreground))] text-xs uppercase tracking-wider mb-1">Rule inference (description)</p>
                      <p className="text-foreground text-xs">{alertDisplayDescription(viewAlert)}</p>
                    </div>
                  </div>
                )}
              </div>
            )})}
          </div>
        )}
        {!isLoading && !isError && (
          <div className="border-t border-[hsl(var(--border))]">
            <Pager page={page} pageSize={ALERTS_PAGE_SIZE} itemCount={filtered.length} onPage={setPage} testId="alerts-pager" />
          </div>
        )}
      </div>
    </div>
  )
}
