import { useEffect, useRef, useState } from 'react'
import * as Dialog from '@radix-ui/react-dialog'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { AlertTriangle, ArrowRight, Check, CheckCircle2, ChevronDown, ChevronUp, Copy, Info, RefreshCw, Search, Server, ShieldAlert, ShieldCheck, Trash2, User, X } from 'lucide-react'
import { alertsAPI, type AlertDispositionPayload } from '@/services/api'
import { PermissionGate } from '@/components/common/PermissionGate'
import { EmptyState, ErrorState, LoadingState, Pager, PermissionDeniedState, StaleBanner } from '@/components/common/PageState'
import { alertHost, alertMitreTag, alertUser, analystDisposition, anomalyInfo, canDecideApproval, canVerifyRemediation, correlationInfo, dedupInfo, dispositionLabel, dispositionOf, evidenceQuality, fieldAvailability, formatTimestampFull, isStatisticalAnomaly, prevalenceInfo, rawEvidenceInfo, recommendationInfo, remediationOutcome, remediationRequiredApprover, remediationStatusInfo, remediationVerificationFields, sensorHealth, sentinelVerdictInfo, sentinelVerdictLines, signatureState, staleDetail, timestampSeparationInfo } from '@/lib/alertQuality'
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

const ACTIVE_RISK_DETAIL_PREFIX = 'Cannot resolve alert with active risk:'

function parseActiveRiskDetail(detail: string): string[] | null {
  if (!detail.startsWith(ACTIVE_RISK_DETAIL_PREFIX)) return null
  const rest = detail.slice(ACTIVE_RISK_DETAIL_PREFIX.length).trim()
  const head = rest.split('.')[0] || ''
  return head.split(',').map(signal => signal.trim()).filter(Boolean)
}

function alertDisplayDescription(alert: any): string {
  const raw = String(alert?.description || '')
  // Alert storici (pre-fix) appendono metadati al testo (` | Reason:`, ` | Confidence=`, ` | Prevalence`).
  // La UI mostra la descrizione pulita dalla regola; i dettagli sono nei campi strutturati.
  const rules = Array.isArray(alert?.evidence?.rules)
    ? alert.evidence.rules.filter(isObject)
    : []
  const fromRules = rules.map((r: any) => scalarText(r.description)).filter(Boolean)
  if (fromRules.length) return fromRules.join(' | ')
  const markers = [' | Reason:', ' | Confidence=', ' | Rule=', ' | TrustedSigned=', ' | Prevalence', ' | Lineage=']
  let clean = raw
  for (const marker of markers) {
    const idx = clean.indexOf(marker)
    if (idx > 0) clean = clean.slice(0, idx)
  }
  return clean.trim()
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
  const network = isObject(ev.network) ? ev.network : null
  const provenance = isObject(ev.provenance) ? ev.provenance : null
  const prevalence = isObject(ev.prevalence) ? ev.prevalence : null
  const sxContext = isObject(ev.context) ? ev.context : null

  // Processo, path, utente, comando, firma e hash sono nel Summary Header e nel
  // lineage della tab Investigation: l'Evidence (observations) resta dedicata
  // ai segnali non gia' mostrati, senza duplicazioni.
  const hasProcessEvidence = Boolean(
    proc || typeof ev.process === 'string' || ev.command_line || ev.user || ev.pid != null
  )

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

function CopyButton({ value, label }: { value: string; label: string }) {
  const [copied, setCopied] = useState(false)
  async function copy() {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(value)
      } else {
        const area = document.createElement('textarea')
        area.value = value
        area.style.position = 'fixed'
        area.style.opacity = '0'
        document.body.appendChild(area)
        area.select()
        document.execCommand('copy')
        area.remove()
      }
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1500)
    } catch {
      setCopied(false)
    }
  }
  return (
    <button
      type="button"
      onClick={copy}
      aria-label={copied ? `${label} copied` : `Copy ${label}`}
      title={copied ? 'Copied' : `Copy ${label}`}
      data-testid={`copy-${label.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`}
      className="inline-flex shrink-0 items-center justify-center rounded p-1 text-muted-foreground hover:bg-[hsl(var(--card))] hover:text-foreground transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400/60"
    >
      {copied ? <Check size={12} aria-hidden="true" /> : <Copy size={12} aria-hidden="true" />}
      <span className="sr-only" role="status">{copied ? `${label} copied to clipboard` : ''}</span>
    </button>
  )
}

function LongValue({ text, label, copyable = true, className }: { text: string; label: string; copyable?: boolean; className?: string }) {
  return (
    <span className={cn('flex min-w-0 items-start gap-1', className)}>
      <span className="min-w-0 flex-1 break-words [overflow-wrap:anywhere] font-mono text-foreground" title={text}>{text}</span>
      {copyable && text && text !== '—' && !/^(N\/A|Not collected|Not reported|Not applicable)/i.test(text) && (
        <CopyButton value={text} label={label} />
      )}
    </span>
  )
}

function Hint({ text, label = 'More information' }: { text: string; label?: string }) {
  return (
    <span className="group/hint relative inline-flex align-middle" tabIndex={0} aria-label={`${label}: ${text}`}>
      <Info size={12} aria-hidden="true" className="text-muted-foreground" />
      <span
        role="tooltip"
        className="pointer-events-none absolute left-1/2 top-full z-40 mt-1 hidden w-60 max-w-[calc(100vw-2rem)] -translate-x-1/2 rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--popover))] p-2 text-[11px] font-normal normal-case tracking-normal text-foreground shadow-lg group-hover/hint:block group-focus-visible/hint:block"
      >
        {text}
      </span>
    </span>
  )
}

function ConfirmDialog({
  open,
  onOpenChange,
  title,
  description,
  children,
  confirmLabel,
  tone = 'primary',
  busy = false,
  requireText,
  reasonRequired = false,
  reasonLabel = 'Reason (required)',
  reasonPlaceholder = 'Explain why this action is justified',
  onConfirm,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  title: string
  description: React.ReactNode
  children?: React.ReactNode
  confirmLabel: string
  tone?: 'primary' | 'danger'
  busy?: boolean
  requireText?: string
  reasonRequired?: boolean
  reasonLabel?: string
  reasonPlaceholder?: string
  onConfirm: (reason?: string) => void
}) {
  const [typed, setTyped] = useState('')
  const [reason, setReason] = useState('')
  useEffect(() => {
    if (open) {
      setTyped('')
      setReason('')
    }
  }, [open])
  const blocked = (Boolean(requireText) && typed.trim() !== requireText)
    || (reasonRequired && reason.trim().length < 3)
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="command-overlay" />
        <Dialog.Content
          data-testid="confirm-dialog"
          className="fixed left-1/2 top-1/2 z-[80] w-[min(34rem,calc(100vw-1.5rem))] -translate-x-1/2 -translate-y-1/2 rounded-xl border border-[hsl(var(--border))] bg-[hsl(var(--popover))] p-4 shadow-2xl focus:outline-none animate-fade-in"
        >
          <div className="flex items-start justify-between gap-3">
            <Dialog.Title className="text-sm font-semibold text-foreground">{title}</Dialog.Title>
            <Dialog.Close asChild>
              <button type="button" aria-label="Close dialog" className="text-muted-foreground hover:text-foreground">
                <X size={14} aria-hidden="true" />
              </button>
            </Dialog.Close>
          </div>
          <Dialog.Description asChild>
            <div className="mt-2 space-y-2 text-xs text-muted-foreground">
              {description}
              {children}
            </div>
          </Dialog.Description>
          {requireText && (
            <label className="mt-3 block text-[10px] uppercase tracking-wider text-muted-foreground">
              Type <span className="font-mono text-foreground">{requireText}</span> to confirm
              <input
                aria-label={`Type ${requireText} to confirm`}
                value={typed}
                onChange={e => setTyped(e.target.value)}
                autoComplete="off"
                className="input mt-1"
              />
            </label>
          )}
          {reasonRequired && (
            <label className="mt-3 block text-[10px] uppercase tracking-wider text-muted-foreground">
              {reasonLabel}
              <input
                data-testid="confirm-dialog-reason"
                aria-label={reasonLabel}
                value={reason}
                onChange={e => setReason(e.target.value)}
                placeholder={reasonPlaceholder}
                autoComplete="off"
                minLength={3}
                required
                className="input mt-1 normal-case tracking-normal"
              />
              <span className="mt-1 block text-[11px] normal-case tracking-normal text-muted-foreground">
                Minimum 3 characters. The reason is stored in the audit log.
              </span>
            </label>
          )}
          <div className="mt-4 flex flex-wrap justify-end gap-2">
            <Dialog.Close asChild>
              <button type="button" className="btn btn-ghost">Cancel</button>
            </Dialog.Close>
            <button
              type="button"
              data-testid="confirm-dialog-confirm"
              disabled={busy || blocked}
              onClick={() => onConfirm(reasonRequired ? reason.trim() : undefined)}
              className={cn('btn disabled:opacity-50', tone === 'danger' ? 'btn-danger' : 'btn-primary')}
            >
              {busy ? 'Working…' : confirmLabel}
            </button>
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  )
}

function remediationSummaryState(alert: any): { label: string; tone: 'ok' | 'info' | 'warn' | 'neutral' } {
  const rows = Array.isArray(alert?.remediations) ? alert.remediations : null
  if (rows === null) return { label: 'Remediation not loaded', tone: 'neutral' }
  if (rows.length === 0) return { label: 'No remediation actions', tone: 'neutral' }
  const flags = rows.map((r: any) => remediationVerificationFields(r))
  if (flags.every((f: any) => f.verified)) return { label: 'Remediation technically verified', tone: 'ok' }
  if (flags.every((f: any) => f.verified || f.attested)) return { label: flags.some((f: any) => f.attested) ? 'Remediation operator-attested' : 'Remediation technically verified', tone: 'info' }
  return { label: 'Remediation not verified', tone: 'warn' }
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
      <p className="flex items-center gap-1.5 text-[hsl(var(--muted-foreground))] text-xs uppercase tracking-wider mb-1">
        Remediation actions
        <Hint text="Technical verification (verified=true) and operator attestation (attested=true) are shown separately. Resolve requires resolution_satisfied=true; an execution ACK only proves execution." label="Remediation verification" />
      </p>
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
      <details className="mt-2 text-[11px] text-[hsl(var(--muted-foreground))]">
        <summary className="cursor-pointer text-foreground/80 hover:text-foreground">How approval and verification work</summary>
        <p className="mt-1">
          Approval queues a command; the required approver role comes from the canonical action classification (the audit entry records required_approver). An agent execution ACK proves execution only. Resolve is accepted only when every remediation has resolution_satisfied=true: technical verification (verified=true) or operator attestation (attested=true). Attestation is human evidence bound to the remediation target, not a device-side verification.
        </p>
      </details>
    </div>
  )
}

function AlertDetailBody({
  alert: viewAlert,
  detailLoading,
  planLoading,
  planError,
  resolutionPlan,
  hasTriagePermission,
  userRole,
  onResolveRequest,
  containmentMut,
  onRequestContainment,
  tab,
  setTab,
}: {
  alert: any
  detailLoading: boolean
  planLoading: boolean
  planError: boolean
  resolutionPlan: any
  hasTriagePermission: boolean
  userRole?: string
  onResolveRequest: (alert: { id: number; is_resolved?: boolean }) => void
  containmentMut: { isPending: boolean }
  onRequestContainment: (id: number) => void
  tab: 'investigation' | 'technical'
  setTab: (tab: 'investigation' | 'technical') => void
}) {
  const ev = isObject(viewAlert.evidence) ? viewAlert.evidence : {}
  const proc = isObject(ev.process) ? ev.process : {}
  const identity = isObject(ev.identity) ? ev.identity : {}
  const rule = alertRuleInfo(viewAlert)
  const sig = signatureState(viewAlert)
  const host = alertHost(viewAlert)
  const user = alertUser(viewAlert)
  const processName = String(proc.name ?? viewAlert.process_name ?? 'Not reported')
  const processPathRaw = proc.path ?? viewAlert.process_path ?? ev.process_path
  const processPath = processPathRaw ? String(processPathRaw) : ''
  const pidRaw = viewAlert.pid ?? proc.pid ?? ev.pid
  const parentPidRaw = viewAlert.parent_pid ?? proc.parent_pid ?? ev.parent_pid
  const parentNameRaw = viewAlert.parent_process_name || proc.parent || ev.parent_process_name || ''
  const cmdRaw = proc.cmdline ?? ev.command_line ?? ev.cmdline
  const fileHashRaw = identity.hash ?? ev.file_hash
  const availability = fieldAvailability(viewAlert, 'process')
  const anomaly = anomalyInfo(viewAlert)
  const isAnomaly = isStatisticalAnomaly(viewAlert)
  const profile = profileAdjustmentInfo(viewAlert)
  const quality = evidenceQuality(viewAlert)
  const remSummary = remediationSummaryState(viewAlert)
  const disposition = dispositionOf(viewAlert)
  const explanation = explanationLines(viewAlert)
  const evidenceRows = buildEvidenceRows(viewAlert)
  const dedup = dedupInfo(viewAlert)
  const firstSeen = ev.first_seen
  const lastSeen = ev.last_seen
  const sensor = sensorHealth({
    sensor_mode: viewAlert.sensor_mode ?? viewAlert.capabilities?.sensor_mode ?? ev.provenance?.sensor_mode,
    provenance: viewAlert.provenance ?? ev.provenance?.provenance,
    quality: viewAlert.quality ?? ev.provenance?.quality,
    status: viewAlert.agent_status,
  })

  const summaryFields: Array<{ label: string; value: React.ReactNode; span?: boolean }> = [
    { label: 'Severity (impact)', value: <span className={cn('badge', severityBadge(viewAlert.severity))}>{String(viewAlert.severity ?? 'Not reported')}</span> },
    { label: 'Confidence (certainty)', value: String(rule.confidence).replace(/^./, (ch) => ch.toUpperCase()) },
    { label: 'Rule', value: <LongValue text={String(rule.ruleId)} label="Rule" copyable={Boolean(rule.ruleId && rule.ruleId !== 'N/A')} /> },
    { label: 'Host', value: host },
    { label: 'Agent ID', value: viewAlert.agent_id ? <LongValue text={String(viewAlert.agent_id)} label="Agent ID" /> : 'Not reported' },
    { label: 'User', value: user },
    { label: 'Process', value: processName },
    { label: 'Process Path', value: processPath ? <LongValue text={processPath} label="Process Path" /> : availability },
    { label: 'PID', value: pidRaw !== null && pidRaw !== undefined ? String(pidRaw) : availability },
    { label: 'Parent PID', value: parentPidRaw !== null && parentPidRaw !== undefined ? String(parentPidRaw) : availability },
    { label: 'Parent Process', value: parentNameRaw || availability },
    { label: 'Signature', value: <span title={sig.note}>{sig.label}</span> },
    { label: 'MITRE Tactic', value: `${viewAlert.mitre_tactic_id ?? ''} ${viewAlert.mitre_tactic_name ?? ''}`.trim() || 'Not reported' },
    { label: 'MITRE Technique', value: `${viewAlert.mitre_technique_id ?? ''} ${viewAlert.mitre_technique_name ?? ''}`.trim() || 'Not reported' },
    { label: 'Timestamp (local + ISO)', value: formatTimestampFull(viewAlert.timestamp) },
    { label: 'Triage status', value: viewAlert.is_resolved ? 'Resolved (triage only)' : 'Unresolved' },
    { label: 'Analyst disposition', value: analystDisposition(viewAlert) },
    { label: 'Recommendation (API)', value: recommendationInfo(viewAlert) },
    { label: 'Remediation outcome (verified vs operator-attested)', value: remediationOutcome(viewAlert), span: true },
    ...(profile ? [
      { label: 'Detection profile (server-reported)', value: profile.profile },
      { label: 'Profile adjustment applied', value: profile.applied },
      { label: 'Original severity (before profile adjustment)', value: profile.original },
      { label: 'Profile reason', value: profile.reason },
    ] : []),
  ]

  const rawJson = (() => {
    try {
      return JSON.stringify(viewAlert, null, 2)
    } catch {
      return 'Raw alert JSON unavailable'
    }
  })()

  return (
    <div className="pt-3 space-y-3">
      {/* Summary Header: always visible, essential triage facts only. */}
      <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="text-base font-semibold text-foreground break-words [overflow-wrap:anywhere]">{processName}</h3>
            <span className="text-[11px] text-muted-foreground font-mono">#{viewAlert.id}</span>
            {viewAlert.event_type && (
              <span className="badge severity-badge-low font-mono">{String(viewAlert.event_type)}</span>
            )}
          </div>
          <p className="mt-1 text-xs text-muted-foreground break-words [overflow-wrap:anywhere]">{alertDisplayDescription(viewAlert)}</p>
          <div className="mt-2 flex flex-wrap items-center gap-1.5 text-[11px]">
            <span className={cn('badge', viewAlert.is_resolved ? 'badge-ok' : 'severity-badge-medium')}>
              {viewAlert.is_resolved ? 'Resolved · triage only' : 'Unresolved'}
            </span>
            <span className="badge badge-info" title="Analyst triage classification only; no suppression or rule change">
              Disposition: {disposition?.disposition ? dispositionLabel(disposition.disposition) : 'Not classified'}
            </span>
            <span className={cn('badge', remSummary.tone === 'ok' ? 'badge-ok' : remSummary.tone === 'info' ? 'badge-info' : 'severity-badge-medium')}>
              {remSummary.label}
            </span>
            <span className="badge severity-badge-low" title={sig.note}>Signature: {sig.label}</span>
          </div>
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-2">
          <PermissionGate perms={['triage']} mode="disable">
            <button
              type="button"
              onClick={() => onResolveRequest(viewAlert)}
              aria-label={viewAlert.is_resolved ? `Reopen alert ${viewAlert.id} from details` : `Mark alert ${viewAlert.id} resolved`}
              className="btn btn-ghost py-1 px-2 text-xs"
            >
              {viewAlert.is_resolved ? 'Reopen alert' : 'Mark resolved'}
            </button>
          </PermissionGate>
        </div>
      </div>

      {detailLoading && (
        <p role="status" data-testid="alert-detail-loading" className="text-[11px] text-muted-foreground">
          Loading alert detail (disposition, remediation, threat report)…
        </p>
      )}
      {quality.warning && (
        <div role="status" data-testid="alert-incomplete-evidence" className="rounded-md border border-amber-500/25 bg-amber-500/5 px-3 py-2 text-xs text-amber-200">
          {quality.warning}
        </div>
      )}

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-x-4 gap-y-3 text-xs" data-testid="alert-summary-grid">
        {summaryFields.map(field => (
          <div key={field.label} className={cn('min-w-0', field.span && 'sm:col-span-2 lg:col-span-4')}>
            <p className="text-[10px] uppercase tracking-wider text-[hsl(var(--muted-foreground))] mb-0.5">{field.label}</p>
            <div className="text-foreground break-words [overflow-wrap:anywhere]">{field.value}</div>
          </div>
        ))}
      </div>

      <p className="text-[11px] text-[hsl(var(--muted-foreground))]">
        Severity describes impact if true. Confidence describes certainty. Resolved is a triage state, not proof that remediation succeeded. Disposition is triage classification only; resolve requires every remediation to have resolution_satisfied=true (verified or attested).
      </p>

      {/* Tabs: Investigation is the analyst default; Technical / raw evidence is on demand. */}
      <div role="tablist" aria-label="Alert detail sections" className="flex gap-1 border-b border-[hsl(var(--border))]">
        <button
          type="button"
          role="tab"
          id={`alert-tab-investigation-${viewAlert.id}`}
          aria-selected={tab === 'investigation'}
          aria-controls={`alert-panel-investigation-${viewAlert.id}`}
          tabIndex={tab === 'investigation' ? 0 : -1}
          data-testid="alert-tab-investigation"
          onClick={() => setTab('investigation')}
          className={cn(
            'px-3 py-2 -mb-px border-b-2 text-xs font-semibold transition-colors',
            tab === 'investigation'
              ? 'border-cyan-400 text-foreground'
              : 'border-transparent text-muted-foreground hover:text-foreground'
          )}
        >
          Investigation
        </button>
        <button
          type="button"
          role="tab"
          id={`alert-tab-technical-${viewAlert.id}`}
          aria-selected={tab === 'technical'}
          aria-controls={`alert-panel-technical-${viewAlert.id}`}
          tabIndex={tab === 'technical' ? 0 : -1}
          data-testid="alert-tab-technical"
          onClick={() => setTab('technical')}
          className={cn(
            'px-3 py-2 -mb-px border-b-2 text-xs font-semibold transition-colors',
            tab === 'technical'
              ? 'border-cyan-400 text-foreground'
              : 'border-transparent text-muted-foreground hover:text-foreground'
          )}
        >
          Technical / raw evidence
        </button>
      </div>

      {tab === 'investigation' ? (
        <div
          role="tabpanel"
          id={`alert-panel-investigation-${viewAlert.id}`}
          aria-labelledby={`alert-tab-investigation-${viewAlert.id}`}
          data-testid="alert-panel-investigation"
          className="space-y-4"
        >
          {anomaly ? (
            <div data-testid="alert-anomaly-panel" className="rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--background))] p-3">
              <p className="flex items-center gap-1.5 text-[11px] uppercase tracking-wider text-muted-foreground">
                Statistical anomaly snapshot
                <Hint
                  text="The engine reports a robust z-score from the baseline median and scale (normally 1.4826 × MAD; when MAD is 0 the engine falls back to std). Mean/std are shown for reference only."
                  label="Robust z-score"
                />
              </p>
              <div className="mt-2 grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 text-xs">
                {[
                  ['Metric', anomaly.metricLabel],
                  ['Current value', anomaly.current],
                  ['Robust z-score', anomaly.zScore],
                  ['Threshold', anomaly.threshold],
                  ['Persistence', anomaly.persistenceMin !== 'Not reported' ? `${anomaly.persistence} sample(s) · HIGH gate ${anomaly.persistenceMin}` : anomaly.persistence],
                  ['Absolute threshold', anomaly.absoluteThreshold === 'Not reported' ? 'Not reported' : `${anomaly.absoluteThreshold}${anomaly.valueUnit} · met: ${anomaly.meetsAbsoluteThreshold}`],
                ].map(([label, value]) => (
                  <div key={String(label)} className="min-w-0">
                    <p className="text-[10px] uppercase tracking-wider text-muted-foreground">{label}</p>
                    <p className="font-mono text-foreground break-words [overflow-wrap:anywhere]">{String(value)}</p>
                  </div>
                ))}
              </div>
              <div className="mt-3 grid grid-cols-2 sm:grid-cols-4 gap-x-4 gap-y-1.5 text-[11px] text-muted-foreground">
                <p>Baseline median: <span className="font-mono text-foreground">{anomaly.baselineMedian}</span></p>
                <p>MAD: <span className="font-mono text-foreground">{anomaly.baselineMad}</span></p>
                <p>Scale ({anomaly.scaleSource}): <span className="font-mono text-foreground">{anomaly.baselineScale}</span></p>
                <p>Samples / window: <span className="font-mono text-foreground">{anomaly.samples} / {anomaly.windowSize}</span></p>
                <p>Baseline mean / std (reference): <span className="font-mono text-foreground">{anomaly.baselineMean} / {anomaly.baselineStd}</span></p>
                <p>Confidence / corroborated: <span className="font-mono text-foreground">{anomaly.confidence} / {anomaly.corroborated}</span></p>
                <p>Context: <span className="font-mono text-foreground">{anomaly.context}</span></p>
                <p>Sampling: <span className="font-mono text-foreground">{anomaly.samplingStatus}</span></p>
              </div>
              {anomaly.contributors.length > 0 && (
                <div className="mt-3 flex flex-wrap items-center gap-1.5">
                  <span className="text-[10px] uppercase tracking-wider text-muted-foreground">Engine contributors</span>
                  {anomaly.contributors.map(c => (
                    <span key={c} className="badge severity-badge-low font-mono">{c}</span>
                  ))}
                </div>
              )}
              {anomaly.inferences.length > 0 && (
                <div className="mt-3">
                  <p className="text-[10px] uppercase tracking-wider text-muted-foreground">Why it was flagged</p>
                  <ul className="mt-1 list-disc pl-4 space-y-0.5 text-xs text-foreground">
                    {anomaly.inferences.map((line, i) => (
                      <li key={i} className="break-words [overflow-wrap:anywhere]">{line}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          ) : (
            <div data-testid="alert-lineage" className="rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--background))] p-3">
              <p className="text-[11px] uppercase tracking-wider text-muted-foreground">Process lineage</p>
              <div className="mt-1.5 flex flex-wrap items-center gap-2 text-xs">
                <span className="rounded bg-[hsl(var(--card))] px-2 py-1 font-mono text-muted-foreground [overflow-wrap:anywhere]">
                  {parentNameRaw
                    ? `${parentNameRaw}${parentPidRaw !== null && parentPidRaw !== undefined ? ` (PID ${parentPidRaw})` : ''}`
                    : 'Parent process not collected'}
                </span>
                <ArrowRight size={12} className="text-muted-foreground shrink-0" aria-hidden="true" />
                <span className="rounded bg-[hsl(var(--card))] px-2 py-1 font-mono text-foreground [overflow-wrap:anywhere]">
                  {processName}{pidRaw !== null && pidRaw !== undefined ? ` (PID ${pidRaw})` : ''}
                </span>
              </div>
              <div className="mt-3 grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                <div className="min-w-0">
                  <p className="text-[10px] uppercase tracking-wider text-muted-foreground mb-0.5">Command line</p>
                  {cmdRaw ? <LongValue text={String(cmdRaw)} label="Command line" /> : <p className="text-muted-foreground">{availability}</p>}
                </div>
                <div className="min-w-0">
                  <p className="text-[10px] uppercase tracking-wider text-muted-foreground mb-0.5">File hash</p>
                  {fileHashRaw ? <LongValue text={String(fileHashRaw)} label="File hash" /> : <p className="text-muted-foreground">{isAnomaly ? 'Not applicable for statistical anomaly' : 'Not collected'}</p>}
                </div>
              </div>
              {(firstSeen || lastSeen) && (
                <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-muted-foreground">
                  {firstSeen && <span>First seen: <span className="font-mono text-foreground">{formatTimestampFull(firstSeen)}</span></span>}
                  {lastSeen && <span>Last seen: <span className="font-mono text-foreground">{formatTimestampFull(lastSeen)}</span></span>}
                </div>
              )}
            </div>
          )}

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
            <div className="min-w-0">
              <p className="text-[10px] uppercase tracking-wider text-muted-foreground mb-0.5">Correlation / dedup</p>
              <p className="text-foreground break-words">{correlationInfo(viewAlert)}</p>
            </div>
            <div className="min-w-0">
              <p className="text-[10px] uppercase tracking-wider text-muted-foreground mb-0.5">Collection quality</p>
              <p className="text-foreground break-words">{sensor.label} — {sensor.note}</p>
            </div>
          </div>

          <div data-testid="alert-dedup-detail" className="rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--background))] p-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-[10px] uppercase tracking-wider text-muted-foreground">Alert deduplication (aggregation window)</p>
              <span className="badge severity-badge-low font-mono" title={dedup.note}>{dedup.label}</span>
            </div>
            <p className="mt-1 text-[11px] text-muted-foreground">
              Counts how many matching events were grouped into this alert. This is separate from fleet prevalence (evidence.prevalence).
            </p>
            <dl className="mt-2 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
              <div className="min-w-0">
                <dt className="text-[10px] uppercase tracking-wider text-muted-foreground">Seen count (aggregated)</dt>
                <dd className="font-mono text-foreground">{dedup.seenCount === undefined ? 'Not reported' : dedup.seenCount.toLocaleString()}</dd>
              </div>
              <div className="min-w-0">
                <dt className="text-[10px] uppercase tracking-wider text-muted-foreground">Deduplication key</dt>
                <dd className="font-mono text-foreground break-all [overflow-wrap:anywhere]">{dedup.key ?? 'Not reported'}</dd>
              </div>
              <div className="min-w-0">
                <dt className="text-[10px] uppercase tracking-wider text-muted-foreground">First seen (aggregation)</dt>
                <dd className="font-mono text-foreground">{dedup.firstSeen ? formatTimestampFull(dedup.firstSeen) : 'Not reported'}</dd>
              </div>
              <div className="min-w-0">
                <dt className="text-[10px] uppercase tracking-wider text-muted-foreground">Last seen (aggregation)</dt>
                <dd className="font-mono text-foreground">{dedup.lastSeen ? formatTimestampFull(dedup.lastSeen) : 'Not reported'}</dd>
              </div>
            </dl>
          </div>

          <DispositionPanel alert={viewAlert} canTriage={hasTriagePermission} />
          <RemediationPanel alert={viewAlert} role={userRole} />

          <div data-testid="alert-resolution-plan" className="mt-3 pt-3 border-t border-[hsl(var(--border))]">
            <p className="text-[hsl(var(--muted-foreground))] text-xs uppercase tracking-wider mb-1">Resolution diagnosis (read-only proposal)</p>
            {planLoading ? (
              <p role="status" className="text-xs text-muted-foreground">Loading resolution diagnosis…</p>
            ) : planError ? (
              <p className="text-xs text-muted-foreground">Resolution diagnosis not available from the API.</p>
            ) : resolutionPlan ? (
              <div className="space-y-1 text-xs">
                <p className="text-foreground">Recommendation: <span className="font-mono">{resolutionPlan.recommendation || 'unknown'}</span></p>
                <p className="text-muted-foreground">Reasons: <span className="font-mono text-foreground">{(resolutionPlan.reasons || []).join(', ') || 'none'}</span></p>
                {(resolutionPlan.proposed_actions || []).length > 0 && (
                  <ul className="list-disc pl-4 space-y-0.5 text-foreground">
                    {(resolutionPlan.proposed_actions || []).map((action: any, index: number) => (
                      <li key={`${action.action || 'action'}-${index}`}>
                        {action.label || action.action || 'Proposed action'}{action.requires_approval ? ' — requires approval' : ''}
                      </li>
                    ))}
                  </ul>
                )}
                {resolutionPlan.system_process?.protected && (
                  <p data-testid="alert-protected-process" className="text-emerald-300">
                    Verified system process ({resolutionPlan.system_process.name || 'system'}): destructive actions are blocked.
                  </p>
                )}
                {resolutionPlan.malware?.suspected_malware && (
                  <p data-testid="alert-malware-diagnosis" className="text-red-300">
                    Suspected malware{resolutionPlan.malware.has_persistence ? ' with persistence' : ''}: {(resolutionPlan.malware.malware_indicators || []).join(', ') || 'indicators present'}.
                  </p>
                )}
                {resolutionPlan.containment?.eligible && (
                  <div className="pt-1 space-y-1">
                    <p className="text-muted-foreground">Proposed containment: {(resolutionPlan.containment.actions || []).map((a: any) => a.label || a.action).join(', ') || 'none'}.</p>
                    <button
                      type="button"
                      data-testid="alert-request-containment"
                      disabled={containmentMut.isPending}
                      onClick={() => onRequestContainment(viewAlert.id)}
                      className="btn btn-ghost py-1 px-2 text-xs border border-red-500/30 text-red-300"
                    >
                      {containmentMut.isPending ? 'Requesting containment…' : 'Request containment (approval required)'}
                    </button>
                  </div>
                )}
                {resolutionPlan.requires_confirmation && (
                  <p className="text-amber-300">Active risk signals require explicit confirmation and a reason before closing.</p>
                )}
                <p className="text-muted-foreground">Blocker remediation: {(resolutionPlan.remediation_blockers || []).length}. Automatic remediation attempted: {resolutionPlan.auto_remediation_attempted ? 'yes' : 'no'}. No suppression or rule change is applied by this diagnosis.</p>
              </div>
            ) : null}
          </div>

          {evidenceRows.length > 0 && (
            <div className="mt-3 pt-3 border-t border-[hsl(var(--border))]">
              <p className="text-[hsl(var(--muted-foreground))] text-xs uppercase tracking-wider mb-1">Evidence (observations)</p>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                {evidenceRows.map(([k, v]) => (
                  <div key={k} className="bg-[hsl(var(--background))] rounded p-2 min-w-0">
                    <p className="text-[hsl(var(--muted-foreground))] text-[10px] uppercase tracking-wider mb-0.5">{k}</p>
                    <p className="text-foreground font-mono text-xs break-words [overflow-wrap:anywhere]">{v}</p>
                  </div>
                ))}
              </div>
            </div>
          )}

          <div className="mt-3 pt-3 border-t border-[hsl(var(--border))]">
            <p className="text-[hsl(var(--muted-foreground))] text-xs uppercase tracking-wider mb-1">Rule inference (description)</p>
            <p className="text-foreground text-xs break-words [overflow-wrap:anywhere]">{alertDisplayDescription(viewAlert)}</p>
          </div>
        </div>
      ) : (
        <div
          role="tabpanel"
          id={`alert-panel-technical-${viewAlert.id}`}
          aria-labelledby={`alert-tab-technical-${viewAlert.id}`}
          data-testid="alert-panel-technical"
          className="space-y-4"
        >
          {!explanation ? (
            <div>
              <p className="text-[hsl(var(--muted-foreground))] text-xs uppercase tracking-wider mb-1">Explanation (facts / inferences / unknowns)</p>
              <p data-testid="alert-explanation-missing" className="text-xs text-muted-foreground">
                evidence.explanation not returned by the API — facts, inferences and unknowns are not available.
              </p>
            </div>
          ) : (
            <div data-testid="alert-explanation" className="space-y-2">
              <p className="text-[hsl(var(--muted-foreground))] text-xs uppercase tracking-wider">Explanation (evidence.explanation) — facts, inferences, unknowns</p>
              {(rule.severityRationale || rule.confidenceRationale) && (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-xs">
                  {rule.severityRationale && (
                    <div data-testid="alert-severity-rationale" className="bg-[hsl(var(--background))] rounded p-2 min-w-0">
                      <p className="text-[10px] uppercase tracking-wider text-muted-foreground">Severity rationale → {String(viewAlert.severity ?? 'unknown')}</p>
                      <p className="text-foreground break-words [overflow-wrap:anywhere]">{rule.severityRationale}</p>
                    </div>
                  )}
                  {rule.confidenceRationale && (
                    <div data-testid="alert-confidence-rationale" className="bg-[hsl(var(--background))] rounded p-2 min-w-0">
                      <p className="text-[10px] uppercase tracking-wider text-muted-foreground">Confidence rationale → {rule.confidence}</p>
                      <p className="text-foreground break-words [overflow-wrap:anywhere]">{rule.confidenceRationale}</p>
                    </div>
                  )}
                </div>
              )}
              <div className="grid grid-cols-1 md:grid-cols-3 gap-2 text-xs">
                <div data-testid="alert-explanation-facts" className="bg-[hsl(var(--background))] rounded p-2 min-w-0">
                  <p className="text-[10px] uppercase tracking-wider text-muted-foreground">Facts ({explanation.facts.length})</p>
                  {explanation.facts.length === 0 ? <p className="text-muted-foreground">No facts reported.</p> : (
                    <ul className="list-disc pl-4 space-y-1">{explanation.facts.map((line, i) => <li key={i} className="font-mono break-words [overflow-wrap:anywhere]">{line}</li>)}</ul>
                  )}
                </div>
                <div data-testid="alert-explanation-inferences" className="bg-[hsl(var(--background))] rounded p-2 min-w-0">
                  <p className="text-[10px] uppercase tracking-wider text-muted-foreground">Inferences ({explanation.inferences.length})</p>
                  {explanation.inferences.length === 0 ? <p className="text-muted-foreground">No inferences reported.</p> : (
                    <ul className="list-disc pl-4 space-y-1">{explanation.inferences.map((line, i) => <li key={i} className="break-words [overflow-wrap:anywhere]">{line}</li>)}</ul>
                  )}
                </div>
                <div data-testid="alert-explanation-unknowns" className="bg-[hsl(var(--background))] rounded p-2 min-w-0">
                  <p className="text-[10px] uppercase tracking-wider text-muted-foreground">Unknowns ({explanation.unknowns.length})</p>
                  {explanation.unknowns.length === 0 ? <p className="text-muted-foreground">No unknowns reported.</p> : (
                    <ul className="list-disc pl-4 space-y-1">{explanation.unknowns.map((line, i) => <li key={i} className="font-mono break-words [overflow-wrap:anywhere]">{line}</li>)}</ul>
                  )}
                </div>
              </div>
              {explanation.contributors.length > 0 && (
                <div data-testid="alert-explanation-contributors" className="bg-[hsl(var(--background))] rounded p-2 text-xs min-w-0">
                  <p className="text-[10px] uppercase tracking-wider text-muted-foreground">Contributors ({explanation.contributors.length})</p>
                  <ul className="list-disc pl-4 space-y-1">{explanation.contributors.map((line, i) => <li key={i} className="font-mono break-words [overflow-wrap:anywhere]">{line}</li>)}</ul>
                </div>
              )}
            </div>
          )}

          <div>
            <p className="text-[hsl(var(--muted-foreground))] text-xs uppercase tracking-wider mb-2">Technical metadata</p>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 text-xs">
              {[
                ['Alert ID', String(viewAlert.id)],
                ['Event Type', String(viewAlert.event_type || 'Not reported')],
                ['MITRE Tactic', `${viewAlert.mitre_tactic_id ?? ''} ${viewAlert.mitre_tactic_name ?? ''}`.trim() || 'Not reported'],
              ].map(([k, v]) => (
                <div key={k} className="min-w-0">
                  <p className="text-[10px] uppercase tracking-wider text-muted-foreground mb-0.5">{k}</p>
                  <p className="text-foreground font-mono break-words [overflow-wrap:anywhere]">{v}</p>
                </div>
              ))}
              <div className="min-w-0">
                <p className="text-[10px] uppercase tracking-wider text-muted-foreground mb-0.5">Agent ID</p>
                {viewAlert.agent_id ? <LongValue text={String(viewAlert.agent_id)} label="Agent ID" /> : <p className="text-muted-foreground">Not reported</p>}
              </div>
              <div className="min-w-0">
                <p className="text-[10px] uppercase tracking-wider text-muted-foreground mb-0.5">Event / received timestamp</p>
                <p className="text-foreground font-mono break-words [overflow-wrap:anywhere]">{timestampSeparationInfo(viewAlert)}</p>
              </div>
              <div className="min-w-0">
                <p className="text-[10px] uppercase tracking-wider text-muted-foreground mb-0.5">Raw evidence link / hash</p>
                <p className="text-foreground font-mono break-words [overflow-wrap:anywhere]">{rawEvidenceInfo(viewAlert)}</p>
              </div>
            </div>
          </div>

          <details data-testid="alert-raw-json" className="rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--background))] p-3">
            <summary className="flex items-center justify-between gap-2 cursor-pointer text-xs font-semibold text-foreground">
              <span>Raw alert JSON</span>
              <CopyButton value={rawJson} label="Raw JSON" />
            </summary>
            <pre className="mt-2 max-h-80 overflow-auto rounded bg-[hsl(var(--card))] p-2 text-[11px] font-mono text-foreground whitespace-pre-wrap break-words [overflow-wrap:anywhere]">{rawJson}</pre>
          </details>

          {!isAnomaly && !explanation && (
            <p className="text-[11px] text-muted-foreground">
              Missing values are labeled N/A (not applicable), Not collected by sensor, or Not reported; technical API notes stay in this tab.
            </p>
          )}
        </div>
      )}
    </div>
  )
}

export default function AlertsTable() {
  const qc = useQueryClient()
  const userRole = useAppStore(state => state.user?.role)
  const liveStats = useAppStore(state => state.liveStats)
  const hasTriagePermission = hasAnyPerm(userRole, 'triage')
  const [expandedId, setExpandedId] = useState<number | null>(null)
  const [detailTab, setDetailTab] = useState<'investigation' | 'technical'>('investigation')
  const [search, setSearch] = useState('')
  const [debouncedSearch, setDebouncedSearch] = useState('')
  const [filterSeverity, setFilterSeverity] = useState<string>('ALL')
  const [filterResolved, setFilterResolved] = useState<string>('UNRESOLVED')
  const [resolveFeedback, setResolveFeedback] = useState<string | null>(null)
  const [focusedId, setFocusedId] = useState<number | null>(null)
  const [lastResolved, setLastResolved] = useState<{ id: number; resolved: boolean } | null>(null)
  const [resolveError, setResolveError] = useState<string | null>(null)
  const [showWorkflow, setShowWorkflow] = useState(false)
  const [workflowScope, setWorkflowScope] = useState<'safe' | 'stale' | 'duplicates' | 'spikes'>('safe')
  const [workflowPreview, setWorkflowPreview] = useState<{ eligible?: number; evaluated?: number; scope?: string } | null>(null)
  const [page, setPage] = useState(0)
  const [confirmAction, setConfirmAction] = useState<
    | { kind: 'resolveAll' }
    | { kind: 'deleteAll' }
    | { kind: 'workflow'; eligible: number; scope: string }
    | { kind: 'containment'; alertId: number }
    | { kind: 'resolveRisk'; alertId: number; signals: string[] }
    | null
  >(null)
  const rowRefs = useRef<Map<number, HTMLButtonElement>>(new Map())

  useEffect(() => {
    const timer = window.setTimeout(() => setDebouncedSearch(search.trim()), 250)
    return () => window.clearTimeout(timer)
  }, [search])

  const ALERTS_PAGE_SIZE = 50
  const skip = page * ALERTS_PAGE_SIZE
  const { data: pageData, isLoading, isFetching, isError, refetch, dataUpdatedAt } = useQuery({
    queryKey: ['alerts', filterSeverity, filterResolved, debouncedSearch, page],
    queryFn: () => alertsAPI.getAlertsPage({
      severity: filterSeverity !== 'ALL' ? filterSeverity : undefined,
      is_resolved: filterResolved === 'RESOLVED' ? true : filterResolved === 'UNRESOLVED' ? false : undefined,
      q: debouncedSearch || undefined,
      skip,
      limit: ALERTS_PAGE_SIZE,
    }),
    placeholderData: previous => previous,
    refetchInterval: 20000,
  })
  const alerts = (pageData?.items ?? []) as any[]
  const totalMatching: number | null = typeof pageData?.total === 'number' ? pageData.total : null

  const { data: activeAlert = null, isLoading: detailLoading } = useQuery({
    queryKey: ['alert-detail', expandedId],
    queryFn: () => alertsAPI.getAlert(expandedId as number).then(r => r.data),
    enabled: expandedId !== null,
    refetchInterval: expandedId !== null ? 15000 : false,
  })

  const { data: resolutionPlan = null, isLoading: planLoading, isError: planError } = useQuery({
    queryKey: ['alert-resolution-plan', expandedId],
    queryFn: () => alertsAPI.getResolutionPlan(expandedId as number).then(r => r.data),
    enabled: expandedId !== null,
    refetchInterval: false,
  })

  // Resolve/open is confirmed by the backend only: no optimistic row removal or
  // counter change, so the UI never shows "resolved" before Brain accepts it.
  const resolveMut = useMutation({
    mutationFn: ({ id, resolved, confirm_risk, reason }: { id: number; resolved: boolean; confirm_risk?: boolean; reason?: string }) =>
      alertsAPI.resolveAlert(id, resolved, { confirm_risk, reason }),
    onMutate: () => {
      setResolveError(null)
    },
    onSuccess: (res, { id, resolved, confirm_risk }) => {
      const data = res?.data
      setConfirmAction(null)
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
      if (confirm_risk) parts.push('Active risk confirmed with a reason and recorded in the audit log.')
      if (days > 0) parts.push(`Similar alerts muted ~${days} days on this host.`)
      if (killed) parts.push('Legacy process_killed flag is set — not verified remediation.')

      setResolveFeedback(parts.join(' '))
    },
    onError: (error: unknown, variables) => {
      const detail = apiDetail(error)
      if (variables.resolved) {
        const signals = parseActiveRiskDetail(detail)
        if (signals !== null) {
          setConfirmAction({ kind: 'resolveRisk', alertId: variables.id, signals })
          return
        }
      }
      setConfirmAction(null)
      setResolveError(detail || 'Resolve was not accepted by the backend; the alert remains unresolved. Reload and retry.')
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
      setConfirmAction(null)
      setResolveError(apiDetail(error) || 'Bulk resolve was not accepted by the backend.')
    },
    onSuccess: (res) => {
      setConfirmAction(null)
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

  const workflowMut = useMutation({
    mutationFn: (payload: { dry_run: boolean; scope: 'safe' | 'stale' | 'duplicates' | 'spikes' }) =>
      alertsAPI.resolveWorkflow(payload),
    onMutate: () => setResolveError(null),
    onSuccess: (res, payload) => {
      const data = res?.data
      if (payload.dry_run) {
        setWorkflowPreview(data ?? null)
        setResolveFeedback(data?.detail || 'Preview only: no alert state changed.')
        return
      }
      setConfirmAction(null)
      setWorkflowPreview(null)
      setResolveFeedback(data?.detail || `Resolved ${data?.resolved ?? 0} alerts with diagnosis evidence.`)
    },
    onError: (error: unknown) => {
      setConfirmAction(null)
      setResolveError(apiDetail(error) || 'Resolve workflow was not accepted by the backend; no alert changed.')
    },
    onSettled: () => {
      qc.invalidateQueries({ queryKey: ['alerts'] })
      qc.invalidateQueries({ queryKey: ['stats'] })
      qc.invalidateQueries({ queryKey: ['alert-resolution-plan'] })
    },
  })

  const containmentMut = useMutation({
    mutationFn: (args: { id: number; reason: string }) =>
      alertsAPI.requestContainment(args.id, { confirm: true, reason: args.reason }),
    onMutate: () => setResolveError(null),
    onSuccess: (res) => {
      const data = res?.data
      const count = (data?.actions || []).length
      setConfirmAction(null)
      setResolveFeedback(
        `Containment requested: ${count} action(s) pending approval. No command is sent until an approver accepts each action.`
      )
      qc.invalidateQueries({ queryKey: ['alerts'] })
      qc.invalidateQueries({ queryKey: ['alert-resolution-plan'] })
      qc.invalidateQueries({ queryKey: ['remediations'] })
    },
    onError: (error: unknown) => {
      setConfirmAction(null)
      setResolveError(apiDetail(error) || 'Containment request was refused; no action was created.')
    },
  })

  const deleteAllMut = useMutation({
    mutationFn: () => alertsAPI.deleteAll(),
    onSuccess: () => {
      setConfirmAction(null)
      setResolveFeedback('All alerts deleted. This action is irreversible.')
      qc.invalidateQueries({ queryKey: ['alerts'] })
      qc.invalidateQueries({ queryKey: ['stats'] })
    },
    onError: (error: unknown) => {
      setConfirmAction(null)
      setResolveError(apiDetail(error) || 'Delete all was not accepted by the backend; no alert was deleted.')
    },
  })

  const handleResolveRequest = (alert: { id: number; is_resolved?: boolean }) => {
    if (alert.is_resolved) {
      resolveMut.mutate({ id: alert.id, resolved: false })
      return
    }
    resolveMut.mutate({ id: alert.id, resolved: true })
  }

  const activeId = focusedId !== null && alerts.some(a => a.id === focusedId)
    ? focusedId
    : alerts[0]?.id ?? null

  const SEVERITIES = ['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
  const RESOLVED_FILTERS = [
    { value: 'UNRESOLVED', label: 'Unresolved' },
    { value: 'RESOLVED', label: 'Resolved' },
    { value: 'ALL', label: 'All' },
  ]

  return (
    <div className="space-y-5 animate-slide-in">
      {/* Header */}
      <div className="flex flex-col gap-3 xl:flex-row xl:items-start xl:justify-between">
        <div className="min-w-0">
          <h1 className="text-2xl font-bold text-foreground flex items-center gap-2">
            <AlertTriangle size={20} className="text-red-400" /> Alerts
          </h1>
          <p data-testid="alerts-count-summary" className="text-sm text-[hsl(var(--muted-foreground))] mt-0.5">
            {totalMatching !== null
              ? (alerts.length > 0
                ? `Showing ${skip + 1}–${skip + alerts.length} of ${totalMatching.toLocaleString()} matching alerts`
                : `0 of ${totalMatching.toLocaleString()} matching alerts`)
              : `Showing ${alerts.length} alert${alerts.length === 1 ? '' : 's'} on this page`}
            <span className="text-muted-foreground/80">
              {' · '}{filterResolved === 'UNRESOLVED' ? 'Unresolved' : filterResolved === 'RESOLVED' ? 'Resolved' : 'All statuses'}
              {' · '}{filterSeverity === 'ALL' ? 'All severities' : filterSeverity}
              {debouncedSearch ? ` · Search “${debouncedSearch}”` : ''}
            </span>
          </p>
          {liveStats && (
            <p data-testid="alerts-queue-totals" className="mt-0.5 text-[11px] text-muted-foreground">
              Queue totals (all filters): <span className="font-semibold text-foreground">{(liveStats.unresolved_alerts ?? 0).toLocaleString()}</span> open · <span className="font-semibold text-red-300">{(liveStats.current_critical_alerts ?? 0).toLocaleString()}</span> critical open. Sidebar badge shows critical open alerts; page size is {ALERTS_PAGE_SIZE}.
            </p>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-2">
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
              onClick={() => setShowWorkflow(v => !v)}
              aria-expanded={showWorkflow}
              className="btn btn-ghost"
            >
              Resolve workflow
            </button>
            <button
              onClick={() => setConfirmAction({ kind: 'resolveAll' })}
              disabled={resolveAllMut.isPending}
              className="btn btn-ghost disabled:opacity-50"
              aria-label="Resolve all open alerts"
            >
              <CheckCircle2 size={14} className={resolveAllMut.isPending ? 'animate-pulse' : undefined} />
              {resolveAllMut.isPending ? 'Resolving…' : 'Resolve All'}
            </button>
          </PermissionGate>
          <PermissionGate perms={['manage']} mode="hide">
            <span className="hidden sm:inline-block h-5 w-px bg-[hsl(var(--border))] mx-1" aria-hidden="true" />
            <button
              onClick={() => setConfirmAction({ kind: 'deleteAll' })}
              aria-label="Delete all alerts"
              className="btn btn-danger"
            >
              <Trash2 size={14} aria-hidden="true" /> Delete all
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
      {resolveError && (
        <div role="alert" className="rounded-lg border border-red-500/20 bg-red-500/5 px-3 py-2 text-xs text-red-300">
          {resolveError}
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

      {showWorkflow && (
        <div data-testid="resolve-workflow-panel" className="card p-4 space-y-3 text-xs">
          <div>
            <p className="font-semibold text-foreground">Evidence-based resolve workflow</p>
            <p className="text-muted-foreground">Preview is read-only. Only alerts diagnosed close_safe are closed; active risk and unverified remediation stay open. No automatic suppression or remediation is applied.</p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <label htmlFor="resolve-workflow-scope" className="text-muted-foreground">Scope</label>
            <select
              id="resolve-workflow-scope"
              className="input w-auto"
              value={workflowScope}
              onChange={e => { setWorkflowScope(e.target.value as typeof workflowScope); setWorkflowPreview(null) }}
            >
              <option value="safe">safe — all close_safe diagnoses</option>
              <option value="stale">stale — old alerts with no recurrence</option>
              <option value="duplicates">duplicates — duplicate alerts</option>
              <option value="spikes">spikes — recovered telemetry spikes</option>
            </select>
            <button
              type="button"
              className="btn btn-ghost"
              disabled={workflowMut.isPending}
              onClick={() => workflowMut.mutate({ dry_run: true, scope: workflowScope })}
            >
              {workflowMut.isPending ? 'Checking…' : 'Preview workflow'}
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={workflowMut.isPending || !workflowPreview || !workflowPreview.eligible}
              onClick={() => setConfirmAction({ kind: 'workflow', eligible: workflowPreview?.eligible ?? 0, scope: workflowScope })}
            >
              Apply workflow
            </button>
          </div>
          {workflowPreview && (
            <p role="status" data-testid="resolve-workflow-preview" className="text-foreground">
              {workflowPreview.eligible ?? 0} of {workflowPreview.evaluated ?? 0} unresolved alerts are eligible (scope {workflowPreview.scope}). Preview only: no state changed.
            </p>
          )}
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
            aria-label="Search alerts by process, description or MITRE"
            value={search}
            onChange={e => { setSearch(e.target.value); setPage(0); setExpandedId(null) }}
          />
        </div>

        <div className="flex gap-1" role="group" aria-label="Filter by severity">
          {SEVERITIES.map(s => (
            <button
              key={s}
              type="button"
              aria-pressed={filterSeverity === s}
              onClick={() => { setFilterSeverity(s); setPage(0); setExpandedId(null) }}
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
              onClick={() => { setFilterResolved(f.value); setPage(0); setExpandedId(null) }}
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
        ) : isError && alerts.length === 0 ? (
          <div className="p-6">
            <ErrorState message="Alerts could not be loaded. This is an error, not an empty queue." onRetry={() => refetch()} />
          </div>
        ) : alerts.length === 0 ? (
          <EmptyState title="No alerts matching current filters." hint="Change the severity/resolution filter or clear the search." />
        ) : (
          <div className="divide-y divide-border">
            {alerts.map((alert: any, rowIndex: number) => {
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
                      if (expandedId === alert.id) {
                        setExpandedId(null)
                      } else {
                        setExpandedId(alert.id)
                        setDetailTab('investigation')
                      }
                    }}
                    onFocus={() => setFocusedId(alert.id)}
                    onKeyDown={(event) => {
                      if (event.key === 'ArrowDown') {
                        event.preventDefault()
                        const next = alerts[rowIndex + 1]
                        if (next) { setFocusedId(next.id); rowRefs.current.get(next.id)?.focus() }
                      } else if (event.key === 'ArrowUp') {
                        event.preventDefault()
                        const prev = alerts[rowIndex - 1]
                        if (prev) { setFocusedId(prev.id); rowRefs.current.get(prev.id)?.focus() }
                      } else if (event.key === 'Home') {
                        event.preventDefault()
                        const first = alerts[0]
                        if (first) { setFocusedId(first.id); rowRefs.current.get(first.id)?.focus() }
                      } else if (event.key === 'End') {
                        event.preventDefault()
                        const last = alerts[alerts.length - 1]
                        if (last) { setFocusedId(last.id); rowRefs.current.get(last.id)?.focus() }
                      } else if (event.key === 'Escape') {
                        setExpandedId(null)
                      } else if (event.key.toLowerCase() === 'r') {
                        event.preventDefault()
                        handleResolveRequest(alert)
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

                    {/* Process + description + host/user at a glance */}
                    <span className="flex-1 min-w-0">
                      <span className="flex items-center gap-2 min-w-0">
                        <span className="truncate text-sm font-semibold text-foreground">
                          {alert.process_name || 'Unknown process'}
                        </span>
                        <span className="hidden sm:inline-flex items-center gap-1 min-w-0 text-[11px] text-muted-foreground" title={`Host: ${alertHost(alert)}`}>
                          <Server size={11} aria-hidden="true" className="shrink-0" />
                          <span className="truncate max-w-[10rem]">{alertHost(alert)}</span>
                        </span>
                        <span className="hidden lg:inline-flex items-center gap-1 min-w-0 text-[11px] text-muted-foreground" title={`User: ${alertUser(alert)}`}>
                          <User size={11} aria-hidden="true" className="shrink-0" />
                          <span className="truncate max-w-[9rem]">{alertUser(alert)}</span>
                        </span>
                      </span>
                      <span className="block text-xs text-muted-foreground truncate" title={alertDisplayDescription(alert)}>
                        {alertDisplayDescription(alert)}
                      </span>
                    </span>

                    {/* Signature state */}
                    {(() => {
                      const sig = signatureState(alert)
                      return (
                        <span
                          className={cn(
                            'badge shrink-0 hidden md:inline-flex',
                            sig.tone === 'ok' ? 'badge-ok' : sig.tone === 'warn' ? 'severity-badge-medium' : sig.tone === 'bad' ? 'badge-critical' : 'severity-badge-low'
                          )}
                          title={sig.note}
                          data-testid={`alert-signature-${alert.id}`}
                        >
                          {sig.short}
                        </span>
                      )
                    })()}

                    {/* MITRE */}
                    {alertMitreTag(alert) && (
                      <span className="badge badge-info shrink-0 hidden lg:inline-flex font-mono" title={`MITRE technique ${alertMitreTag(alert)}`}>
                        {alertMitreTag(alert)}
                      </span>
                    )}

                    {/* Prevalence count (fleet baseline, not a dedup count) */}
                    {(() => {
                      const prevalence = prevalenceInfo(alert)
                      if (prevalence.count === undefined) return null
                      return (
                        <span className="badge shrink-0 hidden xl:inline-flex severity-badge-low font-mono" title={prevalence.note}>
                          {prevalence.label}
                        </span>
                      )
                    })()}

                    {/* Dedup aggregation count (API 0040) — clearly distinct from prevalence */}
                    {(() => {
                      const dedup = dedupInfo(alert)
                      if (dedup.seenCount === undefined) return null
                      return (
                        <span
                          className="badge shrink-0 hidden lg:inline-flex badge-info font-mono"
                          title={dedup.note}
                          data-testid={`alert-dedup-${alert.id}`}
                        >
                          {dedup.label}
                        </span>
                      )
                    })()}

                    {/* Collection quality: compact icon, degraded sensors stay visible in triage. */}
                    {(() => {
                      const sensor = sensorHealth({
                        sensor_mode: alert.sensor_mode ?? alert.capabilities?.sensor_mode ?? alert.evidence?.provenance?.sensor_mode,
                        provenance: alert.provenance ?? alert.evidence?.provenance?.provenance,
                        quality: alert.quality ?? alert.evidence?.provenance?.quality,
                        status: alert.agent_status,
                      })
                      return (
                        <span
                          className={cn(
                            'shrink-0 items-center justify-center rounded p-1 hidden md:inline-flex',
                            sensor.isDegraded ? 'text-amber-300' : 'text-emerald-400'
                          )}
                          title={`Collection: ${sensor.label}. ${sensor.note}`}
                          data-testid={`alert-sensor-${alert.id}`}
                          aria-label={`Collection quality: ${sensor.label}`}
                        >
                          {sensor.isDegraded ? <ShieldAlert size={14} aria-hidden="true" /> : <ShieldCheck size={14} aria-hidden="true" />}
                          <span className="sr-only">{sensor.label}</span>
                        </span>
                      )
                    })()}

                    {/* Time */}
                    <span className="text-xs text-muted-foreground shrink-0 tabular-nums" title={formatTimestampFull(alert.timestamp)}>
                      {timeAgo(alert.timestamp)}
                    </span>
                  </button>

                  {/* Actions: always visible and reachable by keyboard. */}
                  <div className="flex items-center gap-1 shrink-0">
                    <PermissionGate perms={['triage']} mode="disable">
                      <button
                        type="button"
                        onClick={() => handleResolveRequest(alert)}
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
                    <AlertDetailBody
                      alert={viewAlert}
                      detailLoading={detailLoading}
                      planLoading={planLoading}
                      planError={planError}
                      resolutionPlan={resolutionPlan}
                      hasTriagePermission={hasTriagePermission}
                      userRole={userRole}
                      onResolveRequest={handleResolveRequest}
                      containmentMut={containmentMut}
                      onRequestContainment={(alertId) => setConfirmAction({ kind: 'containment', alertId })}
                      tab={detailTab}
                      setTab={setDetailTab}
                    />
                  </div>
                )}
              </div>
            )})}
          </div>
        )}
        {!isLoading && !isError && (
          <div className="border-t border-[hsl(var(--border))]">
            <Pager page={page} pageSize={ALERTS_PAGE_SIZE} itemCount={alerts.length} total={totalMatching ?? undefined} onPage={(next) => { setPage(next); setExpandedId(null) }} testId="alerts-pager" />
          </div>
        )}
      </div>

      <ConfirmDialog
        open={confirmAction !== null}
        onOpenChange={(open) => { if (!open && !resolveMut.isPending && !resolveAllMut.isPending && !deleteAllMut.isPending && !workflowMut.isPending && !containmentMut.isPending) setConfirmAction(null) }}
        title={
          confirmAction?.kind === 'resolveAll' ? 'Resolve all unresolved alerts?'
            : confirmAction?.kind === 'deleteAll' ? 'Delete all alerts permanently?'
            : confirmAction?.kind === 'workflow' ? `Apply resolve workflow — scope “${confirmAction.scope}”?`
            : confirmAction?.kind === 'containment' ? 'Request containment for this alert?'
            : confirmAction?.kind === 'resolveRisk' ? `Confirm resolving active-risk alert #${confirmAction.alertId}?`
            : ''
        }
        description={
          confirmAction?.kind === 'resolveAll' ? (
            <>
              <p>
                This resolves <strong className="text-foreground">{liveStats ? liveStats.unresolved_alerts.toLocaleString() : 'all unresolved'}</strong> open alerts in the queue, regardless of the current search, severity filter or page.
              </p>
              <p>Alerts with unverified remediation stay open. Resolve is a triage state only: no remediation is applied and no rule or suppression changes.</p>
            </>
          ) : confirmAction?.kind === 'deleteAll' ? (
            <>
              <p>
                This deletes <strong className="text-foreground">every alert in the database</strong> ({liveStats ? liveStats.total_alerts.toLocaleString() : 'all records'}), not only the current filter or page. The action cannot be undone.
              </p>
              <p>Alert records are removed; audit records and remediation history may remain.</p>
            </>
          ) : confirmAction?.kind === 'workflow' ? (
            <>
              <p>
                This closes <strong className="text-foreground">{confirmAction.eligible.toLocaleString()}</strong> alerts diagnosed close_safe with scope <strong className="text-foreground">{confirmAction.scope}</strong>.
              </p>
              <p>Active risk and alerts with unverified remediation remain open. Preview value: {workflowPreview?.evaluated ?? 0} evaluated.</p>
            </>
          ) : confirmAction?.kind === 'containment' ? (
            <>
              <p>Creates approval-gated containment actions for alert #{confirmAction.alertId}. No command is sent until an approver accepts each action.</p>
              <p>This is a containment request, not an automatic remediation or a verified outcome.</p>
            </>
          ) : confirmAction?.kind === 'resolveRisk' ? (
            <>
              <p>
                Brain refused a plain resolve because this alert has active risk signals:{' '}
                <strong className="text-foreground">{confirmAction.signals.length ? confirmAction.signals.join(', ') : 'active risk reported by the backend'}</strong>.
              </p>
              <p>Confirming records confirm_risk=true and your reason in the audit log. Resolve remains a triage state only: no remediation is applied and no rule or suppression changes.</p>
            </>
          ) : ''
        }
        confirmLabel={
          confirmAction?.kind === 'resolveAll' ? 'Resolve all'
            : confirmAction?.kind === 'deleteAll' ? 'Delete all alerts'
            : confirmAction?.kind === 'workflow' ? 'Apply workflow'
            : confirmAction?.kind === 'resolveRisk' ? 'Confirm resolve'
            : 'Request containment'
        }
        tone={confirmAction?.kind === 'deleteAll' || confirmAction?.kind === 'containment' ? 'danger' : 'primary'}
        busy={
          resolveAllMut.isPending
          || deleteAllMut.isPending
          || (workflowMut.isPending && confirmAction?.kind === 'workflow')
          || (resolveMut.isPending && confirmAction?.kind === 'resolveRisk')
          || containmentMut.isPending
        }
        requireText={confirmAction?.kind === 'deleteAll' ? 'DELETE' : undefined}
        reasonRequired={confirmAction?.kind === 'resolveRisk'}
        reasonLabel="Reason for resolving active-risk alert (required)"
        reasonPlaceholder="Explain why this alert can be closed despite active risk"
        onConfirm={(reason) => {
          if (!confirmAction) return
          if (confirmAction.kind === 'resolveAll') resolveAllMut.mutate()
          else if (confirmAction.kind === 'deleteAll') deleteAllMut.mutate()
          else if (confirmAction.kind === 'workflow') workflowMut.mutate({ dry_run: false, scope: confirmAction.scope as typeof workflowScope })
          else if (confirmAction.kind === 'resolveRisk') resolveMut.mutate({ id: confirmAction.alertId, resolved: true, confirm_risk: true, reason })
          else if (confirmAction.kind === 'containment') containmentMut.mutate({ id: confirmAction.alertId, reason: 'analyst confirmed containment from alert diagnosis' })
        }}
      />
    </div>
  )
}
