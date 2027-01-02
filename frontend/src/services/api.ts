import axios from 'axios'
import { useAppStore } from '@/store/appStore'

const API_BASE_URL = import.meta.env.VITE_API_URL || 'http://localhost:8000/api/v1'

export const apiClient = axios.create({
  baseURL: API_BASE_URL,
  timeout: 30000,
  withCredentials: true,
  headers: { 'Content-Type': 'application/json' },
})

// Expired session: a 401 must not leave the UI stuck in error on every page
// (the symptom was "sometimes other pages break too"): the auth state is
// cleared so App.tsx shows the login again. Login/me are excluded because a
// 401 there is the expected answer, not a lost session, and the session is
// cleared only when the app believed it had one (sessionHint): without that, a
// 401 from a page opened with no session at all would wipe a valid login.
//
// L'epoca chiude il buco rimasto: una richiesta partita con la sessione VECCHIA
// puo' rispondere 401 DOPO un nuovo login, e senza controllo sloggava l'utente
// che era appena rientrato (l'operatore vedeva errore e doveva ricaricare la
// pagina). Ogni richiesta porta l'epoca in cui e' partita; il 401 chiude la
// sessione solo se appartiene alla sessione corrente.
apiClient.interceptors.request.use((config) => {
  ;(config as any).__sessionEpoch = useAppStore.getState().sessionEpoch
  return config
})

apiClient.interceptors.response.use(
  (response) => response,
  (error) => {
    const status = error?.response?.status
    const url: string = error?.config?.url || ''
    const skipWipe = (error?.config as any)?.__skipAuthWipe === true
    const reqEpoch = (error?.config as any)?.__sessionEpoch
    const store = useAppStore.getState()
    if (status === 401 && !skipWipe && store.sessionHint
        && reqEpoch === store.sessionEpoch
        && !url.includes('/auth/login') && !url.includes('/auth/me')) {
      store.logout()
    }
    return Promise.reject(error)
  },
)

// ─── Auth ───────────────────────────────────────────────────────────────────
export const authAPI = {
  // Public policy for the login screen: with self-service off, do not show a
  // Register tab that can only end in 403.
  config: () => apiClient.get('/auth/config'),
  setupStatus: () => apiClient.get('/auth/setup/status'),
  setup: (data: { token: string; username: string; email: string; password: string }) =>
    apiClient.post('/auth/setup', data),
  changePassword: (data: { current_password: string; new_password: string }) =>
    apiClient.post('/auth/change-password', data),
  oidcConfig: () => apiClient.get('/auth/oidc/config'),
  oidcLoginUrl: (returnTo?: string) =>
    `${API_BASE_URL}/auth/oidc/login${returnTo ? `?return_to=${encodeURIComponent(returnTo)}` : ''}`,
  // remember: "Mantieni l'accesso su questo dispositivo" — il server emette un
  // cookie remember separato (30 gg, revocabile da Settings → Dispositivi).
  login: (email: string, password: string, remember = false) =>
    apiClient.post('/auth/login', { email, password, remember }),
  register: (data: { username: string; email: string; password: string }) => apiClient.post('/auth/register', data),
  me: () => apiClient.get('/auth/me'),
  logout: () => apiClient.post('/auth/logout'),
  // Silent session renewal: nuovo cookie, stesso utente. Escludo l'interceptor
  // 401-wipe via flag: un refresh fallito NON deve sloggare l'utente (lo fa
  // solo il 401 su una richiesta dati reale).
  refresh: () => apiClient.post('/auth/refresh', null, { __skipAuthWipe: true } as any),
  // Login silenzioso da dispositivo fidato ("Mantieni l'accesso"): scambia il
  // remember-token con una nuova sessione. 401 se non c'e' trust: fallimento
  // normale, non deve sloggare nulla.
  rememberLogin: () => apiClient.post('/auth/remember', null, { __skipAuthWipe: true } as any),
}

// ─── Utenti (solo admin, gestione completa) ────────────────────────────────
export interface ManagedUser {
  id: number
  username: string
  email: string
  role: string
  active: boolean
  oidc?: boolean
  created_at?: string | null
}

export const usersAPI = {
  list: () => apiClient.get<{ users: ManagedUser[] }>('/users'),
  create: (data: { username: string; email: string; password: string; role: string; active?: boolean }) =>
    apiClient.post<ManagedUser>('/users', data),
  update: (id: number, data: { role?: string; active?: boolean }) =>
    apiClient.patch<ManagedUser>(`/users/${id}`, data),
  resetPassword: (id: number, password: string) =>
    apiClient.post(`/users/${id}/reset-password`, { password }),
}

// ─── Dispositivi fidati (remember-me) ──────────────────────────────────────
export const devicesAPI = {
  list: () => apiClient.get('/auth/devices'),
  revoke: (id: number) => apiClient.delete(`/auth/devices/${id}`),
}

// ─── Telemetry / Stats ───────────────────────────────────────────────────────
export interface DetectionProfileState {
  profile: 'standard' | 'dev'
  authorized_by?: string | null
  user_id?: number | null
  reason?: string
  updated_at?: string | null
}

export interface DetectionProfileMutationResult extends DetectionProfileState {
  agent_id: string
  previous_profile?: string | null
}

export const statsAPI = {
  getStats: () => apiClient.get('/telemetry/stats'),
  getRecentTelemetry: (params = {}) => apiClient.get('/telemetry/recent', { params }),
  getActivity: (params = {}) => apiClient.get('/telemetry/activity', { params }),
  getAgents: (params = {}) => apiClient.get('/telemetry/agents', { params }),
  isolateAgent: (agentId: string, reason: string) => apiClient.post(`/telemetry/agents/${agentId}/isolate`, { reason }),
  releaseAgent: (agentId: string) => apiClient.post(`/telemetry/agents/${agentId}/release`),
  setAgentDetectionProfile: (agentId: string, payload: { profile: 'standard' | 'dev'; reason?: string }) =>
    apiClient.put<DetectionProfileMutationResult>(`/telemetry/agents/${encodeURIComponent(agentId)}/detection-profile`, payload),
  resetAgentDetectionProfile: (agentId: string, reason = '') =>
    apiClient.delete<DetectionProfileMutationResult>(`/telemetry/agents/${encodeURIComponent(agentId)}/detection-profile`, { params: reason ? { reason } : {} }),
}

export const agentsAPI = statsAPI

// ─── Health radice (audit: NON sotto /api/v1 — il brain espone /health/*
// al root; prima si chiamava /api/v1/health/* = 404 silenzioso con strip
// sempre "unknown"). Deriva l'origin togliendo il suffisso /api/v1.
const API_ORIGIN = API_BASE_URL.replace(/\/api\/v1\/?$/, '') || window.location.origin
export const healthAPI = {
  live: () => axios.get(`${API_ORIGIN}/health/live`, { timeout: 10000 }),
  ready: () => axios.get(`${API_ORIGIN}/health/ready`, { timeout: 10000 }),
}

// ─── Fleet M7: siti e stato ──────────────────────────────────────────────
export const fleetAPI = {
  assignSite: (agentId: string, site: string) =>
    apiClient.patch(`/telemetry/agents/${agentId}/site`, { site }),
}

// ─── Detection replay M4 ─────────────────────────────────────────────────
export const replayAPI = {
  run: (includeCanary = false) => apiClient.post('/rules/replay', { include_canary: includeCanary }),
}

// ─── Playbook dry-run M5 ─────────────────────────────────────────────────
export const dryRunAPI = {
  playbook: (id: number, alertId: number) =>
    apiClient.post(`/soar/playbooks/${id}/dry-run`, { alert_id: alertId }),
}

// ─── Integrazioni (chiavi API provider, es. OSINT) ─────────────────────
export const integrationsAPI = {
  status: () => apiClient.get('/integrations/settings'),
  setKey: (provider: string, value: string) =>
    apiClient.put('/integrations/settings', { provider, value }),
}

// ─── YARA & FIM ─────────────────────────────────────────────────────────────
export const yaraAPI = {
  list: () => apiClient.get('/yara/rules'),
  create: (data: {
    name: string; content: string; is_active: boolean; severity?: string;
    description?: string; tags?: string[]; mitre_technique_id?: string;
  }) => apiClient.post('/yara/rules', data),
  update: (id: number, data: {
    name?: string; content?: string; is_active?: boolean; severity?: string;
    description?: string; tags?: string[]; mitre_technique_id?: string;
  }) => apiClient.put(`/yara/rules/${id}`, data),
  remove: (id: number) => apiClient.delete(`/yara/rules/${id}`),
  scan: (agentId: string, targets: string[]) => apiClient.post(`/yara/agents/${agentId}/scan`, { targets }),
  feedStatus: () => apiClient.get('/yara/feeds/status'),
  syncFeeds: () => apiClient.post('/yara/feeds/sync'),
}

export const fimAPI = {
  get: (agentId: string) => apiClient.get(`/fim/agents/${agentId}/fim-watchlist`),
  set: (agentId: string, paths: string[], recursive: boolean) =>
    apiClient.put(`/fim/agents/${agentId}/fim-watchlist`, { paths, recursive }),
  reset: (agentId: string) => apiClient.delete(`/fim/agents/${agentId}/fim-watchlist`),
}

// ─── Device PKI M6 ───────────────────────────────────────────────────────
export const pkiAPI = {
  caCert: () => apiClient.get('/enroll/ca.crt'),
  revokeAgent: (agentId: string, reason = '') =>
    apiClient.post(`/enroll/agents/${agentId}/revoke`, { reason }),
  certStatus: (agentId: string) => apiClient.get(`/enroll/agents/${agentId}/certificate-status`),
  manifest: () => apiClient.get('/deploy/manifest'),
}

// ─── Alerts ──────────────────────────────────────────────────────────────────
export interface AlertDispositionPayload {
  disposition: 'true_positive' | 'false_positive' | 'inconclusive'
  reason: string
  evidence?: Record<string, unknown>
  expected_revision?: number
}

export interface AlertDispositionRecord {
  alert_id: number
  disposition: string | null
  previous_disposition?: string | null
  revision: number
  reason?: string | null
  evidence?: Record<string, unknown> | null
  actor?: { id?: number; username?: string; role?: string } | null
  decided_at?: string | null
  correction?: boolean
  changed?: boolean
  idempotent?: boolean
}

export interface AlertRemediationRecord {
  id: number
  alert_id?: number
  action: string
  target?: string | null
  status: string
  verified?: boolean
  attested?: boolean
  resolution_satisfied?: boolean
  verification_basis?: 'independent_technical' | 'operator_attestation' | string | null
  executed_at?: string | null
  details?: string | null
}

export interface RemediationVerificationPayload {
  outcome: 'attested' | 'failed'
  reason: string
  evidence?: Record<string, unknown>
}

export interface RemediationVerificationResult extends AlertRemediationRecord {
  verification?: {
    remediation_id?: number
    alert_id?: number
    outcome?: string
    status?: string
    previous_status?: string
    verification_basis?: string | null
    agent_status?: string | null
    reason?: string
    changed?: boolean
    idempotent?: boolean
    evidence_sha256?: string | null
    actor?: { id?: number; username?: string; role?: string }
    decided_at?: string | null
  }
  idempotent?: boolean
}

export interface AlertResolutionPlan {
  schema?: string
  alert_id?: number
  recommendation?: string
  reasons?: string[]
  requires_confirmation?: boolean
  proposed_actions?: Array<{ action?: string; label?: string; requires_approval?: boolean; reason?: string }>
  remediation_blockers?: unknown[]
  active_signals?: string[]
  open_incidents?: unknown[]
  auto_remediation_attempted?: boolean
  triage_muted_seconds?: number
  system_process?: { protected?: boolean; name?: string; reason?: string }
  malware?: {
    suspected_malware?: boolean
    has_persistence?: boolean
    malware_indicators?: string[]
    persistence_indicators?: string[]
  }
  containment?: {
    eligible?: boolean
    blocked_reason?: string | null
    actions?: Array<{ action?: string; label?: string; requires_approval?: boolean }>
  }
}

export interface ContainmentRequestResult {
  alert_id?: number
  status?: string
  actions?: string[]
  remediation_ids?: number[]
  no_command_sent?: boolean
  detail?: string
}

export interface ResolveWorkflowPayload {
  dry_run?: boolean
  scope?: 'safe' | 'stale' | 'duplicates' | 'spikes'
  older_than_hours?: number
  duplicate_window_hours?: number
  limit?: number
  reason?: string
}

export interface ResolveWorkflowResult {
  dry_run?: boolean
  scope?: string
  evaluated?: number
  eligible?: number
  resolved?: number
  skipped?: number
  eligible_sample?: Array<{ alert_id?: number; recommendation?: string; reasons?: string[] }>
  detail?: string
  triage_muted?: number
  auto_remediation_attempted?: boolean
}

export type AlertPageWindow<T = any> = {
  items: T[]
  total: number | null
  skip: number
  limit: number
}

export const alertsAPI = {
  getAlerts: (params = {}) => apiClient.get('/telemetry/alerts', { params }),
  // Exact server-side total and search via /alerts/page. Older Brain builds
  // without that route fall back to the legacy list + X-Total-Count header
  // instead of breaking the triage screen.
  getAlertsPage: async (params: { severity?: string; is_resolved?: boolean; skip?: number; limit?: number; q?: string } = {}): Promise<AlertPageWindow> => {
    try {
      const res = await apiClient.get('/telemetry/alerts/page', { params })
      const data = res.data || {}
      return {
        items: Array.isArray(data.items) ? data.items : [],
        total: typeof data.total === 'number' ? data.total : null,
        skip: typeof data.skip === 'number' ? data.skip : (params.skip ?? 0),
        limit: typeof data.limit === 'number' ? data.limit : (params.limit ?? 50),
      }
    } catch (error) {
      const status = (error as { response?: { status?: number } })?.response?.status
      if (status !== 404 && status !== 405 && status !== 422) throw error
      const res = await apiClient.get('/telemetry/alerts', { params })
      const header = res.headers?.['x-total-count']
      const parsed = header !== undefined && header !== null && String(header).trim() !== '' ? Number(header) : NaN
      return {
        items: Array.isArray(res.data) ? res.data : (Array.isArray(res.data?.items) ? res.data.items : []),
        total: Number.isFinite(parsed) ? parsed : null,
        skip: params.skip ?? 0,
        limit: params.limit ?? 50,
      }
    }
  },
  getAlert: (id: number) => apiClient.get<any>(`/telemetry/alerts/${id}`),
  getDisposition: (id: number) => apiClient.get<AlertDispositionRecord>(`/telemetry/alerts/${id}/disposition`),
  setDisposition: (id: number, payload: AlertDispositionPayload) =>
    apiClient.patch<AlertDispositionRecord>(`/telemetry/alerts/${id}/disposition`, payload),
  getRemediations: (params: { limit?: number } = {}) =>
    apiClient.get<AlertRemediationRecord[]>('/telemetry/remediations', { params }),
  decideRemediation: (remediationId: number, payload: ApprovalDecisionPayload) =>
    apiClient.post<AlertRemediationRecord>(`/telemetry/remediations/${remediationId}/approval`, payload),
  verifyRemediation: (remediationId: number, payload: RemediationVerificationPayload) =>
    apiClient.post<RemediationVerificationResult>(`/telemetry/remediations/${remediationId}/verify`, payload),
  resolveAlert: (id: number, resolved = true, options?: { confirm_risk?: boolean; reason?: string }) =>
    apiClient.patch(`/telemetry/alerts/${id}/resolve`, {
      resolved,
      ...(options?.confirm_risk ? { confirm_risk: true } : {}),
      ...(options?.reason ? { reason: options.reason } : {}),
    }),
  resolveAll: () => apiClient.post('/telemetry/alerts/resolve-all'),
  getResolutionPlan: (id: number) => apiClient.get<AlertResolutionPlan>(`/telemetry/alerts/${id}/resolution-plan`),
  resolveWorkflow: (payload: ResolveWorkflowPayload) =>
    apiClient.post<ResolveWorkflowResult>('/telemetry/alerts/resolve-workflow', payload),
  requestContainment: (id: number, payload: { confirm: boolean; reason?: string }) =>
    apiClient.post<ContainmentRequestResult>(`/telemetry/alerts/${id}/containment-request`, payload),
  deleteAll: () => apiClient.delete('/telemetry/alerts'),
}

// ─── Deploy ───────────────────────────────────────────────────────────────────
export const deployAPI = {
  createToken: (data: object) => apiClient.post('/deploy/token', data),
  listTokens: () => apiClient.get('/deploy/token'),
  revokeToken: (id: number) => apiClient.post(`/deploy/token/${id}/revoke`),
  listArtifacts: () => apiClient.get('/deploy/artifacts'),
  createJob: (data: object) => apiClient.post('/deploy/jobs', data, { timeout: 60000 }),
  listJobs: () => apiClient.get('/deploy/jobs'),
  getJob: (id: number) => apiClient.get(`/deploy/jobs/${id}`),
  pushUpdate: (agentId: string, version: string) => apiClient.post('/deploy/update-command', { agent_id: agentId, version }),
}

// ─── Discovery ────────────────────────────────────────────────────────────────
export const discoveryAPI = {
  scan: (data: object) => apiClient.post('/discovery/scan', data, { timeout: 120000 }),
  getHosts: () => apiClient.get('/discovery/hosts'),
  addManualHost: (data: object) => apiClient.post('/discovery/hosts/manual', data),
  getReputation: (params = {}) => apiClient.get('/discovery/reputation', { params }),
  upsertReputation: (data: object) => apiClient.post('/discovery/reputation', data),
  syncAgentStatus: () => apiClient.post('/discovery/sync-agent-status'),
  scanViaAgent: (agentId: string, data: object) => apiClient.post(`/discovery/scan-via-agent/${agentId}`, data, { timeout: 120000 }),
  startDemo: () => apiClient.post('/discovery/demo/start'),
  demoHeartbeat: () => apiClient.post('/discovery/demo/heartbeat'),
  deploymentPlan: (data: object) => apiClient.post('/discovery/deployment/plan', data),
}

// ─── OSINT / SentinelX ───────────────────────────────────────────────────────
export const osintAPI = {
  ipLookup: (ip: string, force = false) => apiClient.get(`/osint/ip/${ip}`, { params: { force } }),
  domainLookup: (domain: string, force = false) => apiClient.get(`/osint/domain/${domain}`, { params: { force } }),
  getHistory: (params = {}) => apiClient.get('/osint/history', { params }),
}

export interface SentinelXRule {
  id: string
  name: string
  description: string
  kind: string
  match_label: string
  proposal_kind: string
  enabled: boolean
  severity: string
  min_confidence: number
  auto_propose: boolean
  ttl_s: number
  dns_action?: string
}

export interface SentinelXProviderHealth {
  provider: string
  configured: boolean
  requires_key: boolean
  status: string
  badge: 'ok' | 'blocked' | 'unverified' | 'degraded' | string
  degraded: boolean
  note: string
  last_checked_at?: string | null
  last_success_at?: string | null
  last_error?: string | null
  timeout_s?: number
}

export interface SentinelXOsintStatus {
  mode: 'lab-only' | 'degraded' | 'live' | string
  badge: 'LAB-ONLY' | 'DEGRADED' | 'OK' | string
  degraded: boolean
  blocked: string[]
  degraded_providers: string[]
  unverified: string[]
  note: string
}

export interface SentinelXRulesResponse {
  rules: SentinelXRule[]
  providers: Record<string, boolean>
  provider_health?: Record<string, SentinelXProviderHealth>
  osint_status?: SentinelXOsintStatus
}

export interface SentinelXVerdict {
  id: number
  timestamp?: string | null
  severity: string
  agent_id: string
  agent_hostname?: string | null
  process_name?: string | null
  event_type: string
  description: string
  is_resolved?: boolean | null
  evidence?: Record<string, any>
}

export interface SentinelXProposal {
  id: string
  action: string
  selector: string
  value: string
  match?: Record<string, unknown>
  ttl_s: number
  scope: string
  reason: string
  incident_id?: string | null
  ticket_ref?: string | null
  state: string
  provider: string
  target_type?: string | null
  target?: string | null
  target_label?: string | null
  created_by?: string
  created_at?: string | null
  updated_at?: string | null
  expires_at?: string | null
  last_error?: string | null
}

export interface SentinelXRuleProposal {
  id: string
  status: string
  title: string
  description?: string
  severity?: string
  target_field?: string
  pattern?: string
  conditions?: { logic?: string; conditions?: Array<{ target_field: string; pattern: string; operator: string }> }
  support?: { events?: number; distinct_agents?: number; distinct_days?: number }
  validation?: {
    broad_applicability?: boolean
    gate?: string
    positive_events?: number
    positive_matched?: number
    distinct_agents?: number
    distinct_days?: number
    negative_controls?: number
    negative_matches?: number
    explanation?: string
  }
  review?: { required?: boolean; approved_by?: string | null; approved_at?: string | null; rule_id?: number | null; reason?: string | null }
  created_at?: string | null
}

interface SentinelXRuleProposalsResponse {
  items: SentinelXRuleProposal[]
  stats?: Record<string, unknown>
  rejections?: Array<{ process_name?: string; reason?: string; support?: number }>
}

export const sentinelxAPI = {
  getRules: () => apiClient.get<SentinelXRulesResponse>('/sentinelx/rules'),
  getRuleProposals: (params: { status?: string } = {}) =>
    apiClient.get<SentinelXRuleProposalsResponse>('/sentinelx/rule-proposals', { params }),
  scanRuleProposals: () =>
    apiClient.post<SentinelXRuleProposalsResponse>('/sentinelx/rule-proposals/scan'),
  approveRuleProposal: (id: string, payload: { reason?: string; activate?: boolean } = {}) =>
    apiClient.post<{ created: boolean; rule?: { id: number; name: string; is_active: boolean } }>(
      `/sentinelx/rule-proposals/${encodeURIComponent(id)}/approve`, payload,
    ),
  updateRule: (id: string, changes: Partial<Pick<SentinelXRule, 'enabled' | 'auto_propose' | 'min_confidence' | 'severity' | 'ttl_s' | 'dns_action'>>) =>
    apiClient.patch<SentinelXRule>(`/sentinelx/rules/${encodeURIComponent(id)}`, changes),
  getVerdicts: (params: { limit?: number } = {}) =>
    apiClient.get<{ items: SentinelXVerdict[] }>('/sentinelx/verdicts', { params }),
  getProposals: (params: { limit?: number } = {}) =>
    apiClient.get<{ items: SentinelXProposal[] }>('/sentinelx/proposals', { params }),
}

export const aiAPI = {
  status: () => apiClient.get('/ai/status'),
  getSettings: () => apiClient.get('/ai/settings'),
  setSettings: (data: { provider?: string; model?: string; automatic_enrich?: boolean }) =>
    apiClient.put('/ai/settings', data),
  chat: (
    prompt: string,
    model?: string | undefined,
    threadId?: string | number | null,
    options?: {
      include_context?: boolean
      allow_cloud_context?: boolean
      context_at?: string
      context_minutes?: number
    },
  ) => apiClient.post(
    '/ai/chat',
    { prompt, model, thread_id: threadId, ...(options || {}) },
    { timeout: 300000 },
  ),
  getThreads: () => apiClient.get('/ai/threads'),
  getMessages: (threadId: string | number) => apiClient.get(`/ai/threads/${threadId}/messages`),
  deleteThread: (threadId: string | number) => apiClient.delete(`/ai/threads/${threadId}`),
}

// ─── Playbooks / SOAR ────────────────────────────────────────────────────────
export interface ApprovalDecisionPayload {
  decision: 'approved' | 'rejected'
  reason?: string
}

export interface PlaybookApprovalActor {
  id?: number | null
  username?: string | null
  role?: string | null
}

export interface PlaybookApprovalInfo {
  decision?: 'pending' | 'approved' | 'rejected' | string
  required_approver?: string | null
  requested_by?: PlaybookApprovalActor | null
  requested_at?: string | null
  actor?: PlaybookApprovalActor | null
  decided_at?: string | null
  reason?: string | null
}

export interface PlaybookExecutionAction {
  id?: number
  action_type?: string
  target?: string
  params?: Record<string, unknown>
  order?: number
  autonomy?: string
  risk?: string
  reversible?: boolean
  approver?: string
  auto_eligible?: boolean
  preconditions?: string
  decision?: string
  reason?: string
  status?: string
  output?: string
  command?: string
  delivery_id?: string
}

export interface PlaybookExecutionResult {
  decision?: string
  approval?: PlaybookApprovalInfo
  reason?: string | string[]
  actions?: PlaybookExecutionAction[]
  actor?: PlaybookApprovalActor
  error?: string | null
  dry_run?: boolean
}

export interface PlaybookExecutionRecord {
  id: number
  playbook_id?: number
  alert_id?: number | null
  triggered_by?: number | null
  status?: string
  approval?: PlaybookApprovalInfo | null
  result?: PlaybookExecutionResult | null
  started_at?: string | null
  completed_at?: string | null
}

export interface PlaybookActionGateMeta {
  id?: number
  action_type: string
  target?: string
  params?: Record<string, unknown> | null
  order?: number
  autonomy?: 'recommended' | 'auto' | string
  risk?: string
  reversible?: boolean
  approver?: string
  auto_eligible?: boolean
}

export interface PlaybookRecord {
  id: number
  name: string
  description?: string | null
  is_active?: boolean
  trigger_event_type?: string | null
  trigger_severity?: string | null
  trigger_process_name?: string | null
  actions?: PlaybookActionGateMeta[]
}

export const playbookAPI = {
  getPlaybooks: () => apiClient.get<PlaybookRecord[]>('/soar/playbooks'),
  createPlaybook: (data: object) => apiClient.post('/soar/playbooks', data),
  updatePlaybook: (id: number, data: object) => apiClient.put(`/soar/playbooks/${id}`, data),
  deletePlaybook: (id: number) => apiClient.delete(`/soar/playbooks/${id}`),
  getExecutions: (params = {}) => apiClient.get<PlaybookExecutionRecord[]>('/soar/playbook-executions', { params }),
  decideExecution: (executionId: number, payload: ApprovalDecisionPayload) =>
    apiClient.post<PlaybookExecutionRecord>(`/soar/playbook-executions/${executionId}/approval`, payload),
}

// ─── Incidents (SOC) ─────────────────────────────────────────────────────────
export const incidentsAPI = {
  list: (params = {}) => apiClient.get('/soc/incidents', { params }),
  get: (id: number) => apiClient.get(`/soc/incidents/${id}`),
  create: (data: object) => apiClient.post('/soc/incidents', data),
  update: (id: number, data: object) => apiClient.patch(`/soc/incidents/${id}`, data),
  attach: (id: number, alertIds: number[]) => apiClient.post(`/soc/incidents/${id}/alerts`, alertIds),
  autoGroup: () => apiClient.post('/soc/incidents/auto-group'),
  assignees: () => apiClient.get('/soc/incidents/assignees'),
}

// ─── Audit ───────────────────────────────────────────────────────────────────
export const auditAPI = {
  getLogs: (params = {}) => apiClient.get('/audit/logs', { params }),
}

// ─── Syslog ──────────────────────────────────────────────────────────────────
export const syslogAPI = {
  getEvents: (params = {}) => apiClient.get('/syslog/events', { params }),
}

// ─── SIEM: sorgenti di log, ingestione, ricerca sugli eventi normalizzati ────
export const siemAPI = {
  // Sorgenti configurate + salute (ultimo evento, eventi non riconosciuti)
  getSources: () => apiClient.get('/ingest/sources'),
  createSource: (data: { name: string; parser?: string; source_type?: string; description?: string }) =>
    apiClient.post('/ingest/sources', data),
  // Catalogo dei parser: unica fonte di verità per la UI
  getCatalog: () => apiClient.get('/ingest/catalog'),
  getStats: (hours = 24) => apiClient.get('/ingest/stats', { params: { hours } }),
  getDetectionCoverage: () => apiClient.get('/ingest/detection-coverage'),
  // Prova un parser senza salvare nulla (integrazione di una sorgente nuova)
  testParser: (data: { parser: string; payload: unknown }) => apiClient.post('/ingest/test', data),
  // Ricerca: POST strutturata (filtri) e GET semplice (link condivisibili)
  search: (body: object) => apiClient.post('/search/events', body),
  searchSimple: (params = {}) => apiClient.get('/search/events', { params }),
  getFields: () => apiClient.get('/search/fields'),
  getEventStats: (hours = 24) => apiClient.get('/search/stats', { params: { hours } }),
}

// ─── Detection coverage and governed suppressions ───────────────────────────
export interface NetworkCoverageRule {
  id: string
  title: string
  engine: string
  severity?: string | null
  mitre: { id: string; name: string }[]
}

export interface NetworkCoverageCapability {
  id: string
  available: boolean
  label: string
  detail: string
}

export interface NetworkCoverageSection {
  rules: NetworkCoverageRule[]
  rule_count: number
  techniques: { id: string; name: string }[]
  capabilities: NetworkCoverageCapability[]
}

export interface NetworkCoverageResponse {
  firewall: NetworkCoverageSection
  dns: NetworkCoverageSection
  formats: Record<string, string[]>
  engines: Record<string, number>
  generated_from: string
}

export const detectionsAPI = {
  coverage: (platform?: string) =>
    apiClient.get('/detections/coverage', { params: platform ? { platform } : {} }),
  networkCoverage: () => apiClient.get<NetworkCoverageResponse>('/detections/network-coverage'),
}

export const suppressionsAPI = {
  list: (includeExpired = false) =>
    apiClient.get('/suppressions', { params: { include_expired: includeExpired } }),
  create: (payload: { rule_id: string; reason: string; expires_at: string; scope: Record<string, unknown> }) =>
    apiClient.post('/suppressions', payload),
  revoke: (id: number) => apiClient.delete(`/suppressions/${id}`),
}

// ─── Unified SOC timeline ────────────────────────────────────────────────────
export const timelineAPI = {
  query: (params: { hours?: number; limit?: number; sources?: string } = {}) =>
    apiClient.get('/timeline', { params }),
}

// ─── Time Machine (closed read-only replay window) ───────────────────────────
export const timeMachineAPI = {
  query: (params: { at?: string; minutes?: number; limit?: number; sources?: string } = {}) =>
    apiClient.get('/time-machine', { params }),
}

// ─── Kraken (separate service; read-only view + delegated SSO) ──────────────
export const deceptionAPI = {
  overview: (hours = 24) => apiClient.get('/deception/overview', { params: { hours } }),
  ssoToken: () => apiClient.post('/deception/token'),
}

// ─── Rules ───────────────────────────────────────────────────────────────────
export const rulesAPI = {
  getCoverage: () => apiClient.get('/rules/coverage'),
  getRules: () => apiClient.get('/rules'),
  createRule: (data: object) => apiClient.post('/rules', data),
  updateRule: (id: number, data: object) => apiClient.patch(`/rules/${id}`, data),
  deleteRule: (id: number) => apiClient.delete(`/rules/${id}`),
}

// ─── Network policy (firewall + DNS rules) and observed flows ───────────────
export interface PolicyRule {
  id: string
  created_by?: string
  created_at?: string
  updated_at?: string
  action: string
  selector: string
  value: string
  match?: Record<string, unknown>
  ttl_s: number
  scope: string
  reason: string
  incident_id?: string | null
  ticket_ref?: string | null
  state: string
  provider: string
  target_type?: string | null
  target?: string | null
  target_label?: string | null
  force_shared_ip?: boolean
  approved_by?: string | null
  applied_at?: string | null
  expires_at?: string | null
  last_error?: string | null
}

export interface PolicyDevice {
  device_id: string
  device_label?: string | null
  os_type?: string | null
  status: string
  applied_ruleset_hash?: string | null
  detail?: string | null
  command?: string | null
  updated_at?: string | null
  confirmed_at?: string | null
}

export interface FirewallTarget {
  agent_id: string
  hostname?: string | null
  os_type?: string | null
  agent_type?: string | null
  ip_address?: string | null
  last_seen?: string | null
  is_demo?: boolean
  group?: string | null
}

export interface FirewallTargetsResponse {
  agents: FirewallTarget[]
  groups: string[]
}

export interface FlowRecord {
  id: number
  agent_id?: string | null
  agent_hostname?: string | null
  exporter?: string | null
  flow_id?: string | null
  timestamp?: string | null
  src_ip?: string
  src_port?: number | null
  dst_ip?: string
  dst_port?: number | null
  flow_proto?: string | null
  direction?: string | null
  flow_state?: string | null
  flow_bytes?: number | null
  flow_packets?: number | null
  owner_process?: string | null
  dns_qname?: string | null
  flow_sensor?: string | null
  flow_truncated?: boolean
}

export interface CaptureSession {
  id: string
  agent_id: string
  source?: 'live' | 'ring' | string
  iface: string
  actor: string
  reason: string
  duration_s: number
  max_bytes: number
  max_packets: number
  state: string
  detail?: string | null
  file_sha256?: string | null
  file_bytes?: number | null
  created_by: string
  created_at?: string | null
  updated_at?: string | null
  completed_at?: string | null
}

export interface HoneytokenFile {
  canary_id: string
  agent_id: string
  path: string
  kind: string
  mode?: 'defense' | 'lab'
  sha256: string
  decoy_username: string
  state: string
  mechanism: string
  created_at?: string | null
  updated_at?: string | null
}

export interface HoneytokenProposal {
  type?: string
  provider?: string
  applyable?: boolean
  reason?: string
  effect?: string
  rollback?: string
  last_error?: string | null
}

export interface HoneytokenIncident {
  id: number
  canary_id: string
  agent_id: string
  alert_id?: number | null
  severity?: string | null
  scanner?: boolean
  decoy_path?: string | null
  access_mechanism?: string | null
  access_process?: string | null
  proposal?: HoneytokenProposal | null
  containment_status?: string | null
  containment_attempted?: boolean
  policy_rule_id?: string | null
  created_at?: string | null
}

export type OcsfSchema = {
  ocsf_version?: string
  product?: { vendor_name?: string; name?: string; version?: string }
  mappings?: { source: string; target_class_uid: number; target_class_name: string; target_category: string; fields: string[] }[]
  endpoints?: Record<string, string>
  notes?: string
}

const makeRuleAPI = (base: string) => ({
  listRules: (params: { state?: string; provider?: string } = {}) =>
    apiClient.get(`${base}/rules`, { params }),
  createRule: (payload: Record<string, unknown>) =>
    apiClient.post(`${base}/rules`, payload),
  approve: (id: string) => apiClient.post(`${base}/rules/${encodeURIComponent(id)}/approve`),
  dryRun: (id: string) => apiClient.post(`${base}/rules/${encodeURIComponent(id)}/dry-run`),
  apply: (id: string) => apiClient.post(`${base}/rules/${encodeURIComponent(id)}/apply`),
  rollback: (id: string) => apiClient.post(`${base}/rules/${encodeURIComponent(id)}/rollback`),
  devices: (id: string) => apiClient.get(`${base}/rules/${encodeURIComponent(id)}/devices`),
})

export const firewallAPI = {
  ...makeRuleAPI('/firewall'),
  targets: () => apiClient.get<FirewallTargetsResponse>('/firewall/targets'),
}

export const dnsAPI = makeRuleAPI('/dns')

export const captureAPI = {
  list: (params: { agent_id?: string; state?: string; limit?: number } = {}) =>
    apiClient.get<CaptureSession[]>('/capture/sessions', { params }),
  create: (payload: {
    agent_id: string; source?: 'live' | 'ring'; iface: string; reason: string; duration_s: number; max_bytes: number; max_packets: number
  }) => apiClient.post<CaptureSession>('/capture/sessions', payload),
  stop: (id: string) =>
    apiClient.post<CaptureSession>(`/capture/sessions/${encodeURIComponent(id)}/stop`),
  download: (id: string) =>
    apiClient.get(`/capture/sessions/${encodeURIComponent(id)}/download`, { responseType: 'blob' }),
}

// Legacy alias kept for API compatibility; new pages use firewallAPI, dnsAPI and captureAPI.
export const policyAPI = {
  ...makeRuleAPI('/policy'),
  listCaptures: (params: { agent_id?: string; state?: string; limit?: number } = {}) =>
    captureAPI.list(params),
  createCapture: (payload: {
    agent_id: string; source?: 'live' | 'ring'; iface: string; reason: string; duration_s: number; max_bytes: number; max_packets: number
  }) => captureAPI.create(payload),
  stopCapture: (id: string) => captureAPI.stop(id),
}

export interface FlowListResponse {
  count: number
  total?: number
  offset?: number
  limit?: number
  flows: FlowRecord[]
}

export const flowsAPI = {
  list: (params: {
    hours?: number; limit?: number; offset?: number
    src_ip?: string; dst_ip?: string; exporter?: string; flow_sensor?: string
  } = {}) =>
    apiClient.get<FlowListResponse>('/flows', { params }),
}

// ─── Honeytokens (decoys, distribution, incidents) ──────────────────────────
export const honeytokenAPI = {
  listFiles: (params: { agent_id?: string; state?: string } = {}) =>
    apiClient.get<HoneytokenFile[]>('/honeytoken/files', { params }),
  generate: (agentId: string, profile: 'windows' | 'linux', mode: 'defense' | 'lab' = 'defense') =>
    apiClient.post<HoneytokenFile[]>(`/honeytoken/agents/${encodeURIComponent(agentId)}/generate`, { profile, mode }),
  distribute: (agentId: string, canaryIds?: string[]) =>
    apiClient.post(`/honeytoken/agents/${encodeURIComponent(agentId)}/distribute`,
      canaryIds && canaryIds.length ? { canary_ids: canaryIds } : {}),
  requestInventory: (agentId: string) =>
    apiClient.post(`/honeytoken/agents/${encodeURIComponent(agentId)}/inventory`),
  retire: (canaryId: string) =>
    apiClient.post<HoneytokenFile>(`/honeytoken/files/${encodeURIComponent(canaryId)}/retire`),
  listIncidents: (params: { agent_id?: string; canary_id?: string } = {}) =>
    apiClient.get<HoneytokenIncident[]>('/honeytoken/incidents', { params }),
  containIncident: (incidentId: number) =>
    apiClient.post<HoneytokenIncident>(`/honeytoken/incidents/${incidentId}/contain`),
}

// ─── OCSF export ────────────────────────────────────────────────────────────
export interface OcsfEvent {
  class_uid?: number
  class_name?: string
  time_dt?: string | null
  time?: number | null
  severity?: string | null
  status?: string | null
  finding_info?: { title?: string; uid?: string }
  unmapped?: { aegis?: { hostname?: string | null; agent_id?: string } }
}

export const ocsfAPI = {
  schema: () => apiClient.get<OcsfSchema>('/ocsf/schema'),
  alerts: (params: { limit?: number; severity?: string; unresolved_only?: boolean } = {}) =>
    apiClient.get<{ ocsf_version?: string; count?: number; events?: OcsfEvent[] }>('/ocsf/alerts', { params }),
  downloadAlerts: (params: { limit?: number; severity?: string; unresolved_only?: boolean } = {}) =>
    apiClient.get('/ocsf/alerts', { params: { ...params, download: true }, responseType: 'blob' }),
}

// ─── SOC Workbench (API 0036–0039) and Ingest Health (0039) ─────────────────
export interface SocIngestSlo {
  id?: number
  source_id?: number
  source_name?: string
  enabled?: boolean
  stale_after_seconds?: number
  min_recent_events?: number
  max_invalid_ratio?: number | null
  updated_by?: number | null
  updated_at?: string | null
}

export interface SocIngestHealthItem {
  id: number
  name: string
  source_type: string
  parser: string
  description?: string | null
  enabled: boolean
  state: 'healthy' | 'stale' | 'degraded' | 'no_data' | 'disabled' | string
  last_event_at?: string | null
  age_seconds?: number | null
  lag_seconds?: number | null
  recent_events?: number
  events_total?: number
  events_invalid?: number
  events_dropped?: number
  dropped_semantics?: string
  invalid_ratio?: number
  last_error?: string | null
  slo?: SocIngestSlo | null
  slo_status?: 'not_configured' | 'disabled' | 'ok' | 'breach' | string
  slo_compliant?: boolean | null
  slo_breaches?: string[]
}

export interface SocIngestHealthResponse {
  generated_at?: string
  overall?: string
  stale_after_seconds?: number
  lookback_seconds?: number
  summary?: {
    registered?: number
    enabled?: number
    by_state?: Record<string, number>
    unregistered_recent?: number
    slo?: Record<string, number>
  }
  items: SocIngestHealthItem[]
  unregistered_recent?: Array<{ source?: string; count?: number; last_seen_at?: string | null }> | unknown[]
  dropped_semantics?: string
  note?: string
}

export interface SocIngestSnapshot {
  id: number
  source_id?: number
  source_name?: string
  captured_at?: string
  state?: string
  age_seconds?: number | null
  lag_seconds?: number | null
  recent_events?: number
  events_total?: number
  events_invalid?: number
  events_dropped?: number
  invalid_ratio?: number
  slo_status?: string
  compliant?: boolean | null
  breaches?: string[]
  slo_config?: Record<string, unknown> | null
}

export interface SocCorrelationRule {
  id: number
  name: string
  version: number
  description?: string | null
  severity?: string
  enabled: boolean
  window_seconds: number
  entity_type: string
  stages?: unknown[]
  mitre_technique_id?: string | null
  created_by?: number | null
  created_at?: string | null
  updated_at?: string | null
  immutable_definition?: boolean
}

export interface SocCorrelationMatch {
  id: number
  rule_id?: number
  rule_name?: string
  rule_version?: number
  entity_type?: string
  entity_value?: string
  severity?: string
  matched_at?: string
  dedupe_key?: string
  alert_id?: number | null
  emitted?: boolean
  already_emitted?: boolean
  truncated?: boolean
  [key: string]: unknown
}

export interface SocCorrelationEvaluation {
  generated_at?: string
  dry_run: boolean
  rules_scanned: number
  rules_skipped: number
  events_scanned: number
  events_truncated: boolean
  matches: SocCorrelationMatch[]
  match_count: number
  emitted_alert_count: number
  emitted_alerts?: Array<Record<string, unknown>>
  limits?: Record<string, number>
  automatic_actions?: boolean
  note?: string
}

export interface SocSavedQuery {
  id: number
  user_id?: number
  name: string
  description?: string | null
  kind: string
  params?: Record<string, unknown>
  is_shared?: boolean
  created_at?: string | null
  updated_at?: string | null
}

export interface SocHuntingCase {
  id: number
  title: string
  description?: string | null
  status: string
  alert_id?: number | null
  incident_id?: number | null
  hostname?: string | null
  created_by?: number | null
  created_at?: string | null
  updated_at?: string | null
}

export interface SocHuntSchedule {
  id: number
  case_id: number
  saved_query_id: number
  name?: string | null
  interval_seconds: number
  enabled: boolean
  next_run_at?: string | null
  last_run_at?: string | null
  last_result_hash?: string | null
  last_result_count?: number | null
  created_by?: number | null
  created_at?: string | null
  updated_at?: string | null
}

export interface SocHuntScheduleRun {
  id: number
  schedule_id: number
  run_id?: number | null
  saved_query_id?: number | null
  result_hash?: string | null
  result_count?: number | null
  previous_hash?: string | null
  previous_count?: number | null
  outcome?: string
  change_detected?: boolean
  evidence_id?: number | null
  error?: string | null
  created_at?: string | null
}

export interface SocHuntRunNowResponse {
  schedule: SocHuntSchedule
  schedule_run: SocHuntScheduleRun
  run: Record<string, unknown>
  evidence?: Record<string, unknown> | null
  automatic_suppression?: boolean
  automatic_actions?: boolean
}

export interface SocDetectionProposal {
  id: number
  case_id: number
  hypothesis_version_id?: number | null
  alert_id?: number | null
  title: string
  description?: string | null
  severity?: string | null
  target_field: string
  pattern?: string | null
  conditions?: unknown[]
  status: 'draft' | 'reviewed' | 'approved' | 'inactive' | string
  created_by?: number | null
  created_at?: string | null
  updated_at?: string | null
  rule_created?: boolean
  rule_activated?: boolean
}

export interface SocProposalTransition {
  id: number
  proposal_id: number
  from_status: string
  to_status: string
  actor_id?: number | null
  note?: string | null
  backtest_report?: Record<string, unknown> | null
  rule_diff?: Record<string, unknown> | null
  created_at?: string | null
}

export interface SocProposalTransitionsResponse {
  items: SocProposalTransition[]
  total: number
  current_status: string
  allowed_next: string[]
}

export const socAPI = {
  ingestHealth: (params: { stale_after_seconds?: number; lookback_seconds?: number } = {}) =>
    apiClient.get<SocIngestHealthResponse>('/soc/ingest-health', { params }),
  ingestHealthHistory: (params: { source?: string; hours?: number; limit?: number } = {}) =>
    apiClient.get<{ items: SocIngestSnapshot[]; total: number; source?: string | null; hours?: number; limit?: number; note?: string }>('/soc/ingest-health/history', { params }),
  ingestSlo: () =>
    apiClient.get<{ items: SocIngestSlo[]; total: number }>('/soc/ingest-health/slo'),
  putIngestSlo: (sourceName: string, payload: { enabled: boolean; stale_after_seconds?: number; min_recent_events?: number; max_invalid_ratio?: number | null }) =>
    apiClient.put<SocIngestSlo>(`/soc/ingest-health/slo/${encodeURIComponent(sourceName)}`, payload),
  deleteIngestSlo: (sourceName: string) =>
    apiClient.delete(`/soc/ingest-health/slo/${encodeURIComponent(sourceName)}`),
  captureIngestSnapshot: (payload: { stale_after_seconds?: number; lookback_seconds?: number } = {}) =>
    apiClient.post('/soc/ingest-health/snapshot', payload),
  correlationRules: (params: { name?: string; enabled?: boolean } = {}) =>
    apiClient.get<{ items: SocCorrelationRule[]; total: number; note?: string }>('/soc/correlation/rules', { params }),
  createCorrelationRule: (payload: Record<string, unknown>) =>
    apiClient.post<SocCorrelationRule>('/soc/correlation/rules', payload),
  patchCorrelationRule: (ruleId: number, payload: { enabled?: boolean; description?: string }) =>
    apiClient.patch<{ rule: SocCorrelationRule; disabled_other_versions?: number }>(`/soc/correlation/rules/${ruleId}`, payload),
  evaluateCorrelation: (payload: { dry_run: boolean; limit_rules?: number; max_events?: number }) =>
    apiClient.post<SocCorrelationEvaluation>('/soc/correlation/evaluate', payload),
  correlationMatches: (params: { rule_id?: number; limit?: number } = {}) =>
    apiClient.get<{ items: SocCorrelationMatch[]; total: number }>('/soc/correlation/matches', { params }),
  savedQueries: (params: { include_shared?: boolean; kind?: string } = {}) =>
    apiClient.get<{ items: SocSavedQuery[]; total?: number }>('/soc/saved-queries', { params }),
  createSavedQuery: (payload: { name: string; description?: string; kind: string; params: Record<string, unknown>; is_shared?: boolean }) =>
    apiClient.post<SocSavedQuery>('/soc/saved-queries', payload),
  huntingCases: (params: { status?: string; alert_id?: number; limit?: number } = {}) =>
    apiClient.get<{ items: SocHuntingCase[]; total: number; statuses?: string[] }>('/soc/hunting/cases', { params }),
  createHuntingCase: (payload: { title: string; description?: string; status?: string; alert_id?: number; hostname?: string }) =>
    apiClient.post<SocHuntingCase>('/soc/hunting/cases', payload),
  huntSchedules: (caseId: number) =>
    apiClient.get<{ items: SocHuntSchedule[]; total: number; note?: string }>(`/soc/hunting/cases/${caseId}/schedules`),
  createHuntSchedule: (caseId: number, payload: { saved_query_id: number; name?: string; interval_seconds: number; enabled: boolean }) =>
    apiClient.post<SocHuntSchedule>(`/soc/hunting/cases/${caseId}/schedules`, payload),
  patchHuntSchedule: (scheduleId: number, payload: { name?: string; interval_seconds?: number; enabled?: boolean }) =>
    apiClient.patch<SocHuntSchedule>(`/soc/hunting/schedules/${scheduleId}`, payload),
  runHuntSchedule: (scheduleId: number) =>
    apiClient.post<SocHuntRunNowResponse>(`/soc/hunting/schedules/${scheduleId}/run`),
  huntScheduleRuns: (scheduleId: number, params: { limit?: number } = {}) =>
    apiClient.get<{ items: SocHuntScheduleRun[]; total: number }>(`/soc/hunting/schedules/${scheduleId}/runs`, { params }),
  runDueHuntSchedules: (payload: { limit: number } = { limit: 20 }) =>
    apiClient.post('/soc/hunting/schedules/run-due', payload),
  proposals: (caseId: number) =>
    apiClient.get<{ items: SocDetectionProposal[]; total: number; statuses?: string[]; note?: string }>(`/soc/hunting/cases/${caseId}/proposals`),
  createProposal: (caseId: number, payload: Record<string, unknown>) =>
    apiClient.post<SocDetectionProposal>(`/soc/hunting/cases/${caseId}/proposals`, payload),
  transitionProposal: (caseId: number, proposalId: number, payload: { to_status: string; note?: string; backtest_report?: Record<string, unknown> }) =>
    apiClient.post<{ proposal: SocDetectionProposal; transition: SocProposalTransition }>(`/soc/hunting/cases/${caseId}/proposals/${proposalId}/transition`, payload),
  proposalTransitions: (caseId: number, proposalId: number) =>
    apiClient.get<SocProposalTransitionsResponse>(`/soc/hunting/cases/${caseId}/proposals/${proposalId}/transitions`),
}

export default apiClient
