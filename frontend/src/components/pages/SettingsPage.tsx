import { useEffect, useMemo, useState, type KeyboardEvent as ReactKeyboardEvent } from 'react'
import {
  Activity, AlertTriangle, Bell, Check, ExternalLink, KeyRound, Keyboard, Lock,
  MonitorSmartphone, RefreshCw, RotateCcw, Shield, Sparkles,
} from 'lucide-react'
import { useAppStore } from '@/store/appStore'
import { useRovingList } from '@/hooks/useRovingList'
import { apiClient, aiAPI, authAPI, devicesAPI, healthAPI, integrationsAPI } from '@/services/api'
import { PermissionGate } from '@/components/common/PermissionGate'
import {
  SHORTCUT_ACTIONS, bindingFromEvent, bindingTokens, formatBinding,
  normalizeBinding, validateShortcut,
} from '@/lib/shortcuts'
import { getPreferredTheme, setTheme } from '@/lib/theme'
import { cn } from '@/lib/utils'
import { hasAnyPerm } from '@/lib/permissions'

interface ProviderSetting {
  key: string
  label: string
  env_var: string
  help_text: string
  docs_url: string
  source: 'env' | 'database' | 'not set'
  active: boolean
  masked: string
  overridable: boolean
}

/** Banner used for inline save / validation feedback inside a settings panel. */
function Notice({ tone = 'ok', children }: { tone?: 'ok' | 'error'; children: React.ReactNode }) {
  return (
    <div
      role="status"
      className={cn(
        'flex items-start gap-2 rounded-md border px-3 py-2 text-xs',
        tone === 'error'
          ? 'border-[hsl(var(--severity-critical)/0.3)] bg-[hsl(var(--severity-critical)/0.08)] text-[hsl(var(--severity-critical))]'
          : 'border-[hsl(var(--border))] bg-[hsl(var(--surface-1))] text-[hsl(var(--muted-foreground))]',
      )}
    >
      {tone === 'error'
        ? <AlertTriangle size={13} className="mt-0.5 shrink-0" aria-hidden="true" />
        : <Check size={13} className="mt-0.5 shrink-0 text-[hsl(var(--primary))]" aria-hidden="true" />}
      <span>{children}</span>
    </div>
  )
}

function ToggleRow({
  title, description, checked, onChange, disabled,
}: {
  title: string
  description: string
  checked: boolean
  onChange: () => void
  disabled?: boolean
}) {
  return (
    <div className="flex items-center justify-between gap-4 py-2.5">
      <div className="min-w-0">
        <p className="text-sm font-medium text-foreground">{title}</p>
        <p className="mt-0.5 text-xs leading-relaxed text-[hsl(var(--muted-foreground))]">{description}</p>
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        aria-label={title}
        disabled={disabled}
        onClick={onChange}
        className={cn(
          'relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition-colors disabled:opacity-50',
          checked
            ? 'border-[hsl(var(--primary))] bg-[hsl(var(--primary))]'
            : 'border-[hsl(var(--border))] bg-[hsl(var(--secondary))]',
        )}
      >
        <span
          className={cn(
            'inline-block h-3.5 w-3.5 rounded-full bg-[hsl(var(--primary-foreground))] transition-transform',
            checked ? 'translate-x-[1.05rem]' : 'translate-x-[0.15rem]',
            !checked && 'bg-[hsl(var(--muted-foreground))]',
          )}
        />
      </button>
    </div>
  )
}

function ApiKeysSection() {
  const [providers, setProviders] = useState<ProviderSetting[]>([])
  const [drafts, setDrafts] = useState<Record<string, string>>({})
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState<{ tone: 'ok' | 'error'; text: string } | null>(null)

  const load = async () => {
    try {
      const res = await integrationsAPI.status()
      setProviders(res.data?.providers || [])
    } catch {
      setProviders([])
    }
  }

  useEffect(() => { load() }, [])

  const save = async (p: ProviderSetting) => {
    setBusy(true); setMsg(null)
    try {
      await integrationsAPI.setKey(p.key, drafts[p.key] ?? '')
      setDrafts(d => ({ ...d, [p.key]: '' }))
      await load()
      setMsg({ tone: 'ok', text: `${p.label} updated.` })
    } catch (e: unknown) {
      const status = (e as { response?: { status?: number } })?.response?.status
      setMsg({
        tone: 'error',
        text: status === 403 ? 'Admin role required to change API keys.' : 'Save failed.',
      })
    } finally { setBusy(false) }
  }

  if (!providers.length) {
    return (
      <div className="space-y-3">
        <p className="text-sm text-[hsl(var(--muted-foreground))]">
          No provider configured, or the backend is unreachable.
        </p>
        <button onClick={load} className="btn btn-ghost btn-sm">
          <RefreshCw size={13} aria-hidden="true" /> Reload
        </button>
      </div>
    )
  }

  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between gap-3">
        <p className="text-xs text-[hsl(var(--muted-foreground))]">
          Keys are write-only: the console shows only a masked value. Saving an empty field removes a dashboard override.
        </p>
        <button onClick={load} className="btn btn-ghost btn-sm shrink-0">
          <RefreshCw size={13} aria-hidden="true" /> Reload
        </button>
      </div>
      {msg && <Notice tone={msg.tone}>{msg.text}</Notice>}
      <div className="space-y-4">
        {providers.map(p => (
          <div key={p.key} className="rounded-lg border border-[hsl(var(--border))] bg-[hsl(var(--surface-1))] p-3.5">
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <label className="text-xs font-semibold text-foreground">{p.label}</label>
                {p.active ? (
                  <span className="badge badge-ok">
                    {p.source === 'env' ? `from env · ${p.masked}` : `dashboard · ${p.masked}`}
                  </span>
                ) : (
                  <span className="badge">not set</span>
                )}
              </div>
              <a
                href={p.docs_url}
                target="_blank"
                rel="noreferrer"
                className="flex items-center gap-1 text-[11px] text-[hsl(var(--primary))] hover:underline"
              >
                Get key <ExternalLink size={11} aria-hidden="true" />
              </a>
            </div>
            <div className="flex gap-2">
              <input
                type="password"
                autoComplete="off"
                aria-label={`${p.label} API key`}
                disabled={!p.overridable && p.source === 'env'}
                placeholder={p.source === 'env' ? 'Managed by .env (override not possible)' : 'Enter API key…'}
                value={drafts[p.key] ?? ''}
                onChange={e => setDrafts(d => ({ ...d, [p.key]: e.target.value }))}
                className="input font-mono text-xs"
              />
              <PermissionGate perms={['manage']}>
                <button onClick={() => save(p)} disabled={busy} className="btn btn-primary btn-sm px-3">
                  Save
                </button>
              </PermissionGate>
            </div>
            <p className="mt-2 text-[11px] leading-relaxed text-[hsl(var(--muted-foreground))]">
              {p.help_text}
              {p.source === 'database' && ' · Stored encrypted in the database (override active).'}
              {p.source === 'env' && !p.overridable && ' · Set in .env; cannot be overridden here.'}
            </p>
          </div>
        ))}
      </div>
    </div>
  )
}

interface AISettings {
  current: {
    provider: string
    provider_source: 'env' | 'database' | 'default'
    model: string
    model_source: 'env' | 'database' | 'default'
    automatic_enrich: boolean
    automatic_source: 'env' | 'database'
    cloud: boolean
    local: boolean
  }
  providers: { value: string; label: string }[]
  default_models: Record<string, string>
  status: {
    provider: string
    model: string
    local: boolean
    reason: string
    automatic_enrichment: boolean
    reachable?: boolean | null
  }
}

const sourceBadge = (source: 'env' | 'database' | 'default') => {
  if (source === 'env') return { text: 'from .env', cls: 'badge badge-ok' }
  if (source === 'database') return { text: 'from dashboard', cls: 'badge badge-low' }
  return { text: 'default', cls: 'badge' }
}

function AISection() {
  const [data, setData] = useState<AISettings | null>(null)
  const [provider, setProvider] = useState('')
  const [model, setModel] = useState('')
  const [autoCloud, setAutoCloud] = useState(false)
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState<{ tone: 'ok' | 'error'; text: string } | null>(null)

  const load = async () => {
    try {
      const res = await aiAPI.getSettings()
      const d: AISettings = res.data
      setData(d)
      setProvider(d.current.provider)
      setModel(d.current.model_source === 'default' ? '' : d.current.model)
      setAutoCloud(d.current.automatic_enrich)
    } catch {
      setData(null)
    }
  }

  useEffect(() => { load() }, [])

  const save = async () => {
    setBusy(true); setMsg(null)
    try {
      const res = await aiAPI.setSettings({ provider, model, automatic_enrich: autoCloud })
      setData(res.data)
      setMsg({ tone: 'ok', text: 'AI settings saved. They apply immediately: no restart needed.' })
    } catch (e: unknown) {
      const err = e as { response?: { status?: number; data?: { detail?: string } } }
      setMsg({
        tone: 'error',
        text: err?.response?.status === 403
          ? 'Admin role required to change the AI provider.'
          : err?.response?.data?.detail || 'Save failed.',
      })
    } finally { setBusy(false) }
  }

  if (!data) {
    return (
      <div className="space-y-3">
        <p className="text-sm text-[hsl(var(--muted-foreground))]">AI status unavailable: the backend did not answer.</p>
        <button onClick={load} className="btn btn-ghost btn-sm">
          <RefreshCw size={13} aria-hidden="true" /> Retry
        </button>
      </div>
    )
  }

  const pb = sourceBadge(data.current.provider_source)
  const mb = sourceBadge(data.current.model_source)
  const placeholder = data.default_models[provider] || 'provider default'

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center gap-2">
        <span className={cn(
          'badge',
          data.status.provider === 'disabled' || data.status.reachable === false ? 'badge-medium' : 'badge-ok',
        )}>
          status: {data.status.provider}{data.status.model ? ` · ${data.status.model}` : ''}
        </span>
        <span className="badge">
          {data.status.local ? 'local · no data leaves the network' : 'cloud · data leaves only when authorized'}
        </span>
        {data.status.reason && <span className="text-[11px] text-[hsl(var(--muted-foreground))]">{data.status.reason}</span>}
        <button onClick={load} className="btn btn-ghost btn-sm ml-auto">
          <RefreshCw size={13} aria-hidden="true" /> Reload
        </button>
      </div>

      {msg && <Notice tone={msg.tone}>{msg.text}</Notice>}

      <div className="grid gap-4 md:grid-cols-2">
        <div>
          <label className="field-label">
            Provider <span className={cn('ml-1 normal-case', pb.cls)}>{pb.text}</span>
          </label>
          <select
            value={provider}
            onChange={e => setProvider(e.target.value)}
            disabled={data.current.provider_source === 'env'}
            className="input text-sm"
          >
            {data.providers.map(p => <option key={p.value} value={p.value}>{p.label}</option>)}
          </select>
          <p className="field-hint">
            {data.current.provider_source === 'env'
              ? 'Set in .env (AI_PROVIDER). Remove it from the env to choose it here.'
              : 'Applies to new AI Chat requests and automatic alert enrichment.'}
          </p>
        </div>
        <div>
          <label className="field-label">
            Model <span className={cn('ml-1 normal-case', mb.cls)}>{mb.text}</span>
          </label>
          <input
            value={model}
            onChange={e => setModel(e.target.value)}
            disabled={data.current.model_source === 'env'}
            placeholder={`empty = ${placeholder}`}
            className="input font-mono text-sm"
          />
          <p className="field-hint">
            With Ollama you can name a model served elsewhere (e.g. <span className="font-mono">qwen2.5:14b</span>).
          </p>
        </div>
      </div>

      <div className="rounded-lg border border-[hsl(var(--border))] bg-[hsl(var(--surface-1))] px-3.5">
        <ToggleRow
          title="Automatic enrichment with a cloud provider"
          description="When on, new alerts are summarised automatically by the selected provider. With Gemini/OpenAI the anonymised context leaves the network. Off, AI Chat still works with its own per-request cloud opt-in."
          checked={autoCloud}
          onChange={() => setAutoCloud(value => !value)}
          disabled={data.current.automatic_source === 'env'}
        />
      </div>

      <PermissionGate perms={['manage']}>
        <button onClick={save} disabled={busy} className="btn btn-primary btn-sm px-3.5">
          {busy ? 'Saving…' : 'Save AI settings'}
        </button>
      </PermissionGate>
    </div>
  )
}

function TelegramSection() {
  const user = useAppStore(s => s.user)
  const canManageTelegram = hasAnyPerm(user?.role, 'manage')
  const [cfg, setCfg] = useState<any>(null)
  const [draft, setDraft] = useState<any>(null)
  const [busy, setBusy] = useState(false)
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [msg, setMsg] = useState<{ tone: 'ok' | 'error'; text: string } | null>(null)
  const [chats, setChats] = useState<any[]>([])

  const load = async () => {
    setLoading(true)
    setLoadError(null)
    try {
      const res = await apiClient.get('/telegram/settings')
      setCfg(res.data)
      setDraft({
        enabled: res.data.enabled,
        chat_id: res.data.chat_id || '',
        min_severity: res.data.min_severity,
        heartbeat_minutes: res.data.heartbeat_minutes,
      })
    } catch (e: unknown) {
      const status = (e as { response?: { status?: number } })?.response?.status
      setCfg(null)
      setLoadError(
        status === 401 || status === 403
          ? 'Permission denied: your role cannot read Telegram settings.'
          : 'Telegram configuration could not be loaded. The backend may be unreachable.',
      )
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { load() }, [])

  const save = async () => {
    if (!canManageTelegram) {
      setMsg({ tone: 'error', text: 'Permission denied: admin role is required.' })
      return
    }
    setBusy(true); setMsg(null)
    try {
      await apiClient.put('/telegram/settings', draft)
      setMsg({ tone: 'ok', text: 'Telegram settings saved.' })
      await load()
    } catch (e: unknown) {
      setMsg({ tone: 'error', text: (e as { response?: { data?: { detail?: string } } })?.response?.data?.detail || 'Save failed.' })
    } finally { setBusy(false) }
  }

  const sendTest = async () => {
    if (!canManageTelegram) {
      setMsg({ tone: 'error', text: 'Permission denied: admin role is required to send a test message.' })
      return
    }
    setBusy(true); setMsg(null)
    try {
      await apiClient.post('/telegram/test')
      setMsg({ tone: 'ok', text: 'Test message sent — check your Telegram chat.' })
    } catch (e: unknown) {
      setMsg({ tone: 'error', text: (e as { response?: { data?: { detail?: string } } })?.response?.data?.detail || 'Test failed.' })
    } finally { setBusy(false) }
  }

  const detectChats = async () => {
    if (!canManageTelegram) {
      setMsg({ tone: 'error', text: 'Permission denied: admin role is required to detect chats.' })
      return
    }
    setBusy(true); setMsg(null)
    try {
      const res = await apiClient.post('/telegram/detect')
      setChats(res.data?.chats || [])
      setMsg({ tone: 'ok', text: res.data?.hint || (res.data?.chats?.length ? 'Click a chat below to use it.' : '') })
    } catch (e: unknown) {
      setMsg({ tone: 'error', text: (e as { response?: { data?: { detail?: string } } })?.response?.data?.detail || 'Detect failed.' })
    } finally { setBusy(false) }
  }

  if (loading && !cfg) {
    return (
      <div role="status" aria-live="polite" className="text-sm text-[hsl(var(--muted-foreground))]">Loading Telegram settings…</div>
    )
  }

  if (!cfg) {
    return (
      <div className="space-y-3">
        <div role="alert" data-testid="telegram-load-error" className="rounded-lg border border-red-500/20 bg-red-500/5 px-3 py-2 text-sm text-red-300">
          {loadError || 'Telegram configuration unavailable: backend unreachable.'}
        </div>
        <button onClick={load} data-testid="telegram-retry" className="btn btn-ghost btn-sm">
          <RefreshCw size={13} aria-hidden="true" /> Retry
        </button>
      </div>
    )
  }

  return (
    <div className="space-y-4">
      <p className="text-xs leading-relaxed text-[hsl(var(--muted-foreground))]">
        Alerts at or above your minimum severity, plus a periodic heartbeat, reach Telegram even when the dashboard is closed.
        Put the bot token in <span className="text-[hsl(var(--primary))]">Integrations &amp; Keys</span> (from @BotFather, format{' '}
        <span className="font-mono">123456789:ABC…</span>), then send your bot a message and press Detect.
      </p>
      {!canManageTelegram && (
        <div role="alert" data-testid="telegram-permission-denied" className="rounded-lg border border-amber-500/25 bg-amber-500/5 px-3 py-2 text-sm text-amber-200">
          Permission denied: Telegram configuration and test sends require the admin role. The backend enforces the same rule.
        </div>
      )}
      {msg && <Notice tone={msg.tone}>{msg.text}</Notice>}
      {draft && (
        <div className="space-y-4">
          <ToggleRow
            title="Enable Telegram notifications"
            description="Deliver alerts and heartbeat messages to the selected chat."
            checked={draft.enabled}
            onChange={() => setDraft({ ...draft, enabled: !draft.enabled })}
          />
          <div className="grid gap-3 md:grid-cols-3">
            <div className="md:col-span-1">
              <label className="field-label" htmlFor="telegram-chat">Chat ID</label>
              <input
                id="telegram-chat"
                className="input font-mono text-sm"
                placeholder="123456789 or @channelname"
                value={draft.chat_id}
                onChange={e => setDraft({ ...draft, chat_id: e.target.value })}
              />
            </div>
            <div>
              <label className="field-label" htmlFor="telegram-severity">Minimum severity</label>
              <select
                id="telegram-severity"
                className="input text-sm"
                value={draft.min_severity}
                onChange={e => setDraft({ ...draft, min_severity: e.target.value })}
              >
                <option value="INFO">INFO — everything</option>
                <option value="LOW">LOW and above</option>
                <option value="MEDIUM">MEDIUM and above</option>
                <option value="HIGH">HIGH and above (default)</option>
                <option value="CRITICAL">CRITICAL only</option>
              </select>
            </div>
            <div>
              <label className="field-label" htmlFor="telegram-heartbeat">Heartbeat (minutes)</label>
              <input
                id="telegram-heartbeat"
                type="number"
                min={15}
                max={1440}
                className="input font-mono text-sm"
                value={draft.heartbeat_minutes}
                onChange={e => setDraft({ ...draft, heartbeat_minutes: parseInt(e.target.value || '60', 10) })}
              />
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button onClick={save} disabled={busy || !canManageTelegram} className="btn btn-primary btn-sm">Save</button>
            <button onClick={sendTest} disabled={busy || !canManageTelegram} className="btn btn-ghost btn-sm">Send test message</button>
            <button onClick={detectChats} disabled={busy || !canManageTelegram} className="btn btn-ghost btn-sm">Detect chat ID</button>
            <span className="ml-auto text-[11px] text-[hsl(var(--muted-foreground))]" data-testid="telegram-token-status">
              Bot token: {cfg.bot_token_configured ? 'configured (value not shown)' : 'not configured — set it in Integrations & Keys'}
            </span>
          </div>
          <p className="text-[11px] leading-relaxed text-[hsl(var(--muted-foreground))]">
            Remote commands (only from the chat ID above):{' '}
            <code className="font-mono text-[hsl(var(--primary))]">/status</code> agents, devices and last contact ·{' '}
            <code className="font-mono text-[hsl(var(--primary))]">/alerts</code> open alerts above your threshold ·{' '}
            <code className="font-mono text-[hsl(var(--primary))]">/help</code> command list.
          </p>
          {chats.length > 0 && (
            <div className="space-y-1 rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--surface-1))] p-3">
              <p className="field-label">Found chats — click to use</p>
              {chats.map(c => (
                <button
                  key={c.id}
                  onClick={() => setDraft((d: any) => ({ ...d, chat_id: String(c.id) }))}
                  className="block w-full rounded px-1 py-1 text-left font-mono text-xs text-[hsl(var(--primary))] hover:bg-[hsl(var(--secondary))]"
                >
                  {c.id} — {c.title || c.username || c.type}
                </button>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  )
}

function TrustedDevicesSection() {
  const [devices, setDevices] = useState<any[]>([])
  const [msg, setMsg] = useState<{ tone: 'ok' | 'error'; text: string } | null>(null)

  const load = async () => {
    try {
      const res = await devicesAPI.list()
      setDevices(res.data || [])
    } catch { setDevices([]) }
  }

  useEffect(() => { load() }, [])

  const revoke = async (id: number) => {
    try {
      await devicesAPI.revoke(id)
      setMsg({ tone: 'ok', text: 'Device revoked.' })
      await load()
    } catch { setMsg({ tone: 'error', text: 'Revoke failed.' }) }
  }

  const fmt = (d?: string | null) => d
    ? new Date(d).toLocaleString(undefined, { dateStyle: 'short', timeStyle: 'short' })
    : '—'

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-3">
        <p className="text-xs leading-relaxed text-[hsl(var(--muted-foreground))]">
          Browsers where “Stay signed in” is active. Logging out on a shared machine ends its session; revoke here to remove the 30-day trust.
        </p>
        <button onClick={load} className="btn btn-ghost btn-sm shrink-0">
          <RefreshCw size={13} aria-hidden="true" /> Reload
        </button>
      </div>
      {msg && <Notice tone={msg.tone}>{msg.text}</Notice>}
      {!devices.length ? (
        <p className="text-sm text-[hsl(var(--muted-foreground))]">No trusted devices.</p>
      ) : (
        <div className="space-y-2">
          {devices.map(d => (
            <div key={d.id} className="flex items-center justify-between gap-3 rounded-lg border border-[hsl(var(--border))] bg-[hsl(var(--surface-1))] p-3">
              <div className="min-w-0">
                <p className="truncate text-sm font-medium text-foreground">
                  {d.device_label || 'Unknown device'}
                  {d.revoked && <span className="badge badge-critical ml-2">revoked</span>}
                </p>
                <p className="truncate text-[11px] text-[hsl(var(--muted-foreground))]">
                  Added {fmt(d.created_at)} · Last used {fmt(d.last_used_at)} · Expires {fmt(d.expires_at)}
                </p>
              </div>
              {!d.revoked && (
                <button onClick={() => revoke(d.id)} className="btn btn-danger btn-sm shrink-0">Revoke</button>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

function ShortcutsSection() {
  const { shortcuts, setShortcut, resetShortcut, resetShortcuts } = useAppStore()
  const [recordingId, setRecordingId] = useState<string | null>(null)
  const [pendingPrefix, setPendingPrefix] = useState<string | null>(null)
  const [msg, setMsg] = useState<{ tone: 'ok' | 'error'; text: string } | null>(null)

  const grouped = useMemo(() => {
    const map = new Map<string, typeof SHORTCUT_ACTIONS>()
    for (const action of SHORTCUT_ACTIONS) {
      const list = map.get(action.group) ?? []
      list.push(action)
      map.set(action.group, list)
    }
    return [...map.entries()]
  }, [])

  const changedCount = SHORTCUT_ACTIONS.filter(action => normalizeBinding(shortcuts[action.id] ?? action.defaultBinding) !== action.defaultBinding).length

  useEffect(() => {
    if (!recordingId) return
    function onKeyDown(event: KeyboardEvent) {
      const target = event.target as HTMLElement | null
      if (target?.dataset?.shortcutCapture !== 'true') return
      const action = SHORTCUT_ACTIONS.find(item => item.id === recordingId)
      if (!action) return
      event.preventDefault()
      event.stopPropagation()
      if (event.key === 'Escape') {
        setRecordingId(null)
        setPendingPrefix(null)
        setMsg(null)
        return
      }
      if (['Shift', 'Control', 'Alt', 'Meta'].includes(event.key)) return
      const hasMod = event.ctrlKey || event.metaKey || event.altKey
      if (pendingPrefix) {
        if (hasMod) {
          setPendingPrefix(null)
          const chord = bindingFromEvent(event)
          if (chord) commit(action, chord)
          return
        }
        const key = event.key.toLowerCase()
        if (key.length !== 1) {
          setMsg({ tone: 'error', text: 'Second key must be a single character.' })
          return
        }
        commit(action, `${pendingPrefix} ${key}`)
        return
      }
      if (!hasMod && event.key.toLowerCase() === 'g') {
        setPendingPrefix('g')
        setMsg({ tone: 'ok', text: 'Sequence started — press the second key (Esc to cancel).' })
        return
      }
      const binding = bindingFromEvent(event)
      if (binding) commit(action, binding)
    }
    window.addEventListener('keydown', onKeyDown, true)
    return () => window.removeEventListener('keydown', onKeyDown, true)
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [recordingId, pendingPrefix, shortcuts])

  function commit(action: typeof SHORTCUT_ACTIONS[number], candidate: string) {
    const normalized = normalizeBinding(candidate)
    const error = validateShortcut(normalized, action.id, shortcuts)
    if (error) {
      setMsg({ tone: 'error', text: error })
      setPendingPrefix(null)
      return
    }
    setShortcut(action.id, normalized)
    setRecordingId(null)
    setPendingPrefix(null)
    setMsg({ tone: 'ok', text: `${action.label}: ${formatBinding(normalized)} saved in this browser.` })
  }

  function beginRecord(actionId: string) {
    setRecordingId(actionId)
    setPendingPrefix(null)
    setMsg(null)
    requestAnimationFrame(() => {
      const node = document.getElementById(`shortcut-record-${actionId}`)
      node?.focus()
    })
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <p className="max-w-2xl text-xs leading-relaxed text-[hsl(var(--muted-foreground))]">
          Click <span className="font-medium text-foreground">Record</span> then press a combination.
          Single shortcuts need a modifier (<span className="font-mono">Ctrl</span>, <span className="font-mono">Alt</span>, <span className="font-mono">Shift</span>);
          two-key sequences start with <span className="font-mono">g</span> (for example <span className="font-mono">g</span> then <span className="font-mono">a</span>).
          Changes are saved in this browser and checked for conflicts.
        </p>
        <button
          type="button"
          onClick={() => { resetShortcuts(); setRecordingId(null); setPendingPrefix(null); setMsg({ tone: 'ok', text: 'All shortcuts reset to defaults.' }) }}
          disabled={changedCount === 0}
          className="btn btn-ghost btn-sm shrink-0"
        >
          <RotateCcw size={13} aria-hidden="true" /> Reset all ({changedCount} changed)
        </button>
      </div>
      {msg && <Notice tone={msg.tone}>{msg.text}</Notice>}
      <div className="space-y-5">
        {grouped.map(([group, actions]) => (
          <section key={group}>
            <h3 className="eyebrow mb-1.5">{group}</h3>
            <div className="rounded-lg border border-[hsl(var(--border))] bg-[hsl(var(--surface-1))] px-3">
              {actions.map(action => {
                const binding = shortcuts[action.id] ?? action.defaultBinding
                const isDefault = normalizeBinding(binding) === action.defaultBinding
                const recording = recordingId === action.id
                return (
                  <div key={action.id} className="shortcut-row">
                    <div className="min-w-0">
                      <p className="truncate text-xs font-medium text-foreground">{action.label}</p>
                      <p className="truncate text-[11px] text-[hsl(var(--muted-foreground))]">{action.description}</p>
                    </div>
                    <div className="flex shrink-0 items-center gap-1.5">
                      <span className="shortcut-keys" aria-label={`Current shortcut: ${formatBinding(binding)}`}>
                        {bindingTokens(binding).map((token, index) => (
                          <kbd key={`${token}-${index}`} className="kbd">{token}</kbd>
                        ))}
                      </span>
                      <button
                        type="button"
                        id={`shortcut-record-${action.id}`}
                        data-shortcut-capture="true"
                        onClick={() => beginRecord(action.id)}
                        onKeyDown={(event: ReactKeyboardEvent<HTMLButtonElement>) => {
                          // Global shortcut listener handles capture; prevent the
                          // focused button from treating Space/Enter as a click.
                          if (recording && (event.key === ' ' || event.key === 'Enter')) event.preventDefault()
                        }}
                        className={cn('btn btn-ghost btn-sm min-w-[5.2rem]', recording && 'shortcut-recording')}
                        aria-label={`Change ${action.label} shortcut`}
                      >
                        {recording ? (pendingPrefix ? 'Second key…' : 'Press keys…') : 'Record'}
                      </button>
                      <button
                        type="button"
                        onClick={() => { resetShortcut(action.id); setMsg({ tone: 'ok', text: `${action.label}: reset to ${formatBinding(action.defaultBinding)}.` }) }}
                        disabled={isDefault}
                        className="btn btn-ghost btn-sm px-2"
                        aria-label={`Reset ${action.label} shortcut`}
                        title={`Reset to ${formatBinding(action.defaultBinding)}`}
                      >
                        <RotateCcw size={12} aria-hidden="true" />
                      </button>
                    </div>
                  </div>
                )
              })}
            </div>
          </section>
        ))}
      </div>
    </div>
  )
}

const fmtUptime = (s?: number) => {
  if (s == null) return '—'
  if (s >= 3600) return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`
  if (s >= 60) return `${Math.floor(s / 60)}m`
  return `${Math.floor(s)}s`
}

function AccountSection() {
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [confirm, setConfirm] = useState('')
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState<{ tone: 'ok' | 'error'; text: string } | null>(null)

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    setMsg(null)
    if (next.length < 12) { setMsg({ tone: 'error', text: 'New password must be at least 12 characters.' }); return }
    if (next !== confirm) { setMsg({ tone: 'error', text: 'New passwords do not match.' }); return }
    setBusy(true)
    try {
      await authAPI.changePassword({ current_password: current, new_password: next })
      setCurrent(''); setNext(''); setConfirm('')
      setMsg({ tone: 'ok', text: 'Password changed. Other sessions and trusted devices were revoked.' })
    } catch (err: unknown) {
      const e2 = err as { response?: { data?: { detail?: string } } }
      setMsg({ tone: 'error', text: e2?.response?.data?.detail || 'Password change failed.' })
    } finally { setBusy(false) }
  }

  return (
    <form onSubmit={submit} className="max-w-2xl space-y-4">
      <p className="text-xs leading-relaxed text-[hsl(var(--muted-foreground))]">
        Change your own password. All other sessions and trusted devices are revoked.
      </p>
      {msg && <Notice tone={msg.tone}>{msg.text}</Notice>}
      <div>
        <label className="field-label" htmlFor="settings-current-password">Current password</label>
        <input
          id="settings-current-password"
          type="password"
          className="input text-sm"
          autoComplete="current-password"
          value={current}
          onChange={e => setCurrent(e.target.value)}
          required
        />
      </div>
      <div className="grid gap-4 md:grid-cols-2">
        <div>
          <label className="field-label" htmlFor="settings-new-password">New password (min 12)</label>
          <input
            id="settings-new-password"
            type="password"
            className="input text-sm"
            autoComplete="new-password"
            minLength={12}
            value={next}
            onChange={e => setNext(e.target.value)}
            required
          />
        </div>
        <div>
          <label className="field-label" htmlFor="settings-confirm-password">Confirm new password</label>
          <input
            id="settings-confirm-password"
            type="password"
            className="input text-sm"
            autoComplete="new-password"
            minLength={12}
            value={confirm}
            onChange={e => setConfirm(e.target.value)}
            required
          />
        </div>
      </div>
      <button type="submit" disabled={busy} className="btn btn-primary btn-sm px-3.5">
        {busy ? 'Saving…' : 'Change password'}
      </button>
    </form>
  )
}

function InterfaceSection() {
  const { settings, setSettings, resetSettings } = useAppStore()
  const [backend, setBackend] = useState<{ version?: string; uptime_s?: number } | null>(null)
  const [theme, setThemeState] = useState(() => getPreferredTheme())

  useEffect(() => {
    healthAPI.live()
      .then(r => setBackend(r.data))
      .catch(() => setBackend(null))
  }, [])

  function switchTheme(next: 'dark' | 'light') {
    setTheme(next)
    setThemeState(next)
  }

  return (
    <div className="space-y-5">
      <section>
        <h3 className="eyebrow mb-1.5">Interface preferences</h3>
        <div className="divide-y divide-[hsl(var(--border))] rounded-lg border border-[hsl(var(--border))] bg-[hsl(var(--surface-1))] px-3.5">
          <ToggleRow
            title="Real-time telemetry"
            description="Live websocket updates for dashboard widgets and status counters."
            checked={settings.autoRefresh}
            onChange={() => setSettings({ autoRefresh: !settings.autoRefresh })}
          />
          <div className="flex items-center justify-between gap-4 py-2.5">
            <div>
              <p className="text-sm font-medium text-foreground">Appearance</p>
              <p className="mt-0.5 text-xs text-[hsl(var(--muted-foreground))]">Dark-first Graphite &amp; ice theme, with a curated light palette.</p>
            </div>
            <div className="segmented shrink-0" role="group" aria-label="Theme">
              <button type="button" className={theme === 'dark' ? 'active' : ''} onClick={() => switchTheme('dark')} aria-pressed={theme === 'dark'}>Dark</button>
              <button type="button" className={theme === 'light' ? 'active' : ''} onClick={() => switchTheme('light')} aria-pressed={theme === 'light'}>Light</button>
            </div>
          </div>
        </div>
        <button onClick={resetSettings} className="btn btn-ghost btn-sm mt-3">
          <RotateCcw size={13} aria-hidden="true" /> Reset interface preferences
        </button>
      </section>

      <section>
        <h3 className="eyebrow mb-1.5">System information</h3>
        <div className="rounded-lg border border-[hsl(var(--border))] bg-[hsl(var(--surface-1))] px-3.5">
          {[
            ['Platform version', backend?.version ? `v${backend.version}` : 'Backend unreachable'],
            ['Backend uptime', fmtUptime(backend?.uptime_s)],
            ['Console', 'Aegis React 19 · Vite'],
            ['Data layer', 'TanStack Query · Zustand'],
          ].map(([label, value], index, rows) => (
            <div
              key={label}
              className={cn('flex items-center justify-between gap-3 py-2.5', index < rows.length - 1 && 'border-b border-[hsl(var(--border))]')}
            >
              <span className="text-xs text-[hsl(var(--muted-foreground))]">{label}</span>
              <span className={cn('font-mono text-xs', label === 'Platform version' && !backend?.version ? 'text-[hsl(var(--severity-medium))]' : 'text-foreground')}>{value}</span>
            </div>
          ))}
        </div>
      </section>
    </div>
  )
}

const SETTINGS_SECTIONS = [
  { id: 'account', label: 'Account & Password', title: 'Account & Password', description: 'Password and session hygiene.', icon: Lock },
  { id: 'ai', label: 'AI Provider', title: 'AI Provider', description: 'Provider, model and consent for automatic enrichment and AI Chat.', icon: Sparkles },
  { id: 'integrations', label: 'Integrations & Keys', title: 'Integrations & API Keys', description: 'Write-only provider keys stored encrypted or read from the environment.', icon: KeyRound },
  { id: 'notifications', label: 'Notifications', title: 'Notifications', description: 'Local alert preferences and Telegram delivery.', icon: Bell },
  { id: 'shortcuts', label: 'Keyboard Shortcuts', title: 'Keyboard Shortcuts', description: 'Remap every navigation and console shortcut. Conflicts are blocked.', icon: Keyboard },
  { id: 'devices', label: 'Trusted Devices', title: 'Trusted Devices', description: 'Browsers with a 30-day “Stay signed in” trust.', icon: MonitorSmartphone },
  { id: 'system', label: 'System & Interface', title: 'System & Interface', description: 'Interface preferences and live platform information.', icon: Shield },
] as const

type SettingsSectionId = typeof SETTINGS_SECTIONS[number]['id']

export default function SettingsPage() {
  const { settings } = useAppStore()
  const [activeSection, setActiveSection] = useState<SettingsSectionId>('account')

  const { containerRef: settingsNavRef, getItemProps: settingsNavItemProps } = useRovingList<HTMLDivElement>({
    count: SETTINGS_SECTIONS.length,
    onActivate: (index) => {
      const section = SETTINGS_SECTIONS[index]
      if (section) setActiveSection(section.id)
    },
  })

  const active = SETTINGS_SECTIONS.find(section => section.id === activeSection) ?? SETTINGS_SECTIONS[0]
  const ActiveIcon = active.icon

  return (
    <div className="settings-page animate-fade-in">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <p className="eyebrow">System</p>
          <h1 className="page-title mt-0.5">Platform Settings</h1>
          <p className="page-subtitle mt-0.5">Sections open in place; local preferences are saved automatically in this browser.</p>
        </div>
        <div className="hidden items-center gap-1.5 text-[11px] text-[hsl(var(--muted-foreground))] lg:flex">
          <span className="flex items-center gap-1"><Activity size={12} aria-hidden="true" /> {settings.autoRefresh ? 'live updates on' : 'live updates paused'}</span>
        </div>
      </div>

      <div className="settings-workspace">
        <div
          ref={settingsNavRef}
          data-testid="settings-nav"
          className="settings-rail"
          role="tablist"
          aria-label="Settings sections"
          aria-orientation="vertical"
        >
          {SETTINGS_SECTIONS.map((section, index) => {
            const Icon = section.icon
            const selected = activeSection === section.id
            return (
              <button
                key={section.id}
                {...settingsNavItemProps(index)}
                id={`settings-tab-${section.id}`}
                type="button"
                role="tab"
                aria-selected={selected}
                aria-controls={`settings-${section.id}`}
                onClick={() => setActiveSection(section.id)}
                className="settings-rail-item"
              >
                <Icon size={15} className="shrink-0" aria-hidden="true" />
                <span className="truncate">{section.label}</span>
              </button>
            )
          })}
        </div>

        <div
          id={`settings-${active.id}`}
          role="tabpanel"
          aria-labelledby={`settings-tab-${active.id}`}
          className="settings-panel card"
        >
          <div className="settings-panel-head">
            <div className="flex min-w-0 items-start gap-3">
              <span className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--surface-1))] text-[hsl(var(--primary))]">
                <ActiveIcon size={16} aria-hidden="true" />
              </span>
              <div className="min-w-0">
                <h2 className="section-title">{active.title}</h2>
                <p className="mt-0.5 text-xs text-[hsl(var(--muted-foreground))]">{active.description}</p>
              </div>
            </div>
          </div>
          <div className="settings-panel-body">
            {activeSection === 'account' && <AccountSection />}
            {activeSection === 'ai' && <AISection />}
            {activeSection === 'integrations' && <ApiKeysSection />}
            {activeSection === 'notifications' && (
              <div className="space-y-5">
                <section>
                  <h3 className="eyebrow mb-1.5">Local alert preferences</h3>
                  <div className="divide-y divide-[hsl(var(--border))] rounded-lg border border-[hsl(var(--border))] bg-[hsl(var(--surface-1))] px-3.5">
                    <ToggleRow
                      title="Desktop notifications"
                      description="Native OS alerts for critical detections."
                      checked={settings.notifications}
                      onChange={() => useAppStore.getState().toggleSetting('notifications')}
                    />
                    <ToggleRow
                      title="Audio alarms"
                      description="Play a short alert sound when threats are detected."
                      checked={settings.soundAlerts}
                      onChange={() => useAppStore.getState().toggleSetting('soundAlerts')}
                    />
                  </div>
                </section>
                <section>
                  <h3 className="eyebrow mb-1.5">Telegram</h3>
                  <TelegramSection />
                </section>
              </div>
            )}
            {activeSection === 'shortcuts' && <ShortcutsSection />}
            {activeSection === 'devices' && <TrustedDevicesSection />}
            {activeSection === 'system' && <InterfaceSection />}
          </div>
        </div>
      </div>
    </div>
  )
}
