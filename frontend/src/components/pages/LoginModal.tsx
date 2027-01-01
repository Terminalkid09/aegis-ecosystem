import { useEffect, useState } from 'react'
import { Shield, Mail, Lock, Eye, EyeOff, AlertCircle, CheckCircle2, Radar, Sparkles, Fingerprint } from 'lucide-react'
import { AegisMark } from '@/components/common/AegisMark'
import { authAPI } from '@/services/api'
import { useAppStore } from '@/store/appStore'
import { cn } from '@/lib/utils'

const LAST_EMAIL_KEY = 'aegis-last-email'
const REMEMBER_KEY = 'aegis-remember-device'

export default function LoginModal() {
  const { login } = useAppStore()
  const [mode, setMode] = useState<'login' | 'register'>('login')
  // L'email dell'ultimo login su questo browser e' precompilata: dopo una
  // scadenza di sessione l'utente digita solo la password.
  const [email, setEmail] = useState(() => {
    try { return localStorage.getItem(LAST_EMAIL_KEY) ?? '' } catch { return '' }
  })
  const [password, setPassword] = useState('')
  const [username, setUsername] = useState('')
  // L'ultima scelta e' ricordata come l'email: quando una sessione scade e il
  // form riappare, la casella non riparte vuota. Prima succedeva proprio
  // questo: un login senza spunta non emetteva un nuovo trust e l'utente
  // tornava a digitare la password a ogni scadenza.
  const [remember, setRemember] = useState(() => {
    try { return localStorage.getItem(REMEMBER_KEY) === '1' } catch { return false }
  })
  const [showPass, setShowPass] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  // null = policy not loaded yet. Keep Register hidden until the server says
  // it is open; fail closed if the config request itself fails.
  const [registrationEnabled, setRegistrationEnabled] = useState<boolean | null>(null)
  // SSO is rendered only after the public policy endpoint confirms it. A
  // failed request fails closed (no orphan "Sign in with SSO" button).
  const [sso, setSso] = useState<{ enabled: boolean; button_label: string; local_login: boolean } | null>(null)
  const [setupStatus, setSetupStatus] = useState<{ setup_required: boolean; token_available: boolean } | null>(null)
  const [setupToken, setSetupToken] = useState('')
  const [ssoError, setSsoError] = useState<string | null>(() => {
    try { return new URLSearchParams(window.location.search).get('sso_error') } catch { return null }
  })

  useEffect(() => {
    let cancelled = false
    authAPI.config()
      .then(res => { if (!cancelled) setRegistrationEnabled(res.data?.open_registration === true) })
      .catch(() => { if (!cancelled) setRegistrationEnabled(false) })
    authAPI.oidcConfig()
      .then(res => {
        if (!cancelled) setSso({
          enabled: res.data?.enabled === true,
          button_label: res.data?.button_label || 'Sign in with SSO',
          local_login: res.data?.local_login !== false,
        })
      })
      .catch(() => { if (!cancelled) setSso(null) })
    authAPI.setupStatus()
      .then(res => {
        if (!cancelled) setSetupStatus({
          setup_required: res.data?.setup_required === true,
          token_available: res.data?.token_available === true,
        })
      })
      .catch(() => { if (!cancelled) setSetupStatus(null) })
    return () => { cancelled = true }
  }, [])

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    setLoading(true)
    setError(null)
    try {
      if (mode === 'login') {
        const res = await authAPI.login(email, password, remember)
        const body = res.data
        const token = body.access_token ?? body.accessToken ?? body.token
        if (token) {
          const user = body.user ?? (await authAPI.me().then(r => r.data))
          try { localStorage.setItem(LAST_EMAIL_KEY, email) } catch {}
          login(token, user)
        }
      } else {
        await authAPI.register({ username, email, password })
        const res = await authAPI.login(email, password, remember)
        const body = res.data
        const token = body.access_token ?? body.token
        if (token) {
          const user = body.user ?? (await authAPI.me().then(r => r.data))
          login(token, user)
        }
      }
    } catch (err: any) {
      const msg = err?.response?.data?.detail ?? err?.message ?? 'Authentication failed'
      setError(typeof msg === 'string' ? msg : JSON.stringify(msg))
    } finally {
      setLoading(false)
    }
  }

  async function handleSetup(e: React.FormEvent) {
    e.preventDefault()
    setLoading(true)
    setError(null)
    try {
      const res = await authAPI.setup({ token: setupToken, username, email, password })
      const body = res.data
      const token = body.access_token ?? body.token
      if (token) {
        const user = body.user ?? (await authAPI.me().then(r => r.data))
        try { localStorage.setItem(LAST_EMAIL_KEY, email) } catch {}
        login(token, user)
      }
    } catch (err: any) {
      const msg = err?.response?.data?.detail ?? err?.message ?? 'Setup failed'
      setError(typeof msg === 'string' ? msg : JSON.stringify(msg))
    } finally {
      setLoading(false)
    }
  }

  if (setupStatus?.setup_required) {
    return (
      <div className="relative flex min-h-screen items-center justify-center p-4">
        <div className="pointer-events-none fixed inset-0 overflow-hidden">
          <div className="absolute left-1/2 top-1/3 h-[560px] w-[560px] -translate-x-1/2 -translate-y-1/2 rounded-full bg-[hsl(var(--primary)/0.07)] blur-3xl" />
          <div className="absolute bottom-1/4 right-1/4 h-[360px] w-[360px] rounded-full bg-[hsl(var(--accent)/0.07)] blur-3xl" />
        </div>
        <div className="relative w-full max-w-lg animate-slide-in">
          <div className="mb-6 flex items-center gap-3">
            <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-[hsl(var(--primary)/0.35)] bg-[hsl(var(--primary)/0.12)] text-[hsl(var(--primary))] shadow-[0_0_24px_-8px_hsl(var(--primary)/0.8)]">
              <AegisMark size={26} />
            </div>
            <div>
              <p className="text-base font-black tracking-[0.2em] text-foreground">AEGIS</p>
              <p className="text-[10px] font-semibold uppercase tracking-[0.18em] text-[hsl(var(--muted-foreground))]">Security Console · First-run setup</p>
            </div>
          </div>
          <div className="glass space-y-5 p-6 sm:p-8">
            <div>
              <h1 className="page-title">Create the first administrator</h1>
              <p className="page-subtitle mt-1.5">
                Use the one-time token printed on the server. No default password exists.
              </p>
            </div>
            {!setupStatus.token_available && (
              <p className="rounded-lg border border-[hsl(var(--severity-medium)/0.3)] bg-[hsl(var(--severity-medium)/0.08)] p-3 text-xs text-[hsl(var(--severity-medium))]">
                No active setup token. On the server run:{' '}
                <code className="font-mono">docker exec aegis-brain python -m app.admin setup-token</code>
              </p>
            )}
            <form onSubmit={handleSetup} className="space-y-4">
              <div>
                <label className="mb-1.5 block text-[10px] font-semibold uppercase tracking-[0.14em] text-[hsl(var(--muted-foreground))]" htmlFor="setup-token">One-time token</label>
                <input id="setup-token" className="input font-mono" data-testid="setup-token" type="text"
                  placeholder="Paste the setup token" value={setupToken}
                  onChange={e => setSetupToken(e.target.value)} required autoComplete="off" />
              </div>
              <div>
                <label className="mb-1.5 block text-[10px] font-semibold uppercase tracking-[0.14em] text-[hsl(var(--muted-foreground))]" htmlFor="setup-username">Username</label>
                <input id="setup-username" className="input" data-testid="setup-username" type="text"
                  placeholder="admin" value={username}
                  onChange={e => setUsername(e.target.value)} required autoComplete="username" />
              </div>
              <div>
                <label className="mb-1.5 block text-[10px] font-semibold uppercase tracking-[0.14em] text-[hsl(var(--muted-foreground))]" htmlFor="setup-email">Email</label>
                <input id="setup-email" className="input" data-testid="setup-email" type="email"
                  placeholder="admin@company.local" value={email}
                  onChange={e => setEmail(e.target.value)} required autoComplete="email" />
              </div>
              <div>
                <label className="mb-1.5 block text-[10px] font-semibold uppercase tracking-[0.14em] text-[hsl(var(--muted-foreground))]" htmlFor="setup-password">New password (min 12 characters)</label>
                <input id="setup-password" className="input" data-testid="setup-password" type="password"
                  placeholder="••••••••••••" minLength={12} value={password}
                  onChange={e => setPassword(e.target.value)} required autoComplete="new-password" />
              </div>
              {(error || ssoError) && (
                <div className="flex items-start gap-2 rounded-lg border border-[hsl(var(--severity-critical)/0.3)] bg-[hsl(var(--severity-critical)/0.08)] p-3 text-xs text-[hsl(var(--severity-critical))]">
                  <AlertCircle size={14} className="mt-0.5 shrink-0" aria-hidden="true" />
                  <span>{error || ssoError}</span>
                </div>
              )}
              <button type="submit" disabled={loading} className="btn btn-primary w-full justify-center py-2.5 text-sm font-semibold">
                {loading ? 'Creating administrator…' : 'Create administrator'}
              </button>
            </form>
          </div>
        </div>
      </div>
    )
  }

  const featurePoints = [
    { icon: Radar, text: 'Real-time detection with structured, replayable evidence' },
    { icon: Sparkles, text: 'Time-scoped AI analyst with explicit context boundaries' },
    { icon: Fingerprint, text: 'Local-first identity, signed policies and audited actions' },
  ]

  return (
    <div className="relative flex min-h-screen items-center justify-center p-4">
      <div className="pointer-events-none fixed inset-0 overflow-hidden">
        <div className="absolute left-1/2 top-1/3 h-[620px] w-[620px] -translate-x-1/2 -translate-y-1/2 rounded-full bg-[hsl(var(--primary)/0.07)] blur-3xl" />
        <div className="absolute bottom-1/4 right-1/4 h-[400px] w-[400px] rounded-full bg-[hsl(var(--accent)/0.07)] blur-3xl" />
      </div>

      <div className="relative grid w-full max-w-4xl animate-slide-in overflow-hidden rounded-2xl border border-[hsl(var(--border))] bg-[hsl(var(--card))] shadow-[var(--token-elevation-overlay)] lg:grid-cols-[1.05fr_0.95fr]">
        {/* Brand panel — desktop only */}
        <section className="relative hidden flex-col justify-between overflow-hidden border-r border-[hsl(var(--border))] bg-[hsl(var(--sidebar))] p-9 lg:flex">
          <div className="pointer-events-none absolute inset-0 opacity-70" style={{
            backgroundImage: 'radial-gradient(hsl(var(--primary) / 0.16) 1px, transparent 1px)',
            backgroundSize: '22px 22px',
          }} />
          <div className="relative">
            <div className="flex items-center gap-3">
              <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-[hsl(var(--primary)/0.35)] bg-[hsl(var(--primary)/0.12)] text-[hsl(var(--primary))] shadow-[0_0_24px_-8px_hsl(var(--primary)/0.8)]">
                <AegisMark size={26} />
              </div>
              <div>
                <p className="text-base font-black tracking-[0.2em] text-foreground">AEGIS</p>
                <p className="text-[10px] font-semibold uppercase tracking-[0.18em] text-[hsl(var(--muted-foreground))]">Security Console</p>
              </div>
            </div>
            <div className="mt-12">
              <p className="eyebrow text-[hsl(var(--primary))]">Aegis · the watchful owl</p>
              <h1 className="mt-3 max-w-sm text-[28px] font-bold leading-[1.15] tracking-tight text-foreground">
                See the whole incident. Keep every decision auditable.
              </h1>
              <p className="mt-3 max-w-sm text-sm leading-relaxed text-[hsl(var(--muted-foreground))]">
                Named after Athena&apos;s shield, guided by her owl: endpoint telemetry, detection,
                investigation and response in one console built for air-gapped and tactical operations.
              </p>
            </div>
          </div>
          <ul className="relative mt-12 space-y-3">
            {featurePoints.map(({ icon: Icon, text }) => (
              <li key={text} className="flex items-start gap-2.5 text-xs text-[hsl(var(--muted-foreground))]">
                <span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--surface-2))] text-[hsl(var(--primary))]">
                  <Icon size={11} aria-hidden="true" />
                </span>
                {text}
              </li>
            ))}
          </ul>
        </section>

        {/* Auth panel */}
        <section className="p-6 sm:p-8">
          <div className="mb-6 flex items-center gap-2.5 lg:hidden">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-[hsl(var(--primary)/0.35)] bg-[hsl(var(--primary)/0.12)] text-[hsl(var(--primary))]">
              <AegisMark size={19} />
            </div>
            <span className="text-sm font-black tracking-[0.2em] text-foreground">AEGIS</span>
          </div>

          <div className="mb-5">
            <p className="eyebrow">Operator access</p>
            <h2 className="page-title mt-1 text-[22px]">{mode === 'login' ? 'Sign in to the console' : 'Create your account'}</h2>
            <p className="page-subtitle mt-1">Authenticate to access alerts, endpoints and investigations.</p>
          </div>

          <div className="space-y-4">
            {sso?.enabled && (
              <div className="space-y-3">
                <a
                  href={authAPI.oidcLoginUrl()}
                  data-testid="sso-login"
                  className="btn btn-primary w-full justify-center py-2.5 text-sm font-semibold"
                >
                  <Shield size={15} aria-hidden="true" /> {sso.button_label}
                </a>
                {sso.local_login && (
                  <div className="flex items-center gap-2 text-[10px] font-semibold uppercase tracking-[0.14em] text-[hsl(var(--muted-foreground))]">
                    <span className="h-px flex-1 bg-[hsl(var(--border))]" />
                    or local credentials
                    <span className="h-px flex-1 bg-[hsl(var(--border))]" />
                  </div>
                )}
              </div>
            )}

            {sso?.enabled && !sso.local_login && (
              <p className="text-center text-xs text-[hsl(var(--muted-foreground))]">
                Local password login is disabled by policy. Use your organization SSO account.
              </p>
            )}

            {/* Mode tabs */}
            <div className={cn('flex gap-1 rounded-lg border border-[hsl(var(--border))] bg-[hsl(var(--secondary))] p-1', sso?.enabled && !sso.local_login && 'hidden')}>
              <button
                type="button"
                data-testid="auth-tab-login"
                onClick={() => { setMode('login'); setError(null) }}
                className={cn(
                  'flex-1 rounded-md py-1.5 text-sm font-semibold transition-all',
                  mode === 'login'
                    ? 'bg-[hsl(var(--card))] text-foreground shadow-sm'
                    : 'text-[hsl(var(--muted-foreground))] hover:text-foreground',
                )}
              >
                Sign In
              </button>
              {registrationEnabled === true && (
                <button
                  type="button"
                  data-testid="auth-tab-register"
                  onClick={() => { setMode('register'); setError(null) }}
                  className={cn(
                    'flex-1 rounded-md py-1.5 text-sm font-semibold transition-all',
                    mode === 'register'
                      ? 'bg-[hsl(var(--card))] text-foreground shadow-sm'
                      : 'text-[hsl(var(--muted-foreground))] hover:text-foreground',
                  )}
                >
                  Register
                </button>
              )}
            </div>

            {registrationEnabled === false && (
              <p data-testid="registration-disabled" className="text-center text-xs text-[hsl(var(--muted-foreground))]">
                Self-service registration is disabled. Ask an administrator to create your account.
              </p>
            )}

            <form onSubmit={handleSubmit} className={cn('space-y-4', sso?.enabled && !sso.local_login && 'hidden')}>
              {mode === 'register' && (
                <div>
                  <label className="mb-1.5 block text-[10px] font-semibold uppercase tracking-[0.14em] text-[hsl(var(--muted-foreground))]" htmlFor="login-username">Username</label>
                  <input
                    id="login-username"
                    className="input"
                    type="text"
                    placeholder="johndoe"
                    value={username}
                    onChange={e => setUsername(e.target.value)}
                    required
                    autoComplete="username"
                  />
                </div>
              )}

              <div>
                <label className="mb-1.5 block text-[10px] font-semibold uppercase tracking-[0.14em] text-[hsl(var(--muted-foreground))]" htmlFor="login-email">Email</label>
                <div className="relative">
                  <Mail size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-[hsl(var(--muted-foreground))]" aria-hidden="true" />
                  <input
                    id="login-email"
                    className="input pl-9"
                    type="email"
                    data-testid="login-email"
                    placeholder="you@company.local"
                    value={email}
                    onChange={e => setEmail(e.target.value)}
                    required
                    autoComplete="email"
                  />
                </div>
              </div>

              <div>
                <label className="mb-1.5 block text-[10px] font-semibold uppercase tracking-[0.14em] text-[hsl(var(--muted-foreground))]" htmlFor="login-password">Password</label>
                <div className="relative">
                  <Lock size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-[hsl(var(--muted-foreground))]" aria-hidden="true" />
                  <input
                    id="login-password"
                    className="input pl-9 pr-10"
                    type={showPass ? 'text' : 'password'}
                    data-testid="login-password"
                    placeholder="••••••••"
                    value={password}
                    onChange={e => setPassword(e.target.value)}
                    required
                    autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
                  />
                  <button
                    type="button"
                    onClick={() => setShowPass(!showPass)}
                    aria-label={showPass ? 'Hide password' : 'Show password'}
                    className="absolute right-3 top-1/2 -translate-y-1/2 text-[hsl(var(--muted-foreground))] transition-colors hover:text-foreground"
                  >
                    {showPass ? <EyeOff size={14} aria-hidden="true" /> : <Eye size={14} aria-hidden="true" />}
                  </button>
                </div>
              </div>

              {mode === 'login' && (
                <label className="flex cursor-pointer select-none items-center gap-2 text-xs text-[hsl(var(--muted-foreground))]">
                  <input
                    type="checkbox"
                    className="h-3.5 w-3.5 accent-[hsl(var(--primary))]"
                    checked={remember}
                    onChange={e => {
                      setRemember(e.target.checked)
                      try { localStorage.setItem(REMEMBER_KEY, e.target.checked ? '1' : '0') } catch {}
                    }}
                  />
                  Keep me signed in on this device (30 days)
                </label>
              )}

              {(error || ssoError) && (
                <div className="flex items-start gap-2 rounded-lg border border-[hsl(var(--severity-critical)/0.3)] bg-[hsl(var(--severity-critical)/0.08)] p-3 text-xs text-[hsl(var(--severity-critical))]">
                  <AlertCircle size={14} className="mt-0.5 shrink-0" aria-hidden="true" />
                  <span>{error || ssoError}</span>
                  {ssoError && (
                    <button type="button" onClick={() => setSsoError(null)} aria-label="Dismiss SSO error" className="ml-auto text-[hsl(var(--severity-critical))] hover:opacity-80">
                      <EyeOff size={12} aria-hidden="true" />
                    </button>
                  )}
                </div>
              )}

              <button
                type="submit"
                disabled={loading}
                className="btn btn-primary w-full justify-center py-2.5 text-sm font-semibold"
              >
                {loading ? (
                  <span className="flex items-center gap-2">
                    <svg className="h-4 w-4 animate-spin" fill="none" viewBox="0 0 24 24" aria-hidden="true">
                      <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
                      <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.4 0 0 5.4 0 12h4z" />
                    </svg>
                    Authenticating…
                  </span>
                ) : mode === 'login' ? 'Sign In' : 'Create Account'}
              </button>
            </form>

            <p className="flex items-center justify-center gap-1.5 text-center text-[11px] text-[hsl(var(--muted-foreground))]">
              <CheckCircle2 size={12} className="text-[hsl(var(--severity-ok))]" aria-hidden="true" />
              Protected by Aegis · the watchful owl
            </p>
          </div>
        </section>
      </div>
    </div>
  )
}
