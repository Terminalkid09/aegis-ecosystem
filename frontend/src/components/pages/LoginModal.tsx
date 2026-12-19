import { useEffect, useState } from 'react'
import { Shield, Mail, Lock, Eye, EyeOff, AlertCircle } from 'lucide-react'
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
      <div className="min-h-screen bg-[hsl(var(--background))] flex items-center justify-center p-4">
        <div className="relative w-full max-w-md animate-slide-in">
          <div className="text-center mb-8">
            <div className="inline-flex items-center justify-center w-14 h-14 rounded-2xl bg-[hsl(var(--primary)/0.15)] border border-[hsl(var(--primary)/0.25)] mb-4">
              <Shield size={28} className="text-[hsl(var(--primary))]" />
            </div>
            <h1 className="text-2xl font-bold text-white">Aegis Ecosystem</h1>
            <p className="text-sm text-[hsl(var(--muted-foreground))] mt-1">First-run administrator setup</p>
          </div>
          <div className="glass p-8 space-y-5">
            <p className="text-xs text-[hsl(var(--muted-foreground))]">
              Create the first administrator with the one-time token printed on the server.
              No default password exists.
            </p>
            {!setupStatus.token_available && (
              <p className="text-xs text-amber-300 bg-amber-500/10 border border-amber-500/20 rounded-lg p-3">
                No active setup token. On the server run:{' '}
                <code className="font-mono">docker exec aegis-brain python -m app.admin setup-token</code>
              </p>
            )}
            <form onSubmit={handleSetup} className="space-y-4">
              <div>
                <label className="text-xs text-[hsl(var(--muted-foreground))] font-medium mb-1.5 block uppercase tracking-wider">One-time token</label>
                <input className="input font-mono" data-testid="setup-token" type="text"
                  placeholder="Paste the setup token" value={setupToken}
                  onChange={e => setSetupToken(e.target.value)} required autoComplete="off" />
              </div>
              <div>
                <label className="text-xs text-[hsl(var(--muted-foreground))] font-medium mb-1.5 block uppercase tracking-wider">Username</label>
                <input className="input" data-testid="setup-username" type="text"
                  placeholder="admin" value={username}
                  onChange={e => setUsername(e.target.value)} required autoComplete="username" />
              </div>
              <div>
                <label className="text-xs text-[hsl(var(--muted-foreground))] font-medium mb-1.5 block uppercase tracking-wider">Email</label>
                <input className="input" data-testid="setup-email" type="email"
                  placeholder="admin@company.local" value={email}
                  onChange={e => setEmail(e.target.value)} required autoComplete="email" />
              </div>
              <div>
                <label className="text-xs text-[hsl(var(--muted-foreground))] font-medium mb-1.5 block uppercase tracking-wider">New password (min 12 characters)</label>
                <input className="input" data-testid="setup-password" type="password"
                  placeholder="••••••••••••" minLength={12} value={password}
                  onChange={e => setPassword(e.target.value)} required autoComplete="new-password" />
              </div>
              {(error || ssoError) && (
                <div className="flex items-start gap-2 p-3 rounded-lg bg-red-500/10 border border-red-500/20 text-red-400 text-xs">
                  <AlertCircle size={14} className="shrink-0 mt-0.5" />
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

  return (
    <div className="min-h-screen bg-[hsl(var(--background))] flex items-center justify-center p-4">
      {/* Background glow */}
      <div className="fixed inset-0 overflow-hidden pointer-events-none">
        <div className="absolute top-1/3 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[600px] h-[600px] rounded-full bg-[hsl(var(--primary)/0.03)] blur-3xl" />
        <div className="absolute bottom-1/4 right-1/4 w-[400px] h-[400px] rounded-full bg-purple-500/3 blur-3xl" />
      </div>

      <div className="relative w-full max-w-sm animate-slide-in">
        {/* Logo */}
        <div className="text-center mb-8">
          <div className="inline-flex items-center justify-center w-14 h-14 rounded-2xl bg-[hsl(var(--primary)/0.15)] border border-[hsl(var(--primary)/0.25)] mb-4">
            <Shield size={28} className="text-[hsl(var(--primary))]" />
          </div>
          <h1 className="text-2xl font-bold text-white">Aegis Ecosystem</h1>
          <p className="text-sm text-[hsl(var(--muted-foreground))] mt-1">Enterprise Security Platform</p>
        </div>

        {/* Card */}
        <div className="glass p-8 space-y-5">
          {sso?.enabled && (
            <div className="space-y-3">
              <a
                href={authAPI.oidcLoginUrl()}
                data-testid="sso-login"
                className="btn btn-primary w-full justify-center py-2.5 text-sm font-semibold"
              >
                <Shield size={15} /> {sso.button_label}
              </a>
              {sso.local_login && (
                <div className="flex items-center gap-2 text-[10px] uppercase tracking-widest text-[hsl(var(--muted-foreground))]">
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
          <div className={cn('flex gap-1 p-1 rounded-lg bg-[hsl(var(--secondary))]', sso?.enabled && !sso.local_login && 'hidden')}>
            <button
              type="button"
              data-testid="auth-tab-login"
              onClick={() => { setMode('login'); setError(null) }}
              className={`flex-1 py-1.5 text-sm font-medium rounded-md transition-all ${
                mode === 'login'
                  ? 'bg-[hsl(var(--card))] text-white shadow'
                  : 'text-[hsl(var(--muted-foreground))] hover:text-white'
              }`}
            >
              Sign In
            </button>
            {registrationEnabled === true && (
              <button
                type="button"
                data-testid="auth-tab-register"
                onClick={() => { setMode('register'); setError(null) }}
                className={`flex-1 py-1.5 text-sm font-medium rounded-md transition-all ${
                  mode === 'register'
                    ? 'bg-[hsl(var(--card))] text-white shadow'
                    : 'text-[hsl(var(--muted-foreground))] hover:text-white'
                }`}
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
                <label className="text-xs text-[hsl(var(--muted-foreground))] font-medium mb-1.5 block uppercase tracking-wider">Username</label>
                <input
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
              <label className="text-xs text-[hsl(var(--muted-foreground))] font-medium mb-1.5 block uppercase tracking-wider">Email</label>
              <div className="relative">
                <Mail size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-[hsl(var(--muted-foreground))]" />
                <input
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
              <label className="text-xs text-[hsl(var(--muted-foreground))] font-medium mb-1.5 block uppercase tracking-wider">Password</label>
              <div className="relative">
                <Lock size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-[hsl(var(--muted-foreground))]" />
                <input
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
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-[hsl(var(--muted-foreground))] hover:text-white transition-colors"
                >
                  {showPass ? <EyeOff size={14} /> : <Eye size={14} />}
                </button>
              </div>
            </div>

            {mode === 'login' && (
              <label className="flex items-center gap-2 text-xs text-[hsl(var(--muted-foreground))] cursor-pointer select-none">
                <input
                  type="checkbox"
                  className="accent-[hsl(var(--primary))] w-3.5 h-3.5"
                  checked={remember}
                  onChange={e => {
                    setRemember(e.target.checked)
                    try { localStorage.setItem(REMEMBER_KEY, e.target.checked ? '1' : '0') } catch {}
                  }}
                />
                Mantieni l&apos;accesso su questo dispositivo (30 giorni)
              </label>
            )}

            {(error || ssoError) && (
              <div className="flex items-start gap-2 p-3 rounded-lg bg-red-500/10 border border-red-500/20 text-red-400 text-xs">
                <AlertCircle size={14} className="shrink-0 mt-0.5" />
                <span>{error || ssoError}</span>
                {ssoError && (
                  <button type="button" onClick={() => setSsoError(null)} className="ml-auto text-red-300 hover:text-white">
                    <EyeOff size={12} />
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
                  <svg className="animate-spin h-4 w-4" fill="none" viewBox="0 0 24 24">
                    <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
                    <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.4 0 0 5.4 0 12h4z" />
                  </svg>
                  Authenticating…
                </span>
              ) : mode === 'login' ? 'Sign In' : 'Create Account'}
            </button>
          </form>

          <p className="text-center text-xs text-[hsl(var(--muted-foreground))]">
            Protected by Aegis Security Platform
          </p>
        </div>
      </div>
    </div>
  )
}
