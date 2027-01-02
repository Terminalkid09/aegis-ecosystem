import { Suspense, lazy, useCallback, useEffect, useRef, useState, Component, type ReactNode } from 'react'
import { useSessionRenewal } from '@/hooks/useSessionRenewal'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { useAppStore, type Page } from '@/store/appStore'
import { useLiveStats } from '@/hooks/useLiveStats'
import { useOnlineStatus } from '@/hooks/useOnlineStatus'
import { useAlertNotifications } from '@/hooks/useAlertNotifications'
import { Sidebar } from '@/components/layout/Sidebar'
import { Topbar } from '@/components/layout/Topbar'
import { ContextBar } from '@/components/layout/ContextBar'
import { CommandPalette } from '@/components/layout/CommandPalette'
import { ShortcutsHelpDialog } from '@/components/layout/ShortcutsHelpDialog'
import { navItemForPage } from '@/lib/navigation'
import { SHORTCUT_ACTIONS, normalizeBinding, type ShortcutAction } from '@/lib/shortcuts'
import { toggleTheme } from '@/lib/theme'
import type { AreaId } from '@/lib/areas'
import { authAPI } from '@/services/api'

function readHeader(headers: unknown, name: string): string | null {
  if (!headers || typeof headers !== 'object') return null
  const getter = headers as { get?: (key: string) => unknown }
  let value: unknown
  if (typeof getter.get === 'function') {
    try { value = getter.get(name) ?? getter.get(name.toLowerCase()) } catch { value = undefined }
  }
  if (value === undefined || value === null) {
    const record = headers as Record<string, unknown>
    value = record[name.toLowerCase()] ?? record[name]
  }
  return value === undefined || value === null ? null : String(value)
}

function positiveInt(value: string | null): number | null {
  if (value === null) return null
  const parsed = Number(value)
  return Number.isFinite(parsed) && parsed > 0 ? Math.floor(parsed) : null
}

// Lazy-load every screen, including the first-paint ones.  Keeping Dashboard
// (Recharts), Alerts and Login out of the entry chunk moves the chart library
// out of the initial route (U4) and keeps every route chunk below the budget.
const LoginModal     = lazy(() => import('@/components/pages/LoginModal'))
const DashboardOverview = lazy(() => import('@/components/pages/DashboardOverview'))
const AlertsTable    = lazy(() => import('@/components/pages/AlertsTable'))
const AgentsList     = lazy(() => import('@/components/pages/AgentsList'))
const DiscoveryCenter= lazy(() => import('@/components/pages/DiscoveryCenter'))
const DeployManager  = lazy(() => import('@/components/pages/DeployManager'))
const SentinelX      = lazy(() => import('@/components/pages/SentinelX'))
const AIChat         = lazy(() => import('@/components/pages/AIChat'))
const PlaybookManager= lazy(() => import('@/components/pages/PlaybookManager'))
const RulesManager   = lazy(() => import('@/components/pages/RulesManager'))
const Incidents      = lazy(() => import('@/components/pages/Incidents'))
const AuditLogViewer = lazy(() => import('@/components/pages/AuditLogViewer'))
const SyslogViewer   = lazy(() => import('@/components/pages/SyslogViewer'))
const LogSources     = lazy(() => import('@/components/pages/LogSources'))
const Search         = lazy(() => import('@/components/pages/Search'))
const Timeline       = lazy(() => import('@/components/pages/Timeline'))
const TimeMachine    = lazy(() => import('@/components/pages/TimeMachine'))
const AttackCoverage = lazy(() => import('@/components/pages/AttackCoverage'))
const Suppressions   = lazy(() => import('@/components/pages/Suppressions'))
const Kraken         = lazy(() => import('@/components/pages/Kraken'))
const SocWorkbench   = lazy(() => import('@/components/pages/SocWorkbench'))
const Honeytokens    = lazy(() => import('@/components/pages/Honeytokens'))
const CaptureSessions = lazy(() => import('@/components/pages/CaptureSessions'))
const OcsfExport     = lazy(() => import('@/components/pages/OcsfExport'))
const YaraManager    = lazy(() => import('@/components/pages/YaraManager'))
const SettingsPage   = lazy(() => import('@/components/pages/SettingsPage'))
const UsersPage      = lazy(() => import('@/components/pages/UsersPage'))
const FirewallPolicy = lazy(() => import('@/components/pages/FirewallPolicy'))
const DnsPolicy      = lazy(() => import('@/components/pages/DnsPolicy'))

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      staleTime: 10_000,
    },
  },
})

function PageLoader() {
  return (
    <div role="status" aria-live="polite" className="flex h-64 items-center justify-center text-muted-foreground">
      <div className="flex items-center gap-2 text-sm">
        <svg className="h-4 w-4 animate-spin" fill="none" viewBox="0 0 24 24" aria-hidden="true">
          <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
          <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.4 0 0 5.4 0 12h4z" />
        </svg>
        Loading…
      </div>
    </div>
  )
}

// Audit schermo-nero: un widget che solleva non deve mai bucare l'intera
// app. Fallback con retry invece di pagina nera.
class PageErrorBoundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null }
  static getDerivedStateFromError(error: Error) {
    return { error }
  }
  componentDidCatch(error: Error) {
    console.error('[Aegis] page crashed, showing fallback:', error)
  }
  render() {
    if (this.state.error) {
      return (
        <div role="alert" className="flex h-64 items-center justify-center">
          <div className="space-y-3 text-center">
            <p className="text-sm text-[hsl(var(--severity-critical))]">This view hit an error.</p>
            <button
              className="btn btn-primary px-4 py-2 text-sm"
              onClick={() => this.setState({ error: null })}
            >
              Retry
            </button>
          </div>
        </div>
      )
    }
    return this.props.children
  }
}

function AppShell() {
  const { authChecked, user, currentPage, login, liveStats, shortcuts, setCurrentArea, setCurrentPage, toggleSidebar } = useAppStore()
  const [mobileNavOpen, setMobileNavOpen] = useState(false)
  const [paletteOpen, setPaletteOpen] = useState(false)
  const [helpOpen, setHelpOpen] = useState(false)
  const mainRef = useRef<HTMLElement>(null)
  const pendingPrefix = useRef<{ prefix: string; until: number } | null>(null)

  useEffect(() => {
    const item = navItemForPage(currentPage)
    document.title = user
      ? `${item?.label ?? 'Dashboard'} · Aegis`
      : 'Aegis — Security Console'
  }, [currentPage, user])

  // Deep links: a page can be opened as #alerts, #agents, #kraken, and the
  // browser Back/Forward buttons restore the same page. This keeps context on
  // refresh and when the suite switches between Aegis and Kraken. The hash is
  // read once per authenticated shell; after that the page writes the hash, so
  // normal sidebar navigation is never reverted by a stale hash.
  const hashBootstrapped = useRef(false)
  useEffect(() => {
    if (!user) {
      hashBootstrapped.current = false
      return
    }
    if (!hashBootstrapped.current) {
      hashBootstrapped.current = true
      const fromHash = window.location.hash.replace(/^#\/?/, '')
      if (fromHash) {
        const known = navItemForPage(fromHash as Page)
        if (known && known.id !== currentPage) {
          setCurrentPage(known.id)
          return
        }
      }
    }
    if (window.location.hash !== `#${currentPage}`) {
      window.history.pushState(null, '', `#${currentPage}`)
    }
  }, [user, currentPage, setCurrentPage])

  useEffect(() => {
    if (!user) return
    function syncFromLocation() {
      const target = window.location.hash.replace(/^#\/?/, '') as Page
      const known = target ? navItemForPage(target) : null
      if (known && known.id !== useAppStore.getState().currentPage) {
        setCurrentPage(known.id)
      }
    }
    window.addEventListener('hashchange', syncFromLocation)
    window.addEventListener('popstate', syncFromLocation)
    return () => {
      window.removeEventListener('hashchange', syncFromLocation)
      window.removeEventListener('popstate', syncFromLocation)
    }
  }, [user, setCurrentPage])

  // Reset scroll on page change; section switches inside Settings stay in place.
  useEffect(() => {
    mainRef.current?.scrollTo({ top: 0 })
  }, [currentPage])

  const runShortcut = useCallback((action: ShortcutAction) => {
    if (action.kind === 'area') {
      const area = action.target as AreaId | undefined
      if (area) setCurrentArea(area)
      return
    }
    if (action.kind === 'page') {
      const page = action.target as Page | undefined
      if (page) setCurrentPage(page)
      return
    }
    switch (action.target) {
      case 'palette':
        setPaletteOpen(open => !open)
        break
      case 'help':
        setHelpOpen(open => !open)
        break
      case 'theme':
        toggleTheme()
        break
      case 'sidebar':
        toggleSidebar()
        break
    }
  }, [setCurrentArea, setCurrentPage, toggleSidebar])

  // Configurable keyboard shortcuts: single chords and two-key sequences.
  useEffect(() => {
    const single = new Map<string, ShortcutAction>()
    const sequences = new Map<string, ShortcutAction>()
    const prefixes = new Set<string>()
    for (const action of SHORTCUT_ACTIONS) {
      const binding = normalizeBinding(shortcuts[action.id] ?? action.defaultBinding)
      if (!binding) continue
      const tokens = binding.split(' ')
      if (tokens.length === 1) single.set(tokens[0], action)
      else if (tokens.length === 2) {
        sequences.set(`${tokens[0]} ${tokens[1]}`, action)
        prefixes.add(tokens[0])
      }
    }

    function chordFromEvent(event: KeyboardEvent): string {
      const mods: string[] = []
      if (event.ctrlKey || event.metaKey) mods.push('mod')
      if (event.altKey) mods.push('alt')
      const alphanumeric = /^[a-z0-9]$/i.test(event.key)
      if (event.shiftKey && alphanumeric) mods.push('shift')
      const key = event.key.toLowerCase()
      return mods.length ? [...mods, key].join('+') : key
    }

    function onKeyDown(event: KeyboardEvent) {
      if (event.defaultPrevented || event.isComposing) return
      const target = event.target as HTMLElement | null
      const tag = target?.tagName?.toLowerCase()
      const editable = tag === 'input' || tag === 'textarea' || tag === 'select' || Boolean(target?.isContentEditable)
      const hasMod = event.ctrlKey || event.metaKey || event.altKey
      if (editable && !hasMod) return

      const chord = chordFromEvent(event)
      const pending = pendingPrefix.current
      if (pending && Date.now() <= pending.until && !hasMod && !event.shiftKey) {
        pendingPrefix.current = null
        const action = sequences.get(`${pending.prefix} ${chord}`)
        if (action) {
          event.preventDefault()
          runShortcut(action)
          return
        }
      } else if (pending) {
        pendingPrefix.current = null
      }

      if (!hasMod && !event.shiftKey && prefixes.has(chord)) {
        if (editable) return
        event.preventDefault()
        pendingPrefix.current = { prefix: chord, until: Date.now() + 1400 }
        return
      }

      const action = single.get(chord)
      if (action) {
        // Bare punctuation shortcuts (? and /) stay inactive while typing.
        if (editable && !action.defaultBinding.includes('+') && !(shortcuts[action.id] ?? action.defaultBinding).includes('+')) return
        // Quick search focuses the current page search field when it exists
        // (for example the Fleet search); otherwise it opens the page finder.
        if (action.id === 'search') {
          const pageSearch = document.querySelector<HTMLInputElement>('[data-page-search]')
          if (pageSearch && !pageSearch.disabled) {
            event.preventDefault()
            pageSearch.focus()
            return
          }
        }
        event.preventDefault()
        runShortcut(action)
      }
    }

    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [shortcuts, runShortcut])

  // Rinnovo silenzioso della sessione (mai piu' kick a meta' lavoro) e cache
  // svuotata al cambio utente (mai piu' dashboard freezata dopo il re-login).
  useSessionRenewal()

  // U6: announce new critical alerts in a live region without stealing focus.
  const [announcement, setAnnouncement] = useState('')
  const previousCritical = useRef(0)
  useEffect(() => {
    const critical = liveStats?.current_critical_alerts ?? 0
    if (critical > previousCritical.current) {
      setAnnouncement(
        critical === 1
          ? '1 critical alert open.'
          : `${critical} critical alerts open.`,
      )
    }
    previousCritical.current = critical
  }, [liveStats?.current_critical_alerts])

  // Hydrate the session on app start. The session lives in an HttpOnly cookie,
  // so the only source of truth is /auth/me. A transient failure (429 limit,
  // 5xx or network outage) is NOT proof of logout: show an explicit retry
  // state and keep authChecked false so remember-me does not fire a second
  // noisy 401. Only 401 means the cookie session is really absent (Brain
  // contract 5.0 §1); 403 and 429 keep the session untouched.
  //
  // On 429 the probe waits for Retry-After first, then X-RateLimit-Reset, and
  // falls back to short backoff when no header is present. It shows limit,
  // remaining and reset values from the real headers, retries automatically,
  // and never clears the cookie session or redirects to login.
  const probed = useRef(false)
  const retryTimer = useRef<ReturnType<typeof setTimeout> | null>(null)
  const attemptsRef = useRef(0)
  const probeRef = useRef<(automatic?: boolean) => void>(() => {})
  const [sessionProbing, setSessionProbing] = useState(true)
  const [sessionProbeBusy, setSessionProbeBusy] = useState(true)
  const [sessionProbeError, setSessionProbeError] = useState<string | null>(null)
  const [sessionProbeStatus, setSessionProbeStatus] = useState<number | null>(null)
  const [sessionProbeRetry, setSessionProbeRetry] = useState<{ attempt: number; retryAt: number } | null>(null)
  const [sessionProbeRetrySeconds, setSessionProbeRetrySeconds] = useState<number | null>(null)
  const probeSession = useCallback((automatic = false) => {
    if (retryTimer.current) {
      clearTimeout(retryTimer.current)
      retryTimer.current = null
    }
    if (!automatic) {
      attemptsRef.current = 0
      setSessionProbing(true)
      setSessionProbeError(null)
      setSessionProbeStatus(null)
      setSessionProbeRetry(null)
      setSessionProbeRetrySeconds(null)
    }
    setSessionProbeBusy(true)
    authAPI.me()
      .then(r => {
        attemptsRef.current = 0
        setSessionProbeStatus(null)
        setSessionProbeRetry(null)
        setSessionProbeRetrySeconds(null)
        login('cookie-session', r.data)
        setSessionProbeBusy(false)
        setSessionProbing(false)
      })
      .catch((error: unknown) => {
        const response = (error as { response?: { status?: number; headers?: unknown } })?.response
        const status = response?.status
        setSessionProbeStatus(status ?? null)
        setSessionProbeBusy(false)
        // Only 401 means the session is absent/expired; 403 is not a logout.
        if (status === 401) {
          useAppStore.getState().logout()
          setSessionProbeRetry(null)
          setSessionProbeRetrySeconds(null)
          setSessionProbing(false)
          return
        }
        const header = (name: string) => readHeader(response?.headers, name)
        const retryAfter = positiveInt(header('retry-after'))
        const resetEpoch = positiveInt(header('x-ratelimit-reset'))
        const resetWait = resetEpoch ? Math.max(1, resetEpoch - Math.floor(Date.now() / 1000)) : null
        const rateLimitLimit = header('x-ratelimit-limit')
        const rateLimitRemaining = header('x-ratelimit-remaining')
        const attempts = attemptsRef.current + 1
        attemptsRef.current = attempts
        // Backoff: 5s, 10s, 15s, 20s, 25s — the Brain window is 60s, so
        // five automatic retries outlive it without hammering the limiter.
        const backoff = Math.min(25, 5 * attempts)
        const waitSeconds = retryAfter ?? resetWait ?? backoff
        const wait = Math.min(120, Math.max(1, waitSeconds)) * 1000


        const base =
          status === 429
            ? `Session check is rate-limited (HTTP 429). The session was not cleared; this is a temporary limit.${rateLimitLimit ? ` Limit ${rateLimitLimit}${rateLimitRemaining !== null ? `, remaining ${rateLimitRemaining}` : ''}.` : ''}${resetEpoch ? ` Resets at ${new Date(resetEpoch * 1000).toLocaleTimeString()} (epoch ${resetEpoch}).` : ''} ${retryAfter ? `Retry-After ${retryAfter}s.` : resetWait ? `X-RateLimit-Reset in ${resetWait}s.` : 'No retry header; using backoff.'}`
            : status
              ? `Session could not be verified (HTTP ${status}). The backend may be unreachable.`
              : 'Session could not be verified. The backend may be unreachable.'
        const autoWaiting = attempts <= 5
        setSessionProbeError(base)
        setSessionProbing(false)
        if (autoWaiting) {
          setSessionProbeRetry({ attempt: attempts, retryAt: Date.now() + wait })
          setSessionProbeRetrySeconds(Math.max(1, Math.ceil(wait / 1000)))
          retryTimer.current = setTimeout(() => probeRef.current(true), wait)
        } else {
          setSessionProbeRetry(null)
          setSessionProbeRetrySeconds(null)
        }
      })
  }, [login])

  useEffect(() => {
    probeRef.current = probeSession
  }, [probeSession])

  // Live countdown for automatic session probes. The old message printed the
  // initial wait once and never updated, so an outage looked frozen. The
  // countdown now ticks every 250 ms and switches to "Checking session…" while
  // the automatic attempt is in flight.
  useEffect(() => {
    if (!sessionProbeRetry) return
    const tick = () => {
      const remaining = Math.max(0, Math.ceil((sessionProbeRetry.retryAt - Date.now()) / 1000))
      setSessionProbeRetrySeconds(prev => (prev === remaining ? prev : remaining))
    }
    tick()
    const id = window.setInterval(tick, 250)
    return () => window.clearInterval(id)
  }, [sessionProbeRetry])

  useEffect(() => {
    if (probed.current) return
    probed.current = true
    probeSession()
    return () => {
      if (retryTimer.current) clearTimeout(retryTimer.current)
    }
  }, [probeSession])

  const online = useOnlineStatus()

  useLiveStats()
  useAlertNotifications()

  if (sessionProbing && !user) {
    return (
      <div className="flex min-h-screen items-center justify-center">
        <PageLoader />
      </div>
    )
  }

  if (sessionProbeError && !user) {
    const retryingNow = sessionProbeBusy || sessionProbeRetrySeconds === 0
    const countdownText = sessionProbeRetry
      ? retryingNow
        ? `Checking session… (attempt ${sessionProbeRetry.attempt} of 5).`
        : `Retrying automatically in ${sessionProbeRetrySeconds ?? 0}s (attempt ${sessionProbeRetry.attempt} of 5).`
      : null
    return (
      <div data-testid="session-probe-error" className="flex min-h-screen items-center justify-center p-6">
        <div className="card max-w-md space-y-4 p-6 text-center">
          <div role="alert">
            <h1 className="text-lg font-semibold text-foreground">Session check failed</h1>
            <p className="mt-2 text-sm text-muted-foreground">{sessionProbeError}</p>
          </div>
          {countdownText && (
            <p className="text-xs font-medium text-[hsl(var(--primary))]" data-testid="session-probe-countdown">
              {countdownText}
            </p>
          )}
          {countdownText && (
            <p className="sr-only" role="status" aria-live="polite">
              {retryingNow ? 'Checking session now.' : 'Automatic session retry scheduled.'}
            </p>
          )}
          <div className="flex flex-wrap justify-center gap-2">
            <button
              type="button"
              onClick={() => probeSession()}
              disabled={sessionProbeBusy}
              aria-busy={sessionProbeBusy}
              className="btn btn-primary disabled:opacity-60"
            >
              {sessionProbeBusy ? 'Checking session…' : 'Retry session check'}
            </button>
            <button
              type="button"
              onClick={() => {
                setSessionProbeError(null)
                setSessionProbeRetry(null)
                setSessionProbeRetrySeconds(null)
                useAppStore.getState().logout()
              }}
              className="btn btn-ghost"
              style={{ display: sessionProbeStatus === 429 ? 'none' : undefined }}
            >
              Sign in instead
            </button>
          </div>
        </div>
      </div>
    )
  }

  if (!authChecked) {
    return (
      <div className="flex min-h-screen items-center justify-center">
        <PageLoader />
      </div>
    )
  }

  if (!user) {
    return (
      <Suspense fallback={<PageLoader />}>
        <LoginModal />
      </Suspense>
    )
  }

  const PAGE_MAP: Record<string, ReactNode> = {
    dashboard:  <DashboardOverview />,
    alerts:     <AlertsTable />,
    agents:     <AgentsList />,
    discovery:  <DiscoveryCenter />,
    deploy:     <DeployManager />,
    sentinel:   <SentinelX />,
    ai:         <AIChat />,
    playbooks:  <PlaybookManager />,
    rules:      <RulesManager />,
    incidents:  <Incidents />,
    audit:      <AuditLogViewer />,
    syslog:     <SyslogViewer />,
    logsources: <LogSources />,
    search:     <Search />,
    timeline:   <Timeline />,
    timemachine: <TimeMachine />,
    coverage:   <AttackCoverage />,
    suppressions: <Suppressions />,
    honeytoken: <Honeytokens />,
    firewall:   <FirewallPolicy />,
    dns:        <DnsPolicy />,
    capture:    <CaptureSessions />,
    kraken:     <Kraken />,
    workbench:  <SocWorkbench />,
    ocsf:       <OcsfExport />,
    yara:       <YaraManager />,
    settings:   <SettingsPage />,
    users:      (user.role || '').toLowerCase() === 'admin' ? <UsersPage /> : <DashboardOverview />,
  }

  return (
    <div className="flex h-screen overflow-hidden">
      <a href="#main-content" className="skip-link">Skip to main content</a>
      <Sidebar mobileOpen={mobileNavOpen} onMobileClose={() => setMobileNavOpen(false)} />
      <div className="flex min-w-0 flex-1 flex-col">
        <Topbar
          onOpenNav={() => setMobileNavOpen(true)}
          onOpenPalette={() => setPaletteOpen(true)}
          onOpenHelp={() => setHelpOpen(true)}
        />
        <ContextBar />
        <main id="main-content" ref={mainRef} tabIndex={-1} className="min-w-0 flex-1 overflow-y-auto">
          {!online && (
            <div role="status" aria-live="polite" data-testid="state-offline" className="mx-4 mt-3 rounded-lg border border-[hsl(var(--severity-medium)/0.35)] bg-[hsl(var(--severity-medium)/0.07)] px-3 py-2 text-xs text-[hsl(var(--severity-medium))]">
              Browser is offline. Showing last known data; actions will fail until reconnected.
            </div>
          )}
          <div className="sr-only" role="status" aria-live="assertive" aria-atomic="true" data-testid="alert-live-region">
            {announcement}
          </div>
          <div className="mx-auto w-full max-w-[1600px] px-4 py-4 md:px-6 md:py-5">
            <Suspense fallback={<PageLoader />}>
              <PageErrorBoundary key={currentPage}>
                {PAGE_MAP[currentPage] ?? <DashboardOverview />}
              </PageErrorBoundary>
            </Suspense>
          </div>
        </main>
      </div>
      <CommandPalette key={paletteOpen ? 'open' : 'closed'} open={paletteOpen} onOpenChange={setPaletteOpen} />
      <ShortcutsHelpDialog open={helpOpen} onOpenChange={setHelpOpen} />
    </div>
  )
}

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <AppShell />
    </QueryClientProvider>
  )
}
