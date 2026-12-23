import { Suspense, lazy, useEffect, useRef, useState, Component, type ReactNode } from 'react'
import { useSessionRenewal } from '@/hooks/useSessionRenewal'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { useAppStore } from '@/store/appStore'
import { useLiveStats } from '@/hooks/useLiveStats'
import { useAlertNotifications } from '@/hooks/useAlertNotifications'
import { Sidebar } from '@/components/layout/Sidebar'
import { Topbar } from '@/components/layout/Topbar'
import { CommandPalette } from '@/components/layout/CommandPalette'
import { NAV_ITEMS } from '@/lib/navigation'
import { authAPI } from '@/services/api'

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
const AegisTotal     = lazy(() => import('@/components/pages/AegisTotal'))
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
    <div role="status" aria-live="polite" className="flex items-center justify-center h-64 text-muted-foreground">
      <div className="flex items-center gap-2">
        <svg className="animate-spin h-4 w-4" fill="none" viewBox="0 0 24 24" aria-hidden="true">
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
        <div role="alert" className="flex items-center justify-center h-64">
          <div className="text-center space-y-3">
            <p className="severity-text-critical text-sm">This view hit an error.</p>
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
  const { user, currentPage, login, liveStats } = useAppStore()
  const [mobileNavOpen, setMobileNavOpen] = useState(false)
  const [paletteOpen, setPaletteOpen] = useState(false)
  useEffect(() => {
    const item = NAV_ITEMS.find(entry => entry.id === currentPage)
    document.title = user
      ? `${item?.label ?? 'Dashboard'} · Aegis`
      : 'Aegis — Security Console'
  }, [currentPage, user])
  // Ctrl/Cmd+K opens the command palette from anywhere, including inputs.
  useEffect(() => {
    function onKeyDown(event: KeyboardEvent) {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault()
        setPaletteOpen(open => !open)
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [])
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
  // so the only source of truth is /auth/me. This must run even when the local
  // sessionHint is false: an OIDC callback creates the cookie on the Brain
  // origin and the SPA has never stored a local hint. A first-time visitor gets
  // one harmless 401; keeping the probe unconditional is what makes SSO and
  // sessions restored after localStorage was cleared actually visible.
  const probed = useRef(false)
  useEffect(() => {
    if (probed.current) return
    probed.current = true
    authAPI.me()
      .then(r => login('cookie-session', r.data))
      .catch((err) => {
        const status = (err as { response?: { status?: number } })?.response?.status
        if (status === 401) {
          const store = useAppStore.getState()
          if (store.user) store.logout()
        }
      })
  }, [login])

  // Start live WS stats
  useLiveStats()
  useAlertNotifications()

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
    total:      <AegisTotal />,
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
        />
        <main id="main-content" tabIndex={-1} className="min-w-0 flex-1 overflow-y-auto">
          <div className="sr-only" role="status" aria-live="assertive" aria-atomic="true">
            {announcement}
          </div>
          <div className="mx-auto w-full max-w-[1700px] px-4 py-4 md:px-6 md:py-5">
            <Suspense fallback={<PageLoader />}>
              <PageErrorBoundary key={currentPage}>
                {PAGE_MAP[currentPage] ?? <DashboardOverview />}
              </PageErrorBoundary>
            </Suspense>
          </div>
        </main>
      </div>
      <CommandPalette key={paletteOpen ? 'open' : 'closed'} open={paletteOpen} onOpenChange={setPaletteOpen} />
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
