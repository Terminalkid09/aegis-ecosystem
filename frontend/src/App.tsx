import { Suspense, lazy, useEffect, useRef, Component, type ReactNode } from 'react'
import { useSessionRenewal } from '@/hooks/useSessionRenewal'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { useAppStore } from '@/store/appStore'
import { useLiveStats } from '@/hooks/useLiveStats'
import { useAlertNotifications } from '@/hooks/useAlertNotifications'
import { Sidebar } from '@/components/layout/Sidebar'
import LoginModal from '@/components/pages/LoginModal'
import DashboardOverview from '@/components/pages/DashboardOverview'
import AlertsTable from '@/components/pages/AlertsTable'
import { authAPI } from '@/services/api'

// Lazy-load heavy pages
const AgentsList     = lazy(() => import('@/components/pages/AgentsList'))
const DiscoveryCenter= lazy(() => import('@/components/pages/DiscoveryCenter'))
const DeployManager  = lazy(() => import('@/components/pages/DeployManager'))
const SentinelX      = lazy(() => import('@/components/pages/SentinelX'))
const AegisTotal     = lazy(() => import('@/components/pages/AegisTotal'))
const AIChat         = lazy(() => import('@/components/pages/AIChat'))
const VaultX         = lazy(() => import('@/components/pages/VaultX'))
const PlaybookManager= lazy(() => import('@/components/pages/PlaybookManager'))
const RulesManager   = lazy(() => import('@/components/pages/RulesManager'))
const Incidents      = lazy(() => import('@/components/pages/Incidents'))
const AuditLogViewer = lazy(() => import('@/components/pages/AuditLogViewer'))
const SyslogViewer   = lazy(() => import('@/components/pages/SyslogViewer'))
const LogSources     = lazy(() => import('@/components/pages/LogSources'))
const Search       = lazy(() => import('@/components/pages/Search'))
const Timeline     = lazy(() => import('@/components/pages/Timeline'))
const AttackCoverage = lazy(() => import('@/components/pages/AttackCoverage'))
const Suppressions = lazy(() => import('@/components/pages/Suppressions'))
const Kraken       = lazy(() => import('@/components/pages/Kraken'))
const YaraManager   = lazy(() => import('@/components/pages/YaraManager'))
const ReleaseTour   = lazy(() => import('@/components/pages/ReleaseTour'))
const SettingsPage   = lazy(() => import('@/components/pages/SettingsPage'))
const UsersPage      = lazy(() => import('@/components/pages/UsersPage'))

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
    <div className="flex items-center justify-center h-64 text-[hsl(var(--muted-foreground))]">
      <div className="flex items-center gap-2">
        <svg className="animate-spin h-4 w-4" fill="none" viewBox="0 0 24 24">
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
        <div className="flex items-center justify-center h-64">
          <div className="text-center space-y-3">
            <p className="text-red-400 text-sm">This view hit an error.</p>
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
  const { user, currentPage, login } = useAppStore()
  // Rinnovo silenzioso della sessione (mai piu' kick a meta' lavoro) e cache
  // svuotata al cambio utente (mai piu' dashboard freezata dopo il re-login).
  useSessionRenewal()

  // Hydrate the session on app start. The session lives in an HttpOnly cookie,
  // so the only source of truth is /auth/me. This must run even when the local
  // sessionHint is false: an OIDC callback creates the cookie on the Brain
  // origin and the SPA has never stored a local hint. A first-time visitor gets
  // one harmless 401; keeping the probe unconditional is what makes SSO and
  // sessions restored after localStorage was cleared actually visible.
  // The ref keeps it to one request per load (StrictMode runs effects twice).
  //
  // La prova gira anche quando localStorage contiene gia' un utente: prima
  // `user` la saltava, quindi un utente "persistito" con cookie scaduto apriva
  // la dashboard con ogni richiesta in 401. Un 401 qui chiude solo la sessione
  // locale (mai per un errore di rete) e sblocca il tentativo remember, che
  // rientra in silenzio senza chiedere la password.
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

  if (!user) return <LoginModal />

  const PAGE_MAP: Record<string, React.ReactNode> = {
    dashboard:  <DashboardOverview />,
    alerts:     <AlertsTable />,
    agents:     <AgentsList />,
    discovery:  <DiscoveryCenter />,
    deploy:     <DeployManager />,
    sentinel:   <SentinelX />,
    total:      <AegisTotal />,
    ai:         <AIChat />,
    vault:      <VaultX />,
    playbooks:  <PlaybookManager />,
    rules:      <RulesManager />,
    incidents:  <Incidents />,
    audit:      <AuditLogViewer />,
    syslog:     <SyslogViewer />,
    logsources: <LogSources />,
    search:     <Search />,
    timeline:   <Timeline />,
    coverage:   <AttackCoverage />,
    suppressions: <Suppressions />,
    kraken:     <Kraken />,
    yara:       <YaraManager />,
    demo:       <ReleaseTour />,
    settings:   <SettingsPage />,
    users:      (user.role || '').toLowerCase() === 'admin' ? <UsersPage /> : <DashboardOverview />,
  }

  return (
    <div className="flex h-screen overflow-hidden">
      <Sidebar />
      <main className="flex-1 overflow-y-auto">
        <div className="max-w-7xl mx-auto px-6 py-6">
          <Suspense fallback={<PageLoader />}>
            <PageErrorBoundary key={currentPage}>
              {PAGE_MAP[currentPage] ?? <DashboardOverview />}
            </PageErrorBoundary>
          </Suspense>
        </div>
      </main>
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
