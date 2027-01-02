import { create } from 'zustand'
import { persist } from 'zustand/middleware'
import { areaDef, areaForPage, type AreaId } from '@/lib/areas'
import { DEFAULT_SHORTCUTS, mergeShortcuts, normalizeBinding } from '@/lib/shortcuts'

export type Page =
  | 'dashboard'
  | 'alerts'
  | 'agents'
  | 'discovery'
  | 'deploy'
  | 'sentinel'
  | 'ai'
  | 'playbooks'
  | 'rules'
  | 'incidents'
  | 'audit'
  | 'syslog'
  | 'logsources'
  | 'search'
  | 'timeline'
  | 'timemachine'
  | 'coverage'
  | 'suppressions'
  | 'honeytoken'
  | 'kraken'
  | 'workbench'
  | 'ocsf'
  | 'firewall'
  | 'dns'
  | 'capture'
  | 'yara'
  | 'settings'
  | 'users'

interface User {
  id: number
  username: string
  email: string
  role: string
}

interface Settings {
  autoRefresh: boolean
  notifications: boolean
  soundAlerts: boolean
}

interface LiveStats {
  active_agents: number
  demo_agents: number
  total_alerts: number
  unresolved_alerts: number
  current_critical_alerts: number
  current_high_alerts: number
  current_medium_alerts: number
}

type LastPageByArea = Record<AreaId, Page>

const INITIAL_LAST_PAGES: LastPageByArea = {
  dashboard: 'dashboard',
  triage: 'alerts',
  investigate: 'sentinel',
  fleet: 'agents',
  system: 'settings',
}

interface AppState {
  // Navigation
  currentPage: Page
  currentArea: AreaId
  lastPageByArea: LastPageByArea
  setCurrentPage: (page: Page) => void
  setCurrentArea: (area: AreaId) => void
  captureAgentId: string | null
  setCaptureAgentId: (agentId: string | null) => void

  // Time Machine handoff to AI Chat (session-only, never persisted)
  timeMachineAt: string | null
  timeMachineMinutes: number
  setTimeMachineContext: (at: string, minutes: number) => void
  clearTimeMachineContext: () => void

  // Auth
  user: User | null
  setUser: (user: User | null) => void
  /** False until /auth/me or a login/logout has settled the session. */
  authChecked: boolean
  token: string | null
  login: (token: string, user: User) => void
  logout: () => void
  // Cambia a ogni login/logout. Le richieste portano l'epoca in cui sono
  // partite: cosi' un 401 che arriva da una richiesta iniziata PRIMA del login
  // (sessione vecchia) non chiude la sessione appena aperta.
  sessionEpoch: number
  sessionHint: boolean

  // Live WS data
  liveStats: LiveStats | null
  setLiveStats: (stats: LiveStats) => void

  // Settings
  settings: Settings
  setSetting: <K extends keyof Settings>(key: K, value: Settings[K]) => void
  setSettings: (partial: Partial<Settings>) => void
  resetSettings: () => void
  toggleSetting: (key: keyof Settings) => void

  // Keyboard shortcuts (browser-persisted, remappable in Settings)
  shortcuts: Record<string, string>
  setShortcut: (id: string, binding: string) => void
  resetShortcut: (id: string) => void
  resetShortcuts: () => void

  // Sidebar
  sidebarCollapsed: boolean
  toggleSidebar: () => void
}

export const useAppStore = create<AppState>()(
  persist(
    (set) => ({
      // Navigation
      currentPage: 'dashboard',
      currentArea: 'dashboard',
      lastPageByArea: { ...INITIAL_LAST_PAGES },
      setCurrentPage: (page) => set((state) => {
        const area = areaForPage(page)
        return {
          currentPage: page,
          currentArea: area,
          lastPageByArea: { ...state.lastPageByArea, [area]: page },
        }
      }),
      setCurrentArea: (area) => set((state) => {
        const def = areaDef(area)
        const page = state.currentArea === area
          ? def.defaultPage
          : (state.lastPageByArea[area] ?? def.defaultPage)
        return {
          currentArea: area,
          currentPage: page,
          lastPageByArea: { ...state.lastPageByArea, [area]: page },
        }
      }),
      captureAgentId: null,
      setCaptureAgentId: (agentId) => set({ captureAgentId: agentId }),
      timeMachineAt: null,
      timeMachineMinutes: 30,
      setTimeMachineContext: (at, minutes) =>
        set({ timeMachineAt: at, timeMachineMinutes: minutes }),
      clearTimeMachineContext: () =>
        set({ timeMachineAt: null, timeMachineMinutes: 30 }),

      // Auth
      user: null,
      authChecked: false,
      token: null,
      sessionHint: false,
      sessionEpoch: 0,
      setUser: (user) => set({ user }),
      login: (token, user) => {
        // The server sets an HttpOnly cookie. The token stays in memory only
        // for backwards-compatible state shape and is never persisted.
        set((state) => ({
          token: token || 'cookie-session',
          user,
          authChecked: true,
          sessionHint: true,
          sessionEpoch: state.sessionEpoch + 1,
        }))
      },
      logout: () => {
        set((state) => ({
          token: null,
          user: null,
          authChecked: true,
          sessionHint: false,
          sessionEpoch: state.sessionEpoch + 1,
        }))
      },

      // Live stats
      liveStats: null,
      setLiveStats: (liveStats) => set({ liveStats }),

      // Settings
      settings: {
        autoRefresh: true,
        notifications: true,
        soundAlerts: false,
      },
      setSetting: (key, value) =>
        set((state) => ({ settings: { ...state.settings, [key]: value } })),
      setSettings: (partial) =>
        set((state) => ({ settings: { ...state.settings, ...partial } })),
      resetSettings: () =>
        set({ settings: { autoRefresh: true, notifications: true, soundAlerts: false } }),
      toggleSetting: (key) =>
        set((state) => ({ settings: { ...state.settings, [key]: !state.settings[key] } })),

      // Keyboard shortcuts
      shortcuts: { ...DEFAULT_SHORTCUTS },
      setShortcut: (id, binding) =>
        set((state) => ({ shortcuts: { ...state.shortcuts, [id]: normalizeBinding(binding) } })),
      resetShortcut: (id) =>
        set((state) => ({ shortcuts: { ...state.shortcuts, [id]: DEFAULT_SHORTCUTS[id] } })),
      resetShortcuts: () => set({ shortcuts: { ...DEFAULT_SHORTCUTS } }),

      // Sidebar
      sidebarCollapsed: false,
      toggleSidebar: () => set((state) => ({ sidebarCollapsed: !state.sidebarCollapsed })),
    }),
    {
      name: 'aegis-store',
      partialize: (state) => ({
        settings: state.settings,
        shortcuts: state.shortcuts,
        sidebarCollapsed: state.sidebarCollapsed,
      }),
      version: 1,
      migrate: (persisted) => {
        const stored = (persisted ?? {}) as Record<string, unknown>
        delete stored.user
        delete stored.sessionHint
        return stored
      },
      merge: (persisted, current) => {
        const stored = (persisted ?? {}) as Partial<AppState>
        return {
          ...current,
          settings: { ...current.settings, ...(stored.settings ?? {}) },
          shortcuts: mergeShortcuts(stored.shortcuts),
          sidebarCollapsed: typeof stored.sidebarCollapsed === 'boolean'
            ? stored.sidebarCollapsed
            : current.sidebarCollapsed,
          lastPageByArea: { ...INITIAL_LAST_PAGES },
        }
      },
    },
  ),
)
