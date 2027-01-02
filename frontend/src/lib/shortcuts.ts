/**
 * Keyboard shortcut catalog and helpers.
 *
 * Bindings are stored as plain lowercase strings:
 *   "mod+k"    single chord (mod = Ctrl or Cmd)
 *   "g a"      two-key sequence (prefix + key)
 *   "?" / "/"  punctuation shortcuts allowed without a modifier
 * The same data drives the global listener, command palette hints, the help
 * dialog and the remapping editor in Settings.
 */
export interface ShortcutAction {
  id: string
  label: string
  group: string
  description: string
  defaultBinding: string
  kind: 'command' | 'area' | 'page'
  target?: string
}

export const SHORTCUT_ACTIONS: ShortcutAction[] = [
  // General
  { id: 'palette', label: 'Command palette', group: 'General', description: 'Jump to any page or section', defaultBinding: 'mod+k', kind: 'command', target: 'palette' },
  { id: 'search', label: 'Quick search', group: 'General', description: 'Focus the page search, or open the page finder', defaultBinding: '/', kind: 'command', target: 'palette' },
  { id: 'help', label: 'Shortcut help', group: 'General', description: 'Show this list of shortcuts', defaultBinding: '?', kind: 'command', target: 'help' },
  { id: 'theme', label: 'Toggle theme', group: 'General', description: 'Switch dark / light appearance', defaultBinding: 'mod+shift+l', kind: 'command', target: 'theme' },
  { id: 'sidebar', label: 'Toggle sidebar', group: 'General', description: 'Collapse or expand the left rail', defaultBinding: 'mod+b', kind: 'command', target: 'sidebar' },
  // Areas
  { id: 'area-dashboard', label: 'Dashboard', group: 'Areas', description: 'Open Dashboard area', defaultBinding: 'g 1', kind: 'area', target: 'dashboard' },
  { id: 'area-triage', label: 'Triage', group: 'Areas', description: 'Open Triage area', defaultBinding: 'g 2', kind: 'area', target: 'triage' },
  { id: 'area-investigate', label: 'Investigate', group: 'Areas', description: 'Open Investigate area', defaultBinding: 'g 3', kind: 'area', target: 'investigate' },
  { id: 'area-fleet', label: 'Fleet & policies', group: 'Areas', description: 'Open Fleet & policies area', defaultBinding: 'g 4', kind: 'area', target: 'fleet' },
  { id: 'area-system', label: 'System', group: 'Areas', description: 'Open System area', defaultBinding: 'g 5', kind: 'area', target: 'system' },
  // Triage
  { id: 'page-alerts', label: 'Alerts', group: 'Triage', description: 'Open alert triage', defaultBinding: 'g a', kind: 'page', target: 'alerts' },
  { id: 'page-incidents', label: 'Incidents', group: 'Triage', description: 'Open incident cases', defaultBinding: 'g c', kind: 'page', target: 'incidents' },
  { id: 'page-kraken', label: 'Kraken', group: 'Triage', description: 'Open Kraken deception view', defaultBinding: 'g k', kind: 'page', target: 'kraken' },
  { id: 'page-honeytoken', label: 'Honeytokens', group: 'Triage', description: 'Open honeytoken inventory', defaultBinding: 'g h', kind: 'page', target: 'honeytoken' },
  { id: 'page-workbench', label: 'SOC Workbench', group: 'Triage', description: 'Open correlation rules, scheduled hunts and detection proposals', defaultBinding: 'g i', kind: 'page', target: 'workbench' },
  // Investigate
  { id: 'page-sentinel', label: 'SentinelX', group: 'Investigate', description: 'Open SentinelX detection console', defaultBinding: 'g x', kind: 'page', target: 'sentinel' },
  { id: 'page-search', label: 'Log Search', group: 'Investigate', description: 'Open normalized event search', defaultBinding: 'g l', kind: 'page', target: 'search' },
  { id: 'page-timeline', label: 'Timeline', group: 'Investigate', description: 'Open unified event timeline', defaultBinding: 'g t', kind: 'page', target: 'timeline' },
  { id: 'page-timemachine', label: 'Time Machine', group: 'Investigate', description: 'Replay a closed time window', defaultBinding: 'g m', kind: 'page', target: 'timemachine' },
  { id: 'page-ai', label: 'AI Chat', group: 'Investigate', description: 'Open read-only analyst chat', defaultBinding: 'g b', kind: 'page', target: 'ai' },
  { id: 'page-discovery', label: 'Discovery', group: 'Investigate', description: 'Open network and host discovery', defaultBinding: 'g n', kind: 'page', target: 'discovery' },
  { id: 'page-coverage', label: 'ATT&CK Coverage', group: 'Investigate', description: 'Open technique coverage', defaultBinding: 'g v', kind: 'page', target: 'coverage' },
  // Fleet & policies
  { id: 'page-agents', label: 'Endpoints', group: 'Fleet & policies', description: 'Open endpoint fleet', defaultBinding: 'g e', kind: 'page', target: 'agents' },
  { id: 'page-deploy', label: 'Deploy', group: 'Fleet & policies', description: 'Open deployment jobs', defaultBinding: 'g j', kind: 'page', target: 'deploy' },
  { id: 'page-playbooks', label: 'Playbooks', group: 'Fleet & policies', description: 'Open response playbooks', defaultBinding: 'g p', kind: 'page', target: 'playbooks' },
  { id: 'page-rules', label: 'Rules', group: 'Fleet & policies', description: 'Open detection rules', defaultBinding: 'g r', kind: 'page', target: 'rules' },
  { id: 'page-suppressions', label: 'Suppressions', group: 'Fleet & policies', description: 'Open governed suppressions', defaultBinding: 'g u', kind: 'page', target: 'suppressions' },
  { id: 'page-firewall', label: 'Firewall', group: 'Fleet & policies', description: 'Open firewall policy', defaultBinding: 'g f', kind: 'page', target: 'firewall' },
  { id: 'page-dns', label: 'DNS', group: 'Fleet & policies', description: 'Open DNS policy', defaultBinding: 'g z', kind: 'page', target: 'dns' },
  { id: 'page-capture', label: 'Packet Capture', group: 'Fleet & policies', description: 'Open packet capture sessions', defaultBinding: 'g q', kind: 'page', target: 'capture' },
  { id: 'page-yara', label: 'YARA & FIM', group: 'Fleet & policies', description: 'Open YARA and file integrity', defaultBinding: 'g y', kind: 'page', target: 'yara' },
  // System
  { id: 'page-logsources', label: 'Log Sources', group: 'System', description: 'Open log sources', defaultBinding: 'g o', kind: 'page', target: 'logsources' },
  { id: 'page-syslog', label: 'Syslog', group: 'System', description: 'Open syslog stream', defaultBinding: 'g s', kind: 'page', target: 'syslog' },
  { id: 'page-audit', label: 'Audit Log', group: 'System', description: 'Open audit trail', defaultBinding: 'g d', kind: 'page', target: 'audit' },
  { id: 'page-ocsf', label: 'OCSF Export', group: 'System', description: 'Open OCSF export', defaultBinding: 'g w', kind: 'page', target: 'ocsf' },
  { id: 'page-settings', label: 'Settings', group: 'System', description: 'Open platform settings', defaultBinding: 'g ,', kind: 'page', target: 'settings' },
]

export const DEFAULT_SHORTCUTS: Record<string, string> = Object.fromEntries(
  SHORTCUT_ACTIONS.map(action => [action.id, action.defaultBinding]),
)

export function normalizeBinding(input: string): string {
  return String(input || '')
    .trim()
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean)
    .join(' ')
}

const MODIFIERS = new Set(['mod', 'ctrl', 'control', 'alt', 'shift'])
const SIMPLE_KEY = /^[a-z0-9?/.,;'[\]\\=-]$/

function tokenParts(token: string): string[] {
  return token.split('+').filter(Boolean)
}

function isValidChord(token: string): boolean {
  const parts = tokenParts(token)
  if (!parts.length || parts.some(part => part.length > 12)) return false
  const key = parts[parts.length - 1]
  const mods = parts.slice(0, -1)
  if (!key || MODIFIERS.has(key)) return false
  if (mods.length !== new Set(mods).size) return false
  if (mods.some(mod => !MODIFIERS.has(mod))) return false
  if (!SIMPLE_KEY.test(key)) return false
  // Bare letter/number single key would steal typing; allow only ? and /.
  if (!mods.length && !['?', '/'].includes(key)) return false
  return true
}

/** Returns an error message, or null when the binding is valid and unique. */
export function validateShortcut(
  binding: string,
  actionId: string,
  shortcuts: Record<string, string>,
): string | null {
  const normalized = normalizeBinding(binding)
  if (!normalized) return 'Press a shortcut first.'
  const tokens = normalized.split(' ')
  if (tokens.length > 2) return 'Use at most two keys (for example g a).'
  if (tokens.length === 2) {
    if (tokens.some(token => token.length !== 1 || !SIMPLE_KEY.test(token))) {
      return 'Two-key sequences use single keys, for example g a.'
    }
  } else if (!isValidChord(tokens[0])) {
    return 'Single-key shortcuts need a modifier; sequences like g a are allowed.'
  }
  const duplicate = SHORTCUT_ACTIONS.find(
    action => action.id !== actionId && normalizeBinding(shortcuts[action.id] ?? action.defaultBinding) === normalized,
  )
  if (duplicate) return `Already used by "${duplicate.label}".`
  return null
}

export function isMacPlatform(): boolean {
  if (typeof navigator === 'undefined') return false
  return /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent || '')
}

export function bindingTokens(binding: string): string[] {
  const mac = isMacPlatform()
  return normalizeBinding(binding)
    .split(' ')
    .flatMap(token => tokenParts(token).map(part => {
      if (part === 'mod') return mac ? '⌘' : 'Ctrl'
      if (part === 'ctrl' || part === 'control') return 'Ctrl'
      if (part === 'alt') return mac ? '⌥' : 'Alt'
      if (part === 'shift') return mac ? '⇧' : 'Shift'
      return part.length === 1 ? part.toUpperCase() : part
    }))
}

export function formatBinding(binding: string): string {
  return bindingTokens(binding).join(' ')
}

/** Build a normalized binding from a keyboard event (used by the recorder). */
export function bindingFromEvent(event: KeyboardEvent, prefix = ''): string | null {
  if (event.key === 'Shift' || event.key === 'Control' || event.key === 'Alt' || event.key === 'Meta') return null
  const mods: string[] = []
  if (event.ctrlKey || event.metaKey) mods.push('mod')
  if (event.altKey) mods.push('alt')
  if (event.shiftKey) mods.push('shift')
  let key = event.key.toLowerCase()
  if (key === ' ') key = 'space'
  if (key === 'escape') return null
  if (mods.length) {
    return normalizeBinding([...mods, key].join('+'))
  }
  if (prefix) {
    if (key.length !== 1) return null
    return normalizeBinding(`${prefix} ${key}`)
  }
  return normalizeBinding(key)
}

/** Hydrate a stored shortcuts map with every current default. */
export function mergeShortcuts(stored: unknown): Record<string, string> {
  const out = { ...DEFAULT_SHORTCUTS }
  if (stored && typeof stored === 'object') {
    for (const action of SHORTCUT_ACTIONS) {
      const value = (stored as Record<string, unknown>)[action.id]
      if (typeof value === 'string' && normalizeBinding(value)) out[action.id] = normalizeBinding(value)
    }
  }
  return out
}
