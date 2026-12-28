export type Theme = 'dark' | 'light'

const STORAGE_KEY = 'aegis-theme'

export function getPreferredTheme(): Theme {
  if (typeof window === 'undefined') return 'dark'
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY)
    if (saved === 'light' || saved === 'dark') return saved
  } catch { /* storage off */ }
  // Dark-first: the operating system preference does not silently turn a SOC
  // console light on first visit; the operator can switch in the sidebar.
  return 'dark'
}

export function applyTheme(theme: Theme): void {
  if (typeof document === 'undefined') return
  document.documentElement.dataset.theme = theme
  document.documentElement.style.colorScheme = theme
}

export function persistTheme(theme: Theme): void {
  try { window.localStorage.setItem(STORAGE_KEY, theme) } catch { /* storage off */ }
}

export function setTheme(theme: Theme): void {
  applyTheme(theme)
  persistTheme(theme)
  if (typeof window !== 'undefined') {
    window.dispatchEvent(new CustomEvent<Theme>('aegis:theme', { detail: theme }))
  }
}

export function toggleTheme(): Theme {
  const next: Theme = getPreferredTheme() === 'dark' ? 'light' : 'dark'
  setTheme(next)
  return next
}

export function initTheme(): void {
  applyTheme(getPreferredTheme())
}
