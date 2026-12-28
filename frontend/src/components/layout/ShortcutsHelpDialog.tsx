import { useMemo, useState } from 'react'
import * as Dialog from '@radix-ui/react-dialog'
import { Keyboard, Search, X } from 'lucide-react'
import { SHORTCUT_ACTIONS, bindingTokens } from '@/lib/shortcuts'
import { useAppStore } from '@/store/appStore'

export function ShortcutsHelpDialog({
  open,
  onOpenChange,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  const shortcuts = useAppStore(state => state.shortcuts)
  const [query, setQuery] = useState('')

  const groups = useMemo(() => {
    const q = query.trim().toLowerCase()
    const filtered = SHORTCUT_ACTIONS.filter(action => {
      if (!q) return true
      return [action.label, action.group, action.description, shortcuts[action.id] ?? action.defaultBinding]
        .some(value => String(value || '').toLowerCase().includes(q))
    })
    const map = new Map<string, typeof SHORTCUT_ACTIONS>()
    for (const action of filtered) {
      const list = map.get(action.group) ?? []
      list.push(action)
      map.set(action.group, list)
    }
    return [...map.entries()]
  }, [query, shortcuts])

  return (
    <Dialog.Root open={open} onOpenChange={(next) => { onOpenChange(next); if (!next) setQuery('') }}>
      <Dialog.Portal>
        <Dialog.Overlay className="command-overlay" />
        <Dialog.Content className="command-panel" aria-label="Keyboard shortcuts">
          <Dialog.Title className="sr-only">Keyboard shortcuts</Dialog.Title>
          <Dialog.Description className="sr-only">All Aegis shortcuts. Change them in Settings → Shortcuts.</Dialog.Description>
          <div className="flex items-center gap-2 border-b border-[hsl(var(--border))] px-4 py-3">
            <Keyboard size={16} className="shrink-0 text-[hsl(var(--primary))]" aria-hidden="true" />
            <div className="min-w-0 flex-1">
              <p className="text-sm font-semibold text-foreground">Keyboard shortcuts</p>
              <p className="text-[11px] text-[hsl(var(--muted-foreground))]">Use sequences like g a, or remap any action in Settings → Shortcuts.</p>
            </div>
            <Dialog.Close asChild>
              <button type="button" className="btn btn-ghost btn-icon" aria-label="Close shortcuts help">
                <X size={14} aria-hidden="true" />
              </button>
            </Dialog.Close>
          </div>
          <div className="flex items-center gap-2 border-b border-[hsl(var(--border))] px-4 py-2">
            <Search size={13} className="text-[hsl(var(--muted-foreground))]" aria-hidden="true" />
            <input
              value={query}
              onChange={event => setQuery(event.target.value)}
              placeholder="Filter shortcuts…"
              aria-label="Filter shortcuts"
              className="w-full bg-transparent py-1 text-xs text-foreground outline-none placeholder:text-[hsl(var(--muted-foreground))]"
            />
            <span className="kbd shrink-0">Esc</span>
          </div>
          <div className="max-h-[62vh] overflow-y-auto px-4 py-2">
            {groups.length === 0 ? (
              <p className="py-8 text-center text-xs text-[hsl(var(--muted-foreground))]">No shortcut matches “{query}”.</p>
            ) : groups.map(([group, actions]) => (
              <section key={group} className="py-2">
                <p className="eyebrow mb-1.5">{group}</p>
                <div className="divide-y divide-[hsl(var(--border)/0.6)]">
                  {actions.map(action => {
                    const binding = shortcuts[action.id] ?? action.defaultBinding
                    return (
                      <div key={action.id} className="flex items-center justify-between gap-3 py-1.5">
                        <div className="min-w-0">
                          <p className="truncate text-xs font-medium text-foreground">{action.label}</p>
                          <p className="truncate text-[10px] text-[hsl(var(--muted-foreground))]">{action.description}</p>
                        </div>
                        <span className="shortcut-keys shrink-0">
                          {bindingTokens(binding).map((token, index) => (
                            <kbd key={`${token}-${index}`} className="kbd">{token}</kbd>
                          ))}
                        </span>
                      </div>
                    )
                  })}
                </div>
              </section>
            ))}
          </div>
          <div className="flex items-center justify-between border-t border-[hsl(var(--border))] px-4 py-2 text-[10px] text-[hsl(var(--muted-foreground))]">
            <span>Shortcuts are saved in this browser only.</span>
            <span>{SHORTCUT_ACTIONS.length} actions</span>
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  )
}
