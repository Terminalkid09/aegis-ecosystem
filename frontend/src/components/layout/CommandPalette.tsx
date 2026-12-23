import { useMemo, useRef, useState } from 'react'
import * as Dialog from '@radix-ui/react-dialog'
import { CornerDownLeft, Search } from 'lucide-react'
import { NAV_ITEMS } from '@/lib/navigation'
import { useAppStore } from '@/store/appStore'
import { cn } from '@/lib/utils'

export function CommandPalette({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const user = useAppStore(state => state.user)
  const setCurrentPage = useAppStore(state => state.setCurrentPage)
  const [query, setQuery] = useState('')
  const [activeIndex, setActiveIndex] = useState(0)
  const inputRef = useRef<HTMLInputElement>(null)

  const items = useMemo(() => {
    const q = query.trim().toLowerCase()
    return NAV_ITEMS
      .filter(item => !item.adminOnly || (user?.role || '').toLowerCase() === 'admin')
      .filter(item => {
        if (!q) return true
        return [item.label, item.section, item.description]
          .some(value => String(value || '').toLowerCase().includes(q))
      })
  }, [query, user])

  const safeIndex = Math.min(activeIndex, Math.max(0, items.length - 1))

  function choose(page: (typeof items)[number]['id'] | undefined) {
    if (!page) return
    setCurrentPage(page)
    onOpenChange(false)
  }

  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="command-overlay" />
        <Dialog.Content
          className="command-panel"
          aria-label="Command palette"
          onOpenAutoFocus={(event) => {
            event.preventDefault()
            inputRef.current?.focus()
          }}
        >
          <Dialog.Title className="sr-only">Command palette</Dialog.Title>
          <Dialog.Description className="sr-only">Jump to any Aegis console page using the keyboard.</Dialog.Description>
          <div className="flex items-center gap-2 border-b border-[hsl(var(--border))] px-3.5">
            <Search size={15} className="text-[hsl(var(--primary))] shrink-0" aria-hidden="true" />
            <input
              ref={inputRef}
              value={query}
              onChange={event => { setQuery(event.target.value); setActiveIndex(0) }}
              onKeyDown={(event) => {
                if (event.key === 'ArrowDown') {
                  event.preventDefault()
                  setActiveIndex(Math.min(items.length - 1, safeIndex + 1))
                } else if (event.key === 'ArrowUp') {
                  event.preventDefault()
                  setActiveIndex(Math.max(0, safeIndex - 1))
                } else if (event.key === 'Enter') {
                  event.preventDefault()
                  choose(items[safeIndex]?.id)
                }
              }}
              placeholder="Jump to a page, section or workflow…"
              aria-label="Search pages"
              className="w-full bg-transparent py-3.5 text-sm text-foreground placeholder:text-[hsl(var(--muted-foreground))] outline-none"
            />
            <span className="kbd shrink-0">Esc</span>
          </div>
          <div className="max-h-[52vh] overflow-y-auto p-1.5" role="listbox" aria-label="Pages">
            {items.length === 0 ? (
              <p className="px-3 py-8 text-center text-xs text-[hsl(var(--muted-foreground))]">No page matches “{query}”.</p>
            ) : items.map((item, index) => {
              const Icon = item.icon
              const active = index === safeIndex
              return (
                <button
                  key={item.id}
                  type="button"
                  role="option"
                  aria-selected={active}
                  data-testid={`command-item-${item.id}`}
                  onMouseEnter={() => setActiveIndex(index)}
                  onClick={() => choose(item.id)}
                  className={cn(
                    'flex w-full items-center gap-3 rounded-md px-2.5 py-2 text-left transition-colors',
                    active ? 'bg-[hsl(var(--primary)/0.12)] text-foreground' : 'text-[hsl(var(--muted-foreground))] hover:bg-[hsl(var(--secondary))] hover:text-foreground',
                  )}
                >
                  <span className={cn('flex h-7 w-7 shrink-0 items-center justify-center rounded-md border', active ? 'border-[hsl(var(--primary)/0.35)] bg-[hsl(var(--primary)/0.12)] text-[hsl(var(--primary))]' : 'border-[hsl(var(--border))] bg-[hsl(var(--surface-2))]')}>
                    <Icon size={14} aria-hidden="true" />
                  </span>
                  <span className="min-w-0 flex-1">
                    <span className="block truncate text-[13px] font-semibold">{item.label}</span>
                    <span className="block truncate text-[11px] text-[hsl(var(--muted-foreground))]">{item.description}</span>
                  </span>
                  <span className="hidden shrink-0 text-[9px] font-bold uppercase tracking-[0.12em] text-[hsl(var(--muted-foreground))] sm:inline">{item.section}</span>
                  {active && <CornerDownLeft size={12} className="shrink-0 text-[hsl(var(--primary))]" aria-hidden="true" />}
                </button>
              )
            })}
          </div>
          <div className="flex items-center justify-between gap-3 border-t border-[hsl(var(--border))] px-3.5 py-2 text-[10px] text-[hsl(var(--muted-foreground))]">
            <span className="flex items-center gap-2"><span className="kbd">↑↓</span> navigate <span className="kbd">Enter</span> open</span>
            <span>{items.length} destinations</span>
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  )
}
