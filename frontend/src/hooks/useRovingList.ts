import { useCallback, useRef, useState, type KeyboardEvent as ReactKeyboardEvent } from 'react'

export interface RovingListOptions {
  count: number
  onActivate?: (index: number) => void
  onEscape?: () => void
}

export interface RovingItemProps {
  'data-roving-item': 'true'
  tabIndex: number
  onFocus: () => void
  onKeyDown: (event: ReactKeyboardEvent<HTMLElement>) => void
}

/**
 * One roving tab stop per list/table: arrows/Home/End move focus, Enter/Space
 * activates the focused item, Escape hands control back to the caller.
 * Works with native rows (tabIndex on <tr>) and buttons; no `any`.
 */
export function useRovingList<T extends HTMLElement = HTMLElement>({
  count,
  onActivate,
  onEscape,
}: RovingListOptions) {
  const containerRef = useRef<T | null>(null)
  const [storedIndex, setStoredIndex] = useState(0)
  const activeIndex = count <= 0 ? 0 : Math.min(storedIndex, count - 1)

  const focusIndex = useCallback((index: number) => {
    const nodes = containerRef.current?.querySelectorAll<HTMLElement>('[data-roving-item]')
    if (!nodes || nodes.length === 0) return
    const next = Math.max(0, Math.min(index, nodes.length - 1))
    nodes[next].focus()
    setStoredIndex(next)
  }, [])

  const getItemProps = useCallback((index: number): RovingItemProps => ({
    'data-roving-item': 'true',
    tabIndex: index === activeIndex ? 0 : -1,
    onFocus: () => setStoredIndex(index),
    onKeyDown: (event: ReactKeyboardEvent<HTMLElement>) => {
      if (event.key === 'ArrowDown' || event.key === 'ArrowRight') {
        event.preventDefault()
        focusIndex(index + 1)
      } else if (event.key === 'ArrowUp' || event.key === 'ArrowLeft') {
        event.preventDefault()
        focusIndex(index - 1)
      } else if (event.key === 'Home') {
        event.preventDefault()
        focusIndex(0)
      } else if (event.key === 'End') {
        event.preventDefault()
        focusIndex(count - 1)
      } else if (event.key === 'Enter' || event.key === ' ') {
        if (onActivate) {
          event.preventDefault()
          onActivate(index)
        }
      } else if (event.key === 'Escape') {
        onEscape?.()
      }
    },
  }), [activeIndex, count, focusIndex, onActivate, onEscape])

  return { containerRef, activeIndex, getItemProps, focusIndex }
}
