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
 * One roving tab stop per list/table: arrows (or j/k), Home/End move focus,
 * Enter/Space activates the focused item, Escape hands control back.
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
      if (event.ctrlKey || event.metaKey || event.altKey) return
      const target = event.target as HTMLElement | null
      const tag = target?.tagName?.toLowerCase()
      const typing = tag === 'input' || tag === 'textarea' || tag === 'select' || target?.isContentEditable
      if (typing) return
      const key = event.key
      const nextKey = key === 'ArrowDown' || key === 'ArrowRight' || key === 'j'
      const prevKey = key === 'ArrowUp' || key === 'ArrowLeft' || key === 'k'
      if (nextKey) {
        event.preventDefault()
        focusIndex(index + 1)
      } else if (prevKey) {
        event.preventDefault()
        focusIndex(index - 1)
      } else if (key === 'Home') {
        event.preventDefault()
        focusIndex(0)
      } else if (key === 'End') {
        event.preventDefault()
        focusIndex(count - 1)
      } else if (key === 'Enter' || key === ' ') {
        if (onActivate) {
          event.preventDefault()
          onActivate(index)
        }
      } else if (key === 'Escape') {
        onEscape?.()
      }
    },
  }), [activeIndex, count, focusIndex, onActivate, onEscape])

  return { containerRef, activeIndex, getItemProps, focusIndex }
}
