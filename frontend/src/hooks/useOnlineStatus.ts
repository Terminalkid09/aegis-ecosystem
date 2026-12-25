import { useEffect, useState } from 'react'

/**
 * Browser online/offline state (UI-E2). The browser fires online/offline
 * events only; app-level outages stay in the query ErrorState. When offline,
 * pages keep last known data and say so instead of loading forever.
 */
export function useOnlineStatus(): boolean {
  const [online, setOnline] = useState<boolean>(() =>
    typeof navigator === 'undefined' ? true : navigator.onLine,
  )

  useEffect(() => {
    const onOnline = () => setOnline(true)
    const onOffline = () => setOnline(false)
    window.addEventListener('online', onOnline)
    window.addEventListener('offline', onOffline)
    return () => {
      window.removeEventListener('online', onOnline)
      window.removeEventListener('offline', onOffline)
    }
  }, [])

  return online
}
