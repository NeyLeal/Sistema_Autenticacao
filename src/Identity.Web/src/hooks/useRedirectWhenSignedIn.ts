import { useCallback, useEffect, useRef } from 'react'
import { fetchSession } from '../api/session'
import { useLeaveSignIn } from './useLeaveSignIn'

export function useRedirectWhenSignedIn(enabled: boolean, returnPath: string | null) {
  const leave = useLeaveSignIn(returnPath)
  const signedIn = useRef<Promise<boolean>>(null)
  const cancelled = useRef(false)

  useEffect(() => {
    if (!enabled) {
      return
    }

    let current = true
    signedIn.current ??= fetchSession().then(({ ok }) => ok)

    void signedIn.current.then((ok) => {
      if (ok && current && !cancelled.current) {
        leave({ replace: true })
      }
    })

    return () => {
      current = false
    }
  }, [enabled, leave])

  return useCallback(() => {
    cancelled.current = true
  }, [])
}
