import { useCallback, useEffect, useRef } from 'react'
import { useNavigate } from 'react-router'
import { fetchSession } from '../api/session'

export function useRedirectWhenSignedIn(enabled: boolean) {
  const navigate = useNavigate()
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
        void navigate('/', { replace: true })
      }
    })

    return () => {
      current = false
    }
  }, [enabled, navigate])

  return useCallback(() => {
    cancelled.current = true
  }, [])
}
