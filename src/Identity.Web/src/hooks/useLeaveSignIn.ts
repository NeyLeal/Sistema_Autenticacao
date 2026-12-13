import { useCallback } from 'react'
import { useNavigate, type NavigateOptions } from 'react-router'
import { loadPage } from '../navigation/loadPage'

export function useLeaveSignIn(returnPath: string | null) {
  const navigate = useNavigate()

  return useCallback(
    (options?: NavigateOptions) => {
      if (returnPath === null) {
        void navigate('/', options)
        return
      }

      loadPage(`${window.location.origin}${returnPath}`)
    },
    [returnPath, navigate],
  )
}
