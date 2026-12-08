import { useCallback, useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router'
import type { SessionResponse } from '../api/contract'
import { fetchSession, signOut } from '../api/session'
import { FormError } from '../components/Messages'
import { PageHeading } from '../components/PageHeading'
import { primaryButtonStyle } from '../components/styles'
import { SubmitButton } from '../components/SubmitButton'
import { genericMessage } from '../feedback/feedback'
import { useFocusOnError } from '../hooks/useFocusOnError'
import { useSubmission } from '../hooks/useSubmission'
import { sessionEndedState, type NoticeKey } from './notices'

type SessionState = { status: 'loading' } | { status: 'unavailable' } | { status: 'ready'; account: SessionResponse }

export function HomePage() {
  const navigate = useNavigate()
  const [session, setSession] = useState<SessionState>({ status: 'loading' })
  const [attempt, setAttempt] = useState(0)
  const formErrorRef = useRef<HTMLDivElement>(null)
  const { pending, remainingSeconds, feedback, submit } = useSubmission()

  useFocusOnError(feedback, { form: formErrorRef })

  const leave = useCallback(
    (notice?: NoticeKey) => {
      setSession({ status: 'loading' })
      void navigate('/entrar', { replace: true, state: notice === undefined ? sessionEndedState : { notice } })
    },
    [navigate],
  )

  const reload = useCallback(() => {
    setSession({ status: 'loading' })
    setAttempt((current) => current + 1)
  }, [])

  useEffect(() => {
    let current = true

    void fetchSession().then((result) => {
      if (!current) {
        return
      }

      if (result.ok) {
        setSession({ status: 'ready', account: result.data })
      } else if (result.status === 401) {
        leave()
      } else {
        setSession({ status: 'unavailable' })
      }
    })

    return () => {
      current = false
    }
  }, [attempt, leave])

  useEffect(() => {
    const reloadRestoredPage = (event: PageTransitionEvent) => {
      if (event.persisted) {
        reload()
      }
    }

    window.addEventListener('pageshow', reloadRestoredPage)

    return () => {
      window.removeEventListener('pageshow', reloadRestoredPage)
    }
  }, [reload])

  function handleSignOut() {
    void submit(signOut, {
      onSuccess: () => {
        leave('signedOut')
      },
      onFailure: ({ status }) => {
        if (status === 401) {
          leave()
        }
      },
    })
  }

  return (
    <>
      <PageHeading title="Sua conta" />
      {session.status === 'loading' && <p role="status">Carregando…</p>}
      {session.status === 'unavailable' && (
        <>
          <FormError message={genericMessage} />
          <button type="button" onClick={reload} className={primaryButtonStyle}>
            Tentar de novo
          </button>
        </>
      )}
      {session.status === 'ready' && (
        <div className="space-y-5">
          <FormError ref={formErrorRef} message={feedback.formError} />
          <dl className="space-y-3">
            <div>
              <dt className="text-sm text-slate-700 dark:text-slate-300">Você entrou como</dt>
              <dd className="font-semibold break-all">{session.account.email}</dd>
            </div>
            {session.account.administrador && (
              <div>
                <dt className="text-sm text-slate-700 dark:text-slate-300">Perfil</dt>
                <dd className="font-semibold">Administrador</dd>
              </div>
            )}
          </dl>
          <SubmitButton
            type="button"
            label="Sair"
            pending={pending}
            remainingSeconds={remainingSeconds}
            onClick={handleSignOut}
          />
        </div>
      )}
    </>
  )
}
