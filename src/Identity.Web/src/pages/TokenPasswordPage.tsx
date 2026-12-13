import { useEffect, useRef, useState, useSyncExternalStore, type SyntheticEvent } from 'react'
import { Link, useLocation, useNavigate } from 'react-router'
import type { TokenPasswordRequest } from '../api/contract'
import type { ApiResult } from '../api/http'
import { FormError } from '../components/Messages'
import { PageHeading } from '../components/PageHeading'
import { PasswordField } from '../components/PasswordField'
import { PasswordRules } from '../components/PasswordRules'
import { linkStyle } from '../components/styles'
import { SubmitButton } from '../components/SubmitButton'
import { invalidLinkMessage, missingPasswordMessage } from '../feedback/feedback'
import { useFocusOnError } from '../hooks/useFocusOnError'
import { useSubmission } from '../hooks/useSubmission'
import { discardLinkToken, linkTokenCaptureCount, peekLinkToken, subscribeToLinkTokens } from '../security/linkToken'
import type { NoticeKey } from './notices'

interface TokenPasswordPageProps {
  title: string
  introduction: string
  submitLabel: string
  successNotice: NoticeKey
  newLinkPath: '/registro' | '/esqueci-senha'
  send: (request: TokenPasswordRequest) => Promise<ApiResult<null>>
}

export function TokenPasswordPage(props: TokenPasswordPageProps) {
  const captureCount = useSyncExternalStore(subscribeToLinkTokens, linkTokenCaptureCount)

  return <TokenPasswordForm key={`${props.successNotice}-${captureCount}`} {...props} />
}

function TokenPasswordForm(props: TokenPasswordPageProps) {
  const { title, introduction, submitLabel, successNotice, newLinkPath, send } = props
  const navigate = useNavigate()
  const { pathname } = useLocation()
  const [token, setToken] = useState(() => peekLinkToken(pathname))
  const [passwordText, setPasswordText] = useState('')
  const [visible, setVisible] = useState(false)
  const [refusal, setRefusal] = useState<string | null>(null)
  const passwordRef = useRef<HTMLInputElement>(null)
  const formErrorRef = useRef<HTMLDivElement>(null)
  const { pending, remainingSeconds, feedback, reject, submit } = useSubmission()

  useEffect(() => {
    discardLinkToken()
  }, [])

  useFocusOnError(feedback, { password: passwordRef, form: formErrorRef })

  if (token === null) {
    return (
      <>
        <PageHeading title={title} />
        <FormError ref={formErrorRef} message={refusal ?? invalidLinkMessage} />
        <p className="flex flex-wrap gap-4">
          <Link to={newLinkPath} className={linkStyle}>
            Pedir um novo link
          </Link>
          <Link to="/entrar" className={linkStyle}>
            Voltar para entrar
          </Link>
        </p>
      </>
    )
  }

  function handleSubmit(event: SyntheticEvent, linkToken: string) {
    event.preventDefault()
    setVisible(false)

    if (passwordText === '') {
      reject({ passwordErrors: [missingPasswordMessage] })
      return
    }

    void submit(() => send({ token: linkToken, senha: passwordText }), {
      onSuccess: () => {
        setPasswordText('')
        void navigate('/entrar', { replace: true, state: { notice: successNotice } })
      },
      onFailure: ({ status }, description) => {
        if (status === 400 && description.passwordErrors.length === 0) {
          setPasswordText('')
          setRefusal(description.formError)
          setToken(null)
        }
      },
    })
  }

  return (
    <>
      <PageHeading title={title}>{introduction}</PageHeading>
      <FormError ref={formErrorRef} message={feedback.formError} />
      <form
        method="post"
        noValidate
        onSubmit={(event) => {
          handleSubmit(event, token)
        }}
        className="space-y-4"
      >
        <PasswordField
          ref={passwordRef}
          label="Nova senha"
          value={passwordText}
          onChange={setPasswordText}
          autoComplete="new-password"
          visible={visible}
          onToggle={() => {
            setVisible(!visible)
          }}
          errors={feedback.passwordErrors}
          attempt={feedback}
          hint={<PasswordRules />}
        />
        <SubmitButton label={submitLabel} pending={pending} remainingSeconds={remainingSeconds} />
      </form>
    </>
  )
}
