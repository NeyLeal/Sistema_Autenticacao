import { useEffect, useRef, useState, type SyntheticEvent } from 'react'
import { Link, useLocation, useNavigate } from 'react-router'
import { signIn } from '../api/session'
import { EmailField } from '../components/EmailField'
import { FormError, Notice } from '../components/Messages'
import { PageHeading } from '../components/PageHeading'
import { PasswordField } from '../components/PasswordField'
import { linkStyle } from '../components/styles'
import { SubmitButton } from '../components/SubmitButton'
import { looksLikeEmail } from '../feedback/email'
import { invalidEmailMessage, missingPasswordMessage } from '../feedback/feedback'
import { useFocusOnError } from '../hooks/useFocusOnError'
import { useLeaveSignIn } from '../hooks/useLeaveSignIn'
import { useRedirectWhenSignedIn } from '../hooks/useRedirectWhenSignedIn'
import { useSubmission } from '../hooks/useSubmission'
import { readReturnPath } from '../security/returnPath'
import { arrivesSignedOut, noticeFrom } from './notices'

export function SignInPage() {
  const navigate = useNavigate()
  const { state, search } = useLocation() as { state: unknown; search: string }
  const returnPath = readReturnPath(search)
  const leave = useLeaveSignIn(returnPath)
  const [notice, setNotice] = useState(() => noticeFrom(state))
  const [checksSession] = useState(() => !arrivesSignedOut(state))
  const [email, setEmail] = useState('')
  const [passwordText, setPasswordText] = useState('')
  const [visible, setVisible] = useState(false)
  const emailRef = useRef<HTMLInputElement>(null)
  const passwordRef = useRef<HTMLInputElement>(null)
  const formErrorRef = useRef<HTMLDivElement>(null)
  const { pending, remainingSeconds, feedback, reject, submit } = useSubmission()

  const keepOnThisPage = useRedirectWhenSignedIn(checksSession, returnPath)

  useFocusOnError(feedback, { email: emailRef, password: passwordRef, form: formErrorRef })

  useEffect(() => {
    if (state !== null) {
      void navigate({ pathname: '/entrar', search: returnPath === null ? '' : search }, { replace: true, state: null })
    }
  }, [state, search, returnPath, navigate])

  function handleSubmit(event: SyntheticEvent) {
    event.preventDefault()
    keepOnThisPage()
    setNotice(null)
    setVisible(false)
    const address = email.trim()

    if (!looksLikeEmail(address)) {
      reject({ emailError: invalidEmailMessage })
      return
    }

    if (passwordText === '') {
      reject({ passwordErrors: [missingPasswordMessage] })
      return
    }

    void submit(() => signIn({ email: address, senha: passwordText }), {
      onSuccess: () => {
        setPasswordText('')
        leave()
      },
    })
  }

  return (
    <>
      <PageHeading title="Entrar">Acesse sua conta com e-mail e senha.</PageHeading>
      {notice !== null && <Notice>{notice}</Notice>}
      <FormError ref={formErrorRef} message={feedback.formError} />
      <form method="post" noValidate onSubmit={handleSubmit} className="space-y-4">
        <EmailField
          ref={emailRef}
          value={email}
          onChange={setEmail}
          autoComplete="username"
          error={feedback.emailError}
          attempt={feedback}
        />
        <PasswordField
          ref={passwordRef}
          label="Senha"
          value={passwordText}
          onChange={setPasswordText}
          autoComplete="current-password"
          visible={visible}
          onToggle={() => {
            setVisible(!visible)
          }}
          errors={feedback.passwordErrors}
          attempt={feedback}
        />
        <SubmitButton label="Entrar" pending={pending} remainingSeconds={remainingSeconds} />
      </form>
      <nav aria-label="Outras opções" className="mt-6 flex flex-wrap justify-between gap-3">
        <Link to="/esqueci-senha" className={linkStyle}>
          Esqueci a senha
        </Link>
        <Link to="/registro" className={linkStyle}>
          Criar conta
        </Link>
      </nav>
    </>
  )
}
