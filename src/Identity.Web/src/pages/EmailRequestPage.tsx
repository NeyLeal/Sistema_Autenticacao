import { useRef, useState, type SyntheticEvent } from 'react'
import { Link } from 'react-router'
import type { AcceptedResponse, EmailRequest } from '../api/contract'
import type { ApiResult } from '../api/http'
import { EmailField } from '../components/EmailField'
import { FormError, Notice } from '../components/Messages'
import { PageHeading } from '../components/PageHeading'
import { linkStyle } from '../components/styles'
import { SubmitButton } from '../components/SubmitButton'
import { looksLikeEmail } from '../feedback/email'
import { invalidEmailMessage } from '../feedback/feedback'
import { useFocusOnError } from '../hooks/useFocusOnError'
import { useSubmission } from '../hooks/useSubmission'

interface EmailRequestPageProps {
  title: string
  introduction: string
  submitLabel: string
  send: (request: EmailRequest) => Promise<ApiResult<AcceptedResponse>>
}

export function EmailRequestPage({ title, introduction, submitLabel, send }: EmailRequestPageProps) {
  const [email, setEmail] = useState('')
  const [acceptedMessage, setAcceptedMessage] = useState<string | null>(null)
  const emailRef = useRef<HTMLInputElement>(null)
  const formErrorRef = useRef<HTMLDivElement>(null)
  const { pending, remainingSeconds, feedback, reject, submit } = useSubmission()

  useFocusOnError(feedback, { email: emailRef, form: formErrorRef })

  function handleSubmit(event: SyntheticEvent) {
    event.preventDefault()
    const address = email.trim()

    if (!looksLikeEmail(address)) {
      reject({ emailError: invalidEmailMessage })
      return
    }

    void submit(() => send({ email: address }), {
      onSuccess: ({ mensagem }) => {
        setEmail('')
        setAcceptedMessage(mensagem)
      },
    })
  }

  return (
    <>
      <PageHeading title={title}>{introduction}</PageHeading>
      {acceptedMessage === null ? (
        <>
          <FormError ref={formErrorRef} message={feedback.formError} />
          <form method="post" noValidate onSubmit={handleSubmit} className="space-y-4">
            <EmailField
              ref={emailRef}
              value={email}
              onChange={setEmail}
              autoComplete="email"
              error={feedback.emailError}
              attempt={feedback}
            />
            <SubmitButton label={submitLabel} pending={pending} remainingSeconds={remainingSeconds} />
          </form>
        </>
      ) : (
        <Notice>{acceptedMessage}</Notice>
      )}
      <p className="mt-6">
        <Link to="/entrar" className={linkStyle}>
          Voltar para entrar
        </Link>
      </p>
    </>
  )
}
