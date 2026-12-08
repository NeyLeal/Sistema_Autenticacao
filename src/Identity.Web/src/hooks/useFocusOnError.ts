import { useEffect, type RefObject } from 'react'
import type { Feedback } from '../feedback/feedback'

interface ErrorTargets {
  email?: RefObject<HTMLElement | null>
  password?: RefObject<HTMLElement | null>
  form: RefObject<HTMLElement | null>
}

export function useFocusOnError(feedback: Feedback, { email, password, form }: ErrorTargets) {
  useEffect(() => {
    if (feedback.emailError !== null) {
      email?.current?.focus()
    } else if (feedback.passwordErrors.length > 0) {
      password?.current?.focus()
    } else if (feedback.formError !== null) {
      form.current?.focus()
    }
  }, [feedback, email, password, form])
}
