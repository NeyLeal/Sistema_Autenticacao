import { useEffect, useRef, useState } from 'react'
import type { ApiFailure, ApiResult } from '../api/http'
import { describeFailure, noFeedback, type Feedback } from '../feedback/feedback'
import { useCooldown } from './useCooldown'

interface Handlers<T> {
  onSuccess: (data: T) => void
  onFailure?: (failure: ApiFailure, feedback: Feedback) => void
}

export function useSubmission() {
  const [pending, setPending] = useState(false)
  const [feedback, setFeedback] = useState<Feedback>(noFeedback)
  const { remainingSeconds, start } = useCooldown()
  const inFlight = useRef(false)
  const mounted = useRef(true)

  useEffect(() => {
    mounted.current = true

    return () => {
      mounted.current = false
    }
  }, [])

  const waitIsOver = feedback.waitSeconds !== null && remainingSeconds === 0

  async function submit<T>(action: () => Promise<ApiResult<T>>, { onSuccess, onFailure }: Handlers<T>) {
    if (inFlight.current || remainingSeconds > 0) {
      return
    }

    inFlight.current = true
    setPending(true)
    setFeedback(noFeedback)

    const result = await action()
    inFlight.current = false

    if (!mounted.current) {
      return
    }

    setPending(false)

    if (result.ok) {
      onSuccess(result.data)
      return
    }

    const description = describeFailure(result)
    setFeedback(description)

    if (description.waitSeconds !== null) {
      start(description.waitSeconds)
    }

    onFailure?.(result, description)
  }

  function reject(rejection: Partial<Feedback>) {
    if (!inFlight.current && remainingSeconds === 0) {
      setFeedback({ ...noFeedback, ...rejection })
    }
  }

  return { pending, remainingSeconds, feedback: waitIsOver ? noFeedback : feedback, reject, submit }
}
