import { useCallback, useEffect, useState } from 'react'

const tickMilliseconds = 1000

export function useCooldown() {
  const [deadline, setDeadline] = useState<number | null>(null)
  const [remainingSeconds, setRemainingSeconds] = useState(0)

  const start = useCallback((seconds: number) => {
    setDeadline(Date.now() + seconds * tickMilliseconds)
    setRemainingSeconds(seconds)
  }, [])

  useEffect(() => {
    if (deadline === null) {
      return
    }

    const timer = window.setInterval(() => {
      const remaining = Math.max(0, Math.ceil((deadline - Date.now()) / tickMilliseconds))
      setRemainingSeconds(remaining)

      if (remaining === 0) {
        setDeadline(null)
      }
    }, tickMilliseconds)

    return () => {
      window.clearInterval(timer)
    }
  }, [deadline])

  return { remainingSeconds, start }
}
