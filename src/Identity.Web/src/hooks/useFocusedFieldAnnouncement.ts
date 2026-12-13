import { useEffect, useRef } from 'react'

export const announcementDelayMilliseconds = 100

export function useFocusedFieldAnnouncement(fieldId: string, message: string, attempt: object) {
  const region = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const element = region.current

    if (element === null) {
      return
    }

    element.textContent = ''

    if (message === '' || document.activeElement?.id !== fieldId) {
      return
    }

    const timer = window.setTimeout(() => {
      element.textContent = message
    }, announcementDelayMilliseconds)

    return () => {
      window.clearTimeout(timer)
    }
  }, [attempt, fieldId, message])

  return region
}
