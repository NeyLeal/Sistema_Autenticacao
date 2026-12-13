import type { Ref } from 'react'

export function FieldAnnouncement({ ref }: { ref: Ref<HTMLDivElement> }) {
  return <div ref={ref} aria-live="assertive" aria-atomic="true" className="sr-only" />
}
