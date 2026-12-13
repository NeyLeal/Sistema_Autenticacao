import { useEffect, useRef, type ReactNode, type Ref } from 'react'

export function FormError({ ref, message }: { ref?: Ref<HTMLDivElement>; message: string | null }) {
  if (message === null) {
    return null
  }

  return (
    <div
      ref={ref}
      role="alert"
      tabIndex={-1}
      className="mb-4 rounded-lg border border-red-700 bg-red-50 p-3 text-sm font-medium break-words text-red-800 dark:border-red-400 dark:bg-red-950 dark:text-red-100"
    >
      {message}
    </div>
  )
}

export function Notice({ children }: { children: ReactNode }) {
  const notice = useRef<HTMLDivElement>(null)

  useEffect(() => {
    notice.current?.focus()
  }, [])

  return (
    <div
      ref={notice}
      role="status"
      tabIndex={-1}
      className="mb-4 rounded-lg border border-emerald-700 bg-emerald-50 p-3 text-sm font-medium break-words text-emerald-900 dark:border-emerald-400 dark:bg-emerald-950 dark:text-emerald-100"
    >
      {children}
    </div>
  )
}
