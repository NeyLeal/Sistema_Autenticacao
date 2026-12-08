import { useEffect, useRef, type ReactNode } from 'react'
import { applicationName } from './applicationName'

export function PageHeading({ title, children }: { title: string; children?: ReactNode }) {
  const heading = useRef<HTMLHeadingElement>(null)

  useEffect(() => {
    document.title = `${title} · ${applicationName}`
    heading.current?.focus()
  }, [title])

  return (
    <div className="mb-6 space-y-2">
      <h1 ref={heading} tabIndex={-1} className="text-2xl font-bold tracking-tight outline-none">
        {title}
      </h1>
      {children !== undefined && <p className="text-slate-700 dark:text-slate-300">{children}</p>}
    </div>
  )
}
