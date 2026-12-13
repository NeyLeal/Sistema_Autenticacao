export const focusRing =
  'focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-indigo-600 dark:focus-visible:outline-indigo-300'

export const inputStyle = `block min-h-11 w-full min-w-0 rounded-lg border border-slate-500 bg-white px-3 py-2 text-base text-slate-900 aria-invalid:border-red-700 dark:bg-slate-950 dark:text-slate-100 dark:aria-invalid:border-red-400 ${focusRing}`

export const primaryButtonStyle = `flex min-h-11 w-full items-center justify-center gap-2 rounded-lg bg-indigo-600 px-4 py-2 font-semibold text-white hover:bg-indigo-700 aria-disabled:cursor-not-allowed aria-disabled:bg-slate-600 ${focusRing}`

export const linkStyle = `inline-flex min-h-6 items-center rounded-sm font-medium text-indigo-700 underline underline-offset-4 dark:text-indigo-300 ${focusRing}`

export const errorTextStyle = 'text-sm font-medium text-red-700 dark:text-red-300'
