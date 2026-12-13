import { Outlet } from 'react-router'
import { applicationName } from './applicationName'

export function Layout() {
  return (
    <div className="flex min-h-dvh flex-col items-center justify-center gap-6 px-4 py-8">
      <header className="flex items-center gap-3">
        <img src="/favicon.svg" alt="" width="32" height="32" />
        <p className="text-lg font-semibold">{applicationName}</p>
      </header>
      <main className="w-full max-w-md rounded-2xl border border-slate-200 bg-white p-5 shadow-sm sm:p-8 dark:border-slate-800 dark:bg-slate-900">
        <Outlet />
      </main>
    </div>
  )
}
