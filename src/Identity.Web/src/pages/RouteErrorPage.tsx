import { linkStyle } from '../components/styles'
import { genericMessage } from '../feedback/feedback'

export function RouteErrorPage() {
  return (
    <main className="flex min-h-dvh flex-col items-center justify-center gap-4 p-4 text-center">
      <h1 className="text-2xl font-bold">Não foi possível abrir a página</h1>
      <p role="alert">{genericMessage}</p>
      <a href="/" className={linkStyle}>
        Recarregar o portal
      </a>
    </main>
  )
}
