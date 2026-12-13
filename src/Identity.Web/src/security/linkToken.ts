const linkTokenShape = /^#token=([A-Za-z0-9_-]{43})$/
const tokenRoutes = ['/confirmar-email', '/redefinir-senha']

interface CapturedToken {
  path: string
  token: string
}

let captured: CapturedToken | null = null
let captureCount = 0
const listeners = new Set<() => void>()

function normalizePath(path: string): string {
  return path.toLowerCase().replace(/\/+$/, '')
}

export function parseLinkToken(fragment: string): string | null {
  return linkTokenShape.exec(fragment)?.[1] ?? null
}

export function captureLinkToken(target: Window): void {
  const { hash, pathname, search } = target.location

  if (!hash.toLowerCase().includes('token')) {
    return
  }

  target.history.replaceState(target.history.state, '', `${pathname}${search}`)

  const path = normalizePath(pathname)
  const token = parseLinkToken(hash)
  captured = token !== null && tokenRoutes.includes(path) ? { path, token } : null
  captureCount += 1
  listeners.forEach((listener) => {
    listener()
  })
}

export function installLinkTokenCapture(target: Window): () => void {
  const capture = () => {
    captureLinkToken(target)
  }

  capture()
  target.addEventListener('popstate', capture)
  target.addEventListener('hashchange', capture)

  return () => {
    target.removeEventListener('popstate', capture)
    target.removeEventListener('hashchange', capture)
  }
}

export function peekLinkToken(path: string): string | null {
  return captured?.path === normalizePath(path) ? captured.token : null
}

export function discardLinkToken(): void {
  captured = null
}

export function subscribeToLinkTokens(listener: () => void): () => void {
  listeners.add(listener)

  return () => {
    listeners.delete(listener)
  }
}

export function linkTokenCaptureCount(): number {
  return captureCount
}
