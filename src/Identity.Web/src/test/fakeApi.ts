import { vi } from 'vitest'

export interface Reply {
  status: number
  body?: unknown
  headers?: Record<string, string>
}

export interface Sent {
  method: string
  path: string
  init: RequestInit
}

export function problem(status: number, codes: string[], headers: Record<string, string> = {}): Reply {
  return { status, body: { title: 'titulo', detail: 'detalhe', traceId: 'rastro', codigos: codes }, headers }
}

export const antiforgery: Reply = { status: 200, body: { token: 'anti-forgery-value' } }
export const noContent: Reply = { status: 204 }

function toResponse({ status, body, headers }: Reply): Response {
  const content = body === undefined ? null : JSON.stringify(body)

  return new Response(content, { status, ...(headers === undefined ? {} : { headers }) })
}

export function fakeApi(...replies: (Reply | Error | Promise<Reply>)[]) {
  const sent: Sent[] = []
  const queue = [...replies]

  vi.stubGlobal('fetch', async (path: string, init: RequestInit) => {
    sent.push({ method: init.method ?? 'GET', path, init })
    const next = queue.shift()

    if (next === undefined) {
      throw new Error(`Unexpected call to ${path}`)
    }

    if (next instanceof Error) {
      throw next
    }

    return toResponse(await next)
  })

  return { sent, calls: () => sent.map(({ method, path }) => `${method} ${path}`) }
}

export function deferredReply() {
  let resolve: (reply: Reply) => void = () => undefined
  const reply = new Promise<Reply>((done) => {
    resolve = done
  })

  return { reply, resolve }
}
