import { parseRetryAfter } from './retryAfter'

export interface ApiFailure {
  ok: false
  status: number
  codes: readonly string[]
  retryAfterSeconds: number | null
}

export type ApiResult<T> = { ok: true; data: T } | ApiFailure

export type ApiPath =
  | '/api/v1/contas/registro'
  | '/api/v1/contas/confirmacao'
  | '/api/v1/contas/recuperacao'
  | '/api/v1/contas/redefinicao'
  | '/api/v1/sessao'
  | '/api/v1/sessao/antiforgery'

export type Reader<T> = (body: unknown) => { data: T } | null

interface ApiCall<T> {
  method: 'GET' | 'POST' | 'DELETE'
  path: ApiPath
  expectedStatus: 200 | 202 | 204
  read: Reader<T>
  body?: object
  antiforgeryToken?: string
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null
}

export const readNothing: Reader<null> = () => ({ data: null })

function failure(status: number, codes: readonly string[] = [], retryAfterSeconds: number | null = null): ApiFailure {
  return { ok: false, status, codes, retryAfterSeconds }
}

async function readJson(response: Response): Promise<unknown> {
  try {
    return (await response.json()) as unknown
  } catch {
    return null
  }
}

function problemCodes(body: unknown): string[] {
  if (!isRecord(body) || !Array.isArray(body.codigos)) {
    return []
  }

  return body.codigos.filter((code): code is string => typeof code === 'string')
}

function requestFor<T>({ method, body, antiforgeryToken }: ApiCall<T>): RequestInit {
  const headers: Record<string, string> = {}

  if (method !== 'GET') {
    headers['Content-Type'] = 'application/json'
  }

  if (antiforgeryToken !== undefined) {
    headers['X-CSRF-TOKEN'] = antiforgeryToken
  }

  return {
    method,
    headers,
    credentials: 'same-origin',
    cache: 'no-store',
    redirect: 'error',
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  }
}

export async function callApi<T>(call: ApiCall<T>): Promise<ApiResult<T>> {
  let response: Response

  try {
    response = await fetch(call.path, requestFor(call))
  } catch {
    return failure(0)
  }

  if (response.status !== call.expectedStatus) {
    return failure(
      response.status,
      problemCodes(await readJson(response)),
      parseRetryAfter(response.headers.get('Retry-After')),
    )
  }

  const result = call.read(response.status === 204 ? null : await readJson(response))

  return result === null ? failure(response.status) : { ok: true, data: result.data }
}
