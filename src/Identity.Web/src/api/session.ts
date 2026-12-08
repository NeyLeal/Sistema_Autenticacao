import type { AntiforgeryResponse, SessionResponse, SignInRequest } from './contract'
import { callApi, isRecord, readNothing, type ApiResult, type Reader } from './http'

const readSession: Reader<SessionResponse> = (body) =>
  isRecord(body) && typeof body.email === 'string' && typeof body.administrador === 'boolean'
    ? { data: { email: body.email, administrador: body.administrador } }
    : null

const readAntiforgery: Reader<AntiforgeryResponse> = (body) =>
  isRecord(body) && typeof body.token === 'string' ? { data: { token: body.token } } : null

async function withAntiforgery(action: (token: string) => Promise<ApiResult<null>>): Promise<ApiResult<null>> {
  const attempt = async (): Promise<ApiResult<null>> => {
    const issued = await callApi({
      method: 'GET',
      path: '/api/v1/sessao/antiforgery',
      expectedStatus: 200,
      read: readAntiforgery,
    })

    return issued.ok ? action(issued.data.token) : issued
  }

  const first = await attempt()

  return !first.ok && first.codes.includes('antifalsificacao_invalida') ? attempt() : first
}

export function fetchSession(): Promise<ApiResult<SessionResponse>> {
  return callApi({ method: 'GET', path: '/api/v1/sessao', expectedStatus: 200, read: readSession })
}

export function signIn(body: SignInRequest): Promise<ApiResult<null>> {
  return withAntiforgery((antiforgeryToken) =>
    callApi({ method: 'POST', path: '/api/v1/sessao', body, antiforgeryToken, expectedStatus: 204, read: readNothing }),
  )
}

export function signOut(): Promise<ApiResult<null>> {
  return withAntiforgery((antiforgeryToken) =>
    callApi({ method: 'DELETE', path: '/api/v1/sessao', antiforgeryToken, expectedStatus: 204, read: readNothing }),
  )
}
