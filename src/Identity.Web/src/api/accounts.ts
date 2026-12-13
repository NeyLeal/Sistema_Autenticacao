import type { AcceptedResponse, EmailRequest, TokenPasswordRequest } from './contract'
import { callApi, isRecord, readNothing, type ApiPath, type ApiResult, type Reader } from './http'

const readAccepted: Reader<AcceptedResponse> = (body) =>
  isRecord(body) && typeof body.mensagem === 'string' ? { data: { mensagem: body.mensagem } } : null

function requestByEmail(path: ApiPath, body: EmailRequest): Promise<ApiResult<AcceptedResponse>> {
  return callApi({ method: 'POST', path, body, expectedStatus: 202, read: readAccepted })
}

function definePassword(path: ApiPath, body: TokenPasswordRequest): Promise<ApiResult<null>> {
  return callApi({ method: 'POST', path, body, expectedStatus: 204, read: readNothing })
}

export function requestRegistration(body: EmailRequest) {
  return requestByEmail('/api/v1/contas/registro', body)
}

export function requestRecovery(body: EmailRequest) {
  return requestByEmail('/api/v1/contas/recuperacao', body)
}

export function confirmAccount(body: TokenPasswordRequest) {
  return definePassword('/api/v1/contas/confirmacao', body)
}

export function resetPassword(body: TokenPasswordRequest) {
  return definePassword('/api/v1/contas/redefinicao', body)
}
