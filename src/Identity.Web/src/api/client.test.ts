import { describe, expect, it } from 'vitest'
import { antiforgery, fakeApi, noContent, problem } from '../test/fakeApi'
import { confirmAccount, requestRecovery, requestRegistration, resetPassword } from './accounts'
import { fetchSession, signIn, signOut } from './session'

const credentials = { email: 'pessoa@exemplo.test', senha: 'x' }

describe('api client', () => {
  it('sends account requests as same-origin JSON without the antiforgery header', async () => {
    const accepted = { status: 202, body: { mensagem: 'Recebido.' } }
    const api = fakeApi(accepted, accepted, noContent, noContent)

    await requestRegistration({ email: credentials.email })
    await requestRecovery({ email: credentials.email })
    await confirmAccount({ token: 't', senha: 'x' })
    await resetPassword({ token: 't', senha: 'x' })

    expect(api.calls()).toEqual([
      'POST /api/v1/contas/registro',
      'POST /api/v1/contas/recuperacao',
      'POST /api/v1/contas/confirmacao',
      'POST /api/v1/contas/redefinicao',
    ])
    for (const { init } of api.sent) {
      expect(init.credentials).toBe('same-origin')
      expect(init.mode).toBeUndefined()
      expect(init.headers).toEqual({ 'Content-Type': 'application/json' })
    }
  })

  it('asks for a fresh antiforgery value right before signing in and out', async () => {
    const api = fakeApi(antiforgery, noContent, antiforgery, noContent)

    await signIn(credentials)
    await signOut()

    expect(api.calls()).toEqual([
      'GET /api/v1/sessao/antiforgery',
      'POST /api/v1/sessao',
      'GET /api/v1/sessao/antiforgery',
      'DELETE /api/v1/sessao',
    ])
    expect(api.sent.map(({ init }) => init.headers)).toEqual([
      {},
      { 'Content-Type': 'application/json', 'X-CSRF-TOKEN': 'anti-forgery-value' },
      {},
      { 'Content-Type': 'application/json', 'X-CSRF-TOKEN': 'anti-forgery-value' },
    ])
  })

  it('retries a refused antiforgery value only once', async () => {
    const refused = problem(400, ['antifalsificacao_invalida'])
    const api = fakeApi(antiforgery, refused, antiforgery, refused)

    const result = await signIn(credentials)

    expect(result.ok).toBe(false)
    expect(api.sent).toHaveLength(4)
  })

  it('does not send the credentials when the antiforgery request is limited', async () => {
    const api = fakeApi(problem(429, ['muitos_pedidos'], { 'Retry-After': '60' }))

    const result = await signIn(credentials)

    expect(result).toMatchObject({ ok: false, status: 429, retryAfterSeconds: 60 })
    expect(api.calls()).toEqual(['GET /api/v1/sessao/antiforgery'])
  })

  it('reports a network failure without a status', async () => {
    fakeApi(new TypeError('offline'))

    expect(await fetchSession()).toEqual({ ok: false, status: 0, codes: [], retryAfterSeconds: null })
  })

  it('refuses a success response with an unexpected body', async () => {
    fakeApi({ status: 200, body: { email: 1 } })

    expect(await fetchSession()).toMatchObject({ ok: false, status: 200 })
  })
})
