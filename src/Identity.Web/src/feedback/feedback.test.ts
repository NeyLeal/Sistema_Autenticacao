import { describe, expect, it } from 'vitest'
import type { ApiFailure } from '../api/http'
import { describeFailure, formatWait, genericMessage, problemMessages } from './feedback'

function failureWith(status: number, codes: string[], retryAfterSeconds: number | null = null): ApiFailure {
  return { ok: false, status, codes, retryAfterSeconds }
}

describe('failure description', () => {
  const fieldCodes = Object.entries(problemMessages).filter(
    ([code]) => code !== 'muitos_pedidos' && code !== 'servico_ocupado',
  )

  it.each(fieldCodes)('has a message for %s', (code, { field, text }) => {
    const feedback = describeFailure(failureWith(400, [code]))
    const shown = { email: feedback.emailError, password: feedback.passwordErrors[0], form: feedback.formError }

    expect(shown[field]).toBe(text)
  })

  it('lists every refused password rule together', () => {
    const feedback = describeFailure(failureWith(400, ['senha_curta', 'senha_sem_maiuscula']))

    expect(feedback.passwordErrors).toEqual(['Use ao menos 8 caracteres.', 'Inclua uma letra maiúscula.'])
    expect(feedback.formError).toBeNull()
  })

  it.each([
    ['an unknown code', failureWith(400, ['outro_codigo'])],
    ['an inherited property name', failureWith(400, ['toString', '__proto__'])],
    ['markup as code', failureWith(400, ['<img src=x onerror=alert(1)>'])],
    ['a network failure', failureWith(0, [])],
    ['a server error carrying a known code', failureWith(500, ['credenciais_invalidas'])],
  ])('shows only the generic message for %s', (_description, failure) => {
    expect(describeFailure(failure)).toEqual({
      emailError: null,
      passwordErrors: [],
      formError: genericMessage,
      waitSeconds: null,
    })
  })

  it.each([
    [429, 60, 'Muitas tentativas. Aguarde 1 minuto.'],
    [503, 5, 'Serviço ocupado. Aguarde 5 segundos.'],
  ])('tells how long to wait after %i', (status, seconds, message) => {
    expect(describeFailure(failureWith(status, [], seconds))).toMatchObject({
      formError: message,
      waitSeconds: seconds,
    })
  })

  it('uses a default wait when the server gives none', () => {
    expect(describeFailure(failureWith(429, [])).waitSeconds).toBe(60)
    expect(describeFailure(failureWith(503, [])).waitSeconds).toBe(5)
  })

  it('formats singular and plural waits', () => {
    expect([formatWait(1), formatWait(45), formatWait(120)]).toEqual(['1 segundo', '45 segundos', '2 minutos'])
  })
})
