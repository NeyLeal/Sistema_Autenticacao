import type { ProblemCode } from '../api/contract'
import type { ApiFailure } from '../api/http'

export interface Feedback {
  emailError: string | null
  passwordErrors: readonly string[]
  formError: string | null
  waitSeconds: number | null
}

type Field = 'email' | 'password' | 'form'

export const genericMessage = 'Algo deu errado. Tente de novo em instantes.'
export const invalidLinkMessage = 'Link inválido ou vencido. Peça um novo.'
export const invalidEmailMessage = 'Informe um e-mail válido.'
export const missingPasswordMessage = 'Informe a senha.'

const sendFailureMessage = 'Não foi possível enviar. Tente de novo.'
const defaultLimitWaitSeconds = 60
const defaultBusyWaitSeconds = 5

export const problemMessages: Record<ProblemCode, { field: Field; text: string }> = {
  credenciais_invalidas: {
    field: 'form',
    text: 'E-mail ou senha incorretos. Após várias tentativas, aguarde alguns minutos ou redefina a senha.',
  },
  antifalsificacao_invalida: { field: 'form', text: sendFailureMessage },
  email_invalido: { field: 'email', text: invalidEmailMessage },
  link_invalido_ou_vencido: { field: 'form', text: invalidLinkMessage },
  senha_obrigatoria: { field: 'password', text: missingPasswordMessage },
  senha_mal_formada: { field: 'password', text: 'A senha tem caracteres inválidos.' },
  senha_curta: { field: 'password', text: 'Use ao menos 8 caracteres.' },
  senha_longa: { field: 'password', text: 'Use no máximo 128 caracteres.' },
  senha_sem_maiuscula: { field: 'password', text: 'Inclua uma letra maiúscula.' },
  senha_sem_minuscula: { field: 'password', text: 'Inclua uma letra minúscula.' },
  senha_sem_caractere_especial: { field: 'password', text: 'Inclua um caractere especial.' },
  senha_comum: { field: 'password', text: 'Essa senha é muito comum. Escolha outra.' },
  senha_recusada: { field: 'password', text: 'Escolha outra senha.' },
  corpo_invalido: { field: 'form', text: sendFailureMessage },
  muitos_pedidos: { field: 'form', text: 'Muitas tentativas. Aguarde um minuto.' },
  servico_ocupado: { field: 'form', text: 'Serviço ocupado. Tente em instantes.' },
}

export const noFeedback: Feedback = { emailError: null, passwordErrors: [], formError: null, waitSeconds: null }

function isProblemCode(code: string): code is ProblemCode {
  return Object.hasOwn(problemMessages, code)
}

export function formatWait(seconds: number): string {
  if (seconds % 60 === 0) {
    const minutes = seconds / 60

    return minutes === 1 ? '1 minuto' : `${minutes} minutos`
  }

  return seconds === 1 ? '1 segundo' : `${seconds} segundos`
}

function waitFeedback(seconds: number, reason: string): Feedback {
  return { ...noFeedback, formError: `${reason} Aguarde ${formatWait(seconds)}.`, waitSeconds: seconds }
}

export function describeFailure({ status, codes, retryAfterSeconds }: ApiFailure): Feedback {
  if (status === 429) {
    return waitFeedback(retryAfterSeconds ?? defaultLimitWaitSeconds, 'Muitas tentativas.')
  }

  if (status === 503) {
    return waitFeedback(retryAfterSeconds ?? defaultBusyWaitSeconds, 'Serviço ocupado.')
  }

  const known = status >= 400 && status < 500 ? codes.filter(isProblemCode).map((code) => problemMessages[code]) : []

  if (known.length === 0) {
    return { ...noFeedback, formError: genericMessage }
  }

  const textsFor = (field: Field) => known.filter((problem) => problem.field === field).map((problem) => problem.text)

  return {
    emailError: textsFor('email')[0] ?? null,
    passwordErrors: textsFor('password'),
    formError: textsFor('form')[0] ?? null,
    waitSeconds: null,
  }
}
