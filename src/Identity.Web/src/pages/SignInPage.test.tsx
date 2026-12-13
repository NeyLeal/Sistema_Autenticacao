import { act, fireEvent, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { loadPage } from '../navigation/loadPage'
import { antiforgery, deferredReply, fakeApi, noContent, problem } from '../test/fakeApi'
import { expectFieldError } from '../test/fieldError'
import { renderPortal } from '../test/renderPortal'
import {
  authorizationEntry,
  authorizationPath,
  invalidBytesEntry,
  malformedAuthorizationEntry,
  replacementEntry,
  replacementPath,
} from '../test/returnPaths'

vi.mock('../navigation/loadPage', () => ({ loadPage: vi.fn() }))

const email = 'pessoa@exemplo.test'
const secret = 'Valor!Secreto1'
const account = { status: 200, body: { email, administrador: false } }

function fillForm() {
  fireEvent.change(screen.getByLabelText('E-mail'), { target: { value: email } })
  fireEvent.change(screen.getByLabelText('Senha'), { target: { value: secret } })
}

const noSession = { status: 401 }
const submitButton = () => screen.getByRole('button', { name: /Entrar|Enviando|Aguarde/ })

describe('sign in page', () => {
  beforeEach(() => {
    vi.mocked(loadPage).mockClear()
  })

  it('signs in and shows the account', async () => {
    const api = fakeApi(noSession, antiforgery, noContent, account)
    const { user, router } = renderPortal('/entrar')

    await user.type(screen.getByLabelText('E-mail'), email)
    await user.type(screen.getByLabelText('Senha'), secret)
    await user.click(submitButton())

    expect(await screen.findByText(email)).toBeTruthy()
    expect(router.state.location.pathname).toBe('/')
    expect(api.calls()).toEqual(['GET /api/v1/sessao', 'GET /api/v1/sessao/antiforgery', 'POST /api/v1/sessao', 'GET /api/v1/sessao'])
    expect(JSON.stringify([Object.entries(window.localStorage), Object.entries(window.sessionStorage)])).not.toContain(secret)
    expect(document.title).not.toContain(email)
  })

  it.each(['/entrar?next=https://exemplo.invalid', '/entrar?returnUrl=//exemplo.invalid', '/entrar#/\\exemplo.invalid'])(
    'always goes to the home page after signing in from %s',
    async (entry) => {
      fakeApi(noSession, antiforgery, noContent, account)
      const { user, router } = renderPortal(entry)

      fillForm()
      await user.click(submitButton())

      expect(await screen.findByText(email)).toBeTruthy()
      expect(router.state.location.pathname).toBe('/')
    },
  )

  it('loads the authorization request with its query untouched after signing in', async () => {
    const api = fakeApi(noSession, antiforgery, noContent)
    const { user, container } = renderPortal(authorizationEntry)

    fillForm()
    await user.click(submitButton())

    await waitFor(() => {
      expect(loadPage).toHaveBeenCalledExactlyOnceWith(`${window.location.origin}${authorizationPath}`)
    })
    const bodies = JSON.stringify(api.sent.map(({ init }) => init.body))
    const stored = JSON.stringify([Object.entries(window.localStorage), Object.entries(window.sessionStorage)])
    expect(bodies + stored + document.title + container.textContent).not.toContain('marcador')
  })

  it('loads a return value with a legitimate replacement character after signing in', async () => {
    fakeApi(noSession, antiforgery, noContent)
    const { user } = renderPortal(replacementEntry)

    fillForm()
    await user.click(submitButton())

    await waitFor(() => {
      expect(loadPage).toHaveBeenCalledExactlyOnceWith(`${window.location.origin}${replacementPath}`)
    })
  })

  it.each([
    ['a malformed return value', malformedAuthorizationEntry],
    ['invalid UTF-8 in the return value', invalidBytesEntry],
  ])('goes to the home page after signing in with %s', async (_description, entry) => {
    fakeApi(noSession, antiforgery, noContent, account)
    const { user, router } = renderPortal(entry)

    fillForm()
    await user.click(submitButton())

    expect(await screen.findByText(email)).toBeTruthy()
    expect(router.state.location.pathname).toBe('/')
    expect(loadPage).not.toHaveBeenCalled()
  })

  it('keeps the return value and the form after a failed sign in', async () => {
    fakeApi(noSession, antiforgery, problem(401, ['credenciais_invalidas']), antiforgery, noContent)
    const { user, router } = renderPortal(authorizationEntry)
    const { search } = router.state.location

    fillForm()
    await user.click(submitButton())
    await screen.findByRole('alert')

    expect(router.state.location).toMatchObject({ pathname: '/entrar', search })
    expect(loadPage).not.toHaveBeenCalled()
    await user.click(submitButton())
    await waitFor(() => {
      expect(loadPage).toHaveBeenCalledOnce()
    })
  })

  it('does not load the authorization request when the sign in ends after leaving the page', async () => {
    const signingIn = deferredReply()
    fakeApi(noSession, antiforgery, signingIn.reply)
    const { user, router } = renderPortal(authorizationEntry)

    fillForm()
    await user.click(submitButton())
    await user.click(screen.getByRole('link', { name: 'Criar conta' }))
    await act(async () => {
      signingIn.resolve(noContent)
      await new Promise((done) => setTimeout(done, 0))
    })

    expect(router.state.location.pathname).toBe('/registro')
    expect(loadPage).not.toHaveBeenCalled()
  })

  it('shows the same message for refused credentials and keeps what was typed', async () => {
    fakeApi(noSession, antiforgery, problem(401, ['credenciais_invalidas']))
    const { user } = renderPortal('/entrar')

    fillForm()
    await user.click(submitButton())

    expect((await screen.findByRole('alert')).textContent).toContain('E-mail ou senha incorretos.')
    expect(screen.getByLabelText<HTMLInputElement>('E-mail').value).toBe(email)
  })

  it('ignores a second submission while the first one is running', async () => {
    const first = deferredReply()
    const api = fakeApi(noSession, first.reply)
    const { user } = renderPortal('/entrar')

    fillForm()
    await user.click(submitButton())
    await user.click(submitButton())

    expect(submitButton().textContent).toBe('Enviando…')
    expect(submitButton().getAttribute('aria-disabled')).toBe('true')
    expect(api.sent).toHaveLength(2)
    await act(async () => {
      first.resolve(problem(500, []))
      await first.reply
    })
  })

  it('waits for the time given by the server and never retries by itself', async () => {
    vi.useFakeTimers()
    const api = fakeApi(noSession, problem(429, ['muitos_pedidos'], { 'Retry-After': '60' }))
    renderPortal('/entrar')
    fillForm()

    await act(async () => {
      fireEvent.click(submitButton())
      await vi.advanceTimersByTimeAsync(0)
    })

    expect(screen.getByRole('alert').textContent).toBe('Muitas tentativas. Aguarde 1 minuto.')
    expect(submitButton().textContent).toBe('Aguarde 60 s')
    fireEvent.click(submitButton())

    await act(async () => {
      await vi.advanceTimersByTimeAsync(60_000)
    })

    expect(submitButton().textContent).toBe('Entrar')
    expect(screen.queryByRole('alert')).toBeNull()
    expect(api.sent).toHaveLength(2)
  })

  it('validates the fields before calling the server', async () => {
    const api = fakeApi(noSession)
    const { user } = renderPortal('/entrar')

    await user.click(submitButton())
    await expectFieldError('E-mail', 'Informe um e-mail válido.')

    await user.type(screen.getByLabelText('E-mail'), email)
    await user.click(submitButton())

    await expectFieldError('Senha', 'Informe a senha.')
    expect(api.calls()).toEqual(['GET /api/v1/sessao'])
  })

  it('posts through script only and hides the password again after submitting', async () => {
    fakeApi(noSession, antiforgery, problem(401, ['credenciais_invalidas']))
    const { user, container } = renderPortal('/entrar')
    fillForm()

    await user.click(screen.getByRole('button', { name: 'Mostrar senha' }))
    expect(screen.getByLabelText('Senha').getAttribute('type')).toBe('text')
    await user.click(submitButton())
    await screen.findByRole('alert')

    expect(screen.getByLabelText('Senha').getAttribute('type')).toBe('password')
    expect(container.querySelector('form')?.getAttribute('method')).toBe('post')
    expect(screen.getByLabelText('Senha').getAttribute('autocomplete')).toBe('current-password')
    expect(screen.getByLabelText('E-mail').getAttribute('autocomplete')).toBe('username')
  })

  it('never renders text sent by the server', async () => {
    const markup = '<img src=x onerror=alert(1)>'
    fakeApi(noSession, { status: 400, body: { title: markup, detail: markup, traceId: markup, codigos: [markup] } })
    const { user, container } = renderPortal('/entrar')

    fillForm()
    await user.click(submitButton())

    expect((await screen.findByRole('alert')).textContent).toBe('Algo deu errado. Tente de novo em instantes.')
    expect(container.textContent).not.toContain('onerror')
    expect(container.querySelector('img[src="x"]')).toBeNull()
  })
})
