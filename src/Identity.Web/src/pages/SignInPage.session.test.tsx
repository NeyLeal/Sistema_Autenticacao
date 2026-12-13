import { act, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { loadPage } from '../navigation/loadPage'
import { antiforgery, deferredReply, fakeApi, problem, type Reply } from '../test/fakeApi'
import { announcements } from '../test/fieldError'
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

const email = 'vitima@exemplo.test'
const secret = 'Valor!Secreto1'
const account: Reply = { status: 200, body: { email, administrador: true } }
const noSession: Reply = { status: 401 }
const signedOutNotice = 'Você saiu da sua conta.'
const resetNotice = 'Senha redefinida. Entre com a senha nova.'

const emailField = () => screen.getByLabelText<HTMLInputElement>('E-mail')
const passwordField = () => screen.getByLabelText<HTMLInputElement>('Senha')
const enterButton = () => screen.getByRole('button', { name: /Entrar|Enviando/ })

async function settle(pending: ReturnType<typeof deferredReply>, reply: Reply) {
  await act(async () => {
    pending.resolve(reply)
    await new Promise((done) => setTimeout(done, 0))
  })
}

describe('sign in page with an existing session', () => {
  it.each([
    ['/entrar', null],
    ['/entrar?next=https://exemplo.test', null],
    ['/entrar?returnUrl=//exemplo.test', null],
    ['/entrar#next=/x', null],
    ['/entrar', { next: 'https://exemplo.test' }],
  ])('goes only to the home page from %s with state %j', async (entry, state) => {
    const home = deferredReply()
    const api = fakeApi(account, home.reply)
    const { router } = renderPortal(entry, { state })

    await waitFor(() => {
      expect(router.state.location.pathname).toBe('/')
    })

    expect(router.state.historyAction).toBe('REPLACE')
    expect(router.state.location).toMatchObject({ search: '', hash: '', state: null })
    expect(screen.queryByText(email)).toBeNull()
    expect(document.title).not.toContain(email)
    expect(window.localStorage).toHaveLength(0)
    expect(window.sessionStorage).toHaveLength(0)
    expect(api.calls()).toEqual(['GET /api/v1/sessao', 'GET /api/v1/sessao'])
  })

  it.each([
    ['no session', noSession],
    ['a server error', problem(500, [])],
    ['a network error', new TypeError('offline')],
    ['an unexpected body', { status: 200, body: { email: 1 } }],
  ])('keeps a quiet and usable form after %s', async (_description, reply) => {
    const api = fakeApi(reply)
    const { user, router } = renderPortal('/entrar')

    await user.type(emailField(), email)
    window.dispatchEvent(new Event('focus'))
    window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }))
    document.dispatchEvent(new Event('visibilitychange'))

    expect(emailField().value).toBe(email)
    expect(router.state.location.pathname).toBe('/entrar')
    expect(screen.queryByRole('alert')).toBeNull()
    expect(api.calls()).toEqual(['GET /api/v1/sessao'])
  })

  it('shows the form at once and keeps what was typed when the late answer is no session', async () => {
    const check = deferredReply()
    fakeApi(check.reply)
    const { user } = renderPortal('/entrar')

    await user.type(emailField(), email)
    await user.type(passwordField(), secret)
    await settle(check, noSession)

    expect(emailField().value).toBe(email)
    expect(passwordField().value).toBe(secret)
  })

  it('ignores a late session answer after the form was sent', async () => {
    const check = deferredReply()
    const signingIn = deferredReply()
    const api = fakeApi(check.reply, signingIn.reply)
    const { user, router } = renderPortal('/entrar')

    await user.type(emailField(), email)
    await user.type(passwordField(), secret)
    await user.click(enterButton())
    await settle(check, account)

    expect(router.state.location.pathname).toBe('/entrar')
    expect(passwordField().value).toBe(secret)
    expect(api.sent).toHaveLength(2)
    await settle(signingIn, problem(500, []))
  })

  it('does nothing with a late session answer after leaving the page', async () => {
    const check = deferredReply()
    const api = fakeApi(check.reply)
    const { user, router } = renderPortal('/entrar')

    await user.click(screen.getByRole('link', { name: 'Criar conta' }))
    await settle(check, account)

    expect(router.state.location.pathname).toBe('/registro')
    expect(api.sent).toHaveLength(1)
  })

  it('stops after one round trip when the server contradicts itself', async () => {
    const api = fakeApi(account, noSession)
    const { router } = renderPortal('/entrar')

    await waitFor(() => {
      expect(api.sent).toHaveLength(2)
      expect(router.state.location.pathname).toBe('/entrar')
      expect(router.state.location.state).toBeNull()
    })
    await act(() => new Promise((done) => setTimeout(done, 20)))

    expect(api.calls()).toEqual(['GET /api/v1/sessao', 'GET /api/v1/sessao'])
    expect(emailField()).toBeTruthy()
  })

  it.each([[{ notice: 'signedOut' }], [{ sessionEnded: true }]])('does not ask for the session arriving with %j', (state) => {
    const api = fakeApi()

    renderPortal('/entrar', { state })

    expect(api.sent).toHaveLength(0)
  })

  it('asks once in strict mode and still goes to the home page', async () => {
    const api = fakeApi(account, account, account)
    const { router } = renderPortal('/entrar', { strict: true })

    await waitFor(() => {
      expect(router.state.location.pathname).toBe('/')
    })

    await waitFor(() => {
      expect(screen.getByText(email)).toBeTruthy()
    })

    expect(api.calls()).toEqual(['GET /api/v1/sessao', 'GET /api/v1/sessao', 'GET /api/v1/sessao'])
  })
})

describe('sign in page reached from the authorizer', () => {
  beforeEach(() => {
    vi.mocked(loadPage).mockClear()
  })

  it.each([false, true])('loads the authorization request for a signed in person, strict mode %s', async (strict) => {
    fakeApi(account)
    renderPortal(authorizationEntry, { strict })

    await waitFor(() => {
      expect(loadPage).toHaveBeenCalledExactlyOnceWith(`${window.location.origin}${authorizationPath}`)
    })
  })

  it('loads a return value with a legitimate replacement character for a signed in person', async () => {
    fakeApi(account)
    renderPortal(replacementEntry)

    await waitFor(() => {
      expect(loadPage).toHaveBeenCalledExactlyOnceWith(`${window.location.origin}${replacementPath}`)
    })
  })

  it.each([
    ['a malformed return value', malformedAuthorizationEntry],
    ['invalid UTF-8 in the return value', invalidBytesEntry],
  ])('goes to the home page for a signed in person with %s', async (_description, entry) => {
    fakeApi(account, account)
    const { router } = renderPortal(entry)

    await waitFor(() => {
      expect(router.state.location.pathname).toBe('/')
    })
    expect(loadPage).not.toHaveBeenCalled()
  })

  it('stays when there is no session', async () => {
    const check = deferredReply()
    fakeApi(check.reply)
    renderPortal(authorizationEntry)

    await settle(check, noSession)

    expect(loadPage).not.toHaveBeenCalled()
  })

  it('does not load the authorization request with a late session answer after leaving', async () => {
    const check = deferredReply()
    fakeApi(check.reply)
    const { user } = renderPortal(authorizationEntry)

    await user.click(screen.getByRole('link', { name: 'Criar conta' }))
    await settle(check, account)

    expect(loadPage).not.toHaveBeenCalled()
  })

  it('keeps the return value while the entry state is cleared', async () => {
    fakeApi()
    const { router } = renderPortal(authorizationEntry, { state: { notice: 'signedOut' } })
    const { search } = router.state.location

    await waitFor(() => {
      expect(router.state.location.state).toBeNull()
    })

    expect(router.state.location).toMatchObject({ pathname: '/entrar', search })
  })
})

describe('sign in notice', () => {
  it.each([false, true])('stays visible and focused while the entry is cleared, strict mode %s', async (strict) => {
    const check = deferredReply()
    fakeApi(check.reply)
    const { router } = renderPortal('/entrar', { state: { notice: 'passwordReset' }, strict })

    await waitFor(() => {
      expect(router.state.location.state).toBeNull()
    })

    expect(router.state.historyAction).toBe('REPLACE')
    expect(screen.getByRole('status').textContent).toBe(resetNotice)
    expect(document.activeElement).toBe(screen.getByRole('status'))
  })

  it('does not come back when the cleared entry is opened again', async () => {
    fakeApi(noSession)
    const first = renderPortal('/entrar', { state: { notice: 'signedOut' } })
    await waitFor(() => {
      expect(first.router.state.location.state).toBeNull()
    })
    const cleared: unknown = first.router.state.location.state
    first.unmount()

    renderPortal('/entrar', { state: cleared })

    expect(screen.queryByText(signedOutNotice)).toBeNull()
  })

  it.each([
    ['a local error', ''],
    ['a server error', email],
  ])('goes away when the form is sent with %s', async (_description, address) => {
    fakeApi(antiforgery, problem(401, ['credenciais_invalidas']))
    const { user } = renderPortal('/entrar', { state: { notice: 'signedOut' } })

    if (address !== '') {
      await user.type(emailField(), address)
      await user.type(passwordField(), secret)
    }
    await user.click(enterButton())

    expect(screen.queryByText(signedOutNotice)).toBeNull()
  })

  it.each([
    [{ notice: '<img src=x onerror=alert(1)>' }, 0],
    [{ notice: 'signedOut', extra: 'x' }, 1],
  ])('accepts only known notices from %j and clears the state', async (state, shown) => {
    fakeApi(noSession)
    const { router, container } = renderPortal('/entrar', { state })

    await waitFor(() => {
      expect(router.state.location.state).toBeNull()
    })

    expect(screen.queryAllByRole('status')).toHaveLength(shown)
    expect(container.textContent).not.toContain('onerror')
    expect(container.querySelector('img[src="x"]')).toBeNull()
  })
})

describe('sign in field errors', () => {
  it.each([
    ['E-mail', '', 'Informe um e-mail válido.'],
    ['Senha', email, 'Informe a senha.'],
  ])('announces the %s error once when Enter is pressed in the field', async (label, address, message) => {
    fakeApi(noSession)
    const { user } = renderPortal('/entrar')

    if (address !== '') {
      await user.type(emailField(), address)
    }
    await user.type(screen.getByLabelText(label), '{Enter}')

    await waitFor(() => {
      expect(announcements()).toEqual([message])
    })
    expect(document.activeElement).toBe(screen.getByLabelText(label))
    expect(screen.queryByRole('alert')).toBeNull()
  })
})
