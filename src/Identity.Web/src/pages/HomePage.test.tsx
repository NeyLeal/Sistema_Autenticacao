import { screen, waitFor } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { antiforgery, deferredReply, fakeApi, noContent, problem } from '../test/fakeApi'
import { renderPortal } from '../test/renderPortal'

const email = 'pessoa@exemplo.test'
const account = (administrador = false) => ({ status: 200, body: { email, administrador } })

describe('home page', () => {
  it('shows nothing about the account before the server answers', async () => {
    const pending = deferredReply()
    fakeApi(pending.reply)
    renderPortal('/')

    expect(screen.getByRole('status').textContent).toBe('Carregando…')
    expect(screen.queryByRole('button', { name: 'Sair' })).toBeNull()

    pending.resolve(account(true))
    expect(await screen.findByText('Administrador')).toBeTruthy()
  })

  it('sends a visitor without session to sign in, calling only once', async () => {
    const api = fakeApi({ status: 401 })
    const { router } = renderPortal('/')

    await waitFor(() => {
      expect(router.state.location.pathname).toBe('/entrar')
    })
    expect(api.calls()).toEqual(['GET /api/v1/sessao'])
  })

  it('offers to try again when the server is unavailable', async () => {
    const api = fakeApi(new TypeError('offline'), account())
    const { user } = renderPortal('/')

    await user.click(await screen.findByRole('button', { name: 'Tentar de novo' }))

    expect(await screen.findByText(email)).toBeTruthy()
    expect(api.sent).toHaveLength(2)
  })

  it.each(['at once', 'late'])('signs out answered %s and does not show the account again without a new answer', async (when) => {
    const signedOut = deferredReply()
    const api = fakeApi(account(), antiforgery, signedOut.reply, { status: 401 })
    const { user, router } = renderPortal('/')
    if (when === 'at once') {
      signedOut.resolve(noContent)
    }

    await user.click(await screen.findByRole('button', { name: 'Sair' }))
    signedOut.resolve(noContent)
    expect(await screen.findByText('Você saiu da sua conta.')).toBeTruthy()
    expect(api.sent).toHaveLength(3)

    await router.navigate('/')
    await waitFor(() => {
      expect(api.sent).toHaveLength(4)
    })
    expect(screen.queryByText(email)).toBeNull()
  })

  it('leaves the account when the session ended before signing out', async () => {
    fakeApi(account(), antiforgery, problem(401, []))
    const { user, router } = renderPortal('/')

    await user.click(await screen.findByRole('button', { name: 'Sair' }))

    await waitFor(() => {
      expect(router.state.location.pathname).toBe('/entrar')
    })
    expect(screen.queryByText(email)).toBeNull()
  })

  it('has a not found page for unknown addresses', () => {
    fakeApi()
    renderPortal('/nao-existe')

    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe('Página não encontrada')
  })
})
