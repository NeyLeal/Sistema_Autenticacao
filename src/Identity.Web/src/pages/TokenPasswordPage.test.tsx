import { screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { fakeApi, noContent, problem } from '../test/fakeApi'
import { renderPortal } from '../test/renderPortal'

const token = 'b'.repeat(43)
const secret = 'Valor!Secreto1'
const invalidLink = 'Link inválido ou vencido. Peça um novo.'

describe.each([
  ['/confirmar-email', 'Ativar conta', '/api/v1/contas/confirmacao', 'Sua conta está pronta'],
  ['/redefinir-senha', 'Redefinir senha', '/api/v1/contas/redefinicao', 'Senha redefinida.'],
])('token page %s', (route, buttonName, endpoint, notice) => {
  async function submitPassword() {
    const view = renderPortal(`${route}#token=${token}`)
    await view.user.type(screen.getByLabelText('Nova senha'), secret)
    await view.user.click(screen.getByRole('button', { name: buttonName }))

    return view
  }

  it('sends the token once and goes to sign in', async () => {
    const api = fakeApi(noContent)

    const { router } = await submitPassword()

    expect((await screen.findByRole('status')).textContent).toContain(notice)
    expect(router.state.location.pathname).toBe('/entrar')
    expect(api.calls()).toEqual([`POST ${endpoint}`])
    expect(api.sent[0]?.init.body).toBe(JSON.stringify({ token, senha: secret }))
    expect(window.location.href).not.toContain(token)
    expect(JSON.stringify(router.state.location)).not.toContain(token)
  })

  it('shows invalid link without calling the server for a malformed token', () => {
    const api = fakeApi()

    renderPortal(`${route}#token=${'b'.repeat(42)}`)

    expect(screen.getByRole('alert').textContent).toBe(invalidLink)
    expect(screen.queryByLabelText('Nova senha')).toBeNull()
    expect(api.sent).toHaveLength(0)
  })

  it('forgets the token when the page is opened again', () => {
    const first = renderPortal(`${route}#token=${token}`)
    first.unmount()

    renderPortal(route)

    expect(screen.getByRole('alert').textContent).toBe(invalidLink)
  })

  it('discards a refused link', async () => {
    fakeApi(problem(400, ['link_invalido_ou_vencido']))

    await submitPassword()

    expect((await screen.findByRole('alert')).textContent).toBe(invalidLink)
    expect(screen.queryByLabelText('Nova senha')).toBeNull()
    expect(screen.getByRole('link', { name: 'Pedir um novo link' })).toBeTruthy()
  })

  it('lists the refused rules and keeps the link usable', async () => {
    const api = fakeApi(problem(400, ['senha_curta', 'senha_comum']), noContent)

    const { user } = await submitPassword()

    const errors = await screen.findByRole('alert')
    expect(errors.textContent).toBe('Use ao menos 8 caracteres.Essa senha é muito comum. Escolha outra.')
    await user.click(screen.getByRole('button', { name: buttonName }))
    expect((await screen.findByRole('status')).textContent).toContain(notice)
    expect(api.sent).toHaveLength(2)
  })

  it('asks for a new password with the rules visible', () => {
    renderPortal(`${route}#token=${token}`)

    expect(screen.getByLabelText('Nova senha').getAttribute('autocomplete')).toBe('new-password')
    expect(screen.getByText('De 8 a 128 caracteres')).toBeTruthy()
  })
})
