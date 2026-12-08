import { screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { fakeApi, problem } from '../test/fakeApi'
import { renderPortal } from '../test/renderPortal'

const email = 'pessoa@exemplo.test'

describe.each([
  ['/registro', 'Criar conta', '/api/v1/contas/registro'],
  ['/esqueci-senha', 'Enviar link', '/api/v1/contas/recuperacao'],
])('email request page %s', (route, buttonName, endpoint) => {
  async function submitEmail() {
    const view = renderPortal(route)
    await view.user.type(screen.getByLabelText('E-mail'), email)
    await view.user.click(screen.getByRole('button', { name: buttonName }))

    return view
  }

  it('shows the message returned for the accepted request', async () => {
    const api = fakeApi({ status: 202, body: { mensagem: 'Se o endereço puder receber, enviamos um link.' } })

    await submitEmail()

    expect((await screen.findByRole('status')).textContent).toBe('Se o endereço puder receber, enviamos um link.')
    expect(screen.queryByLabelText('E-mail')).toBeNull()
    expect(api.calls()).toEqual([`POST ${endpoint}`])
  })

  it('shows the email error next to the field', async () => {
    fakeApi(problem(400, ['email_invalido']))

    await submitEmail()

    expect((await screen.findByRole('alert')).textContent).toBe('Informe um e-mail válido.')
    expect(screen.getByLabelText('E-mail').getAttribute('aria-invalid')).toBe('true')
  })

  it('shows the wait when the service is busy', async () => {
    fakeApi(problem(503, ['servico_ocupado'], { 'Retry-After': '5' }))

    await submitEmail()

    expect((await screen.findByRole('alert')).textContent).toBe('Serviço ocupado. Aguarde 5 segundos.')
    expect(screen.getByRole('button', { name: 'Aguarde 5 s' }).getAttribute('aria-disabled')).toBe('true')
  })

  it('does not call the server for an incomplete address', async () => {
    const api = fakeApi()
    const { user } = renderPortal(route)

    await user.type(screen.getByLabelText('E-mail'), 'pessoa')
    await user.click(screen.getByRole('button', { name: buttonName }))

    expect(screen.getByRole('alert').textContent).toBe('Informe um e-mail válido.')
    expect(api.sent).toHaveLength(0)
  })
})
