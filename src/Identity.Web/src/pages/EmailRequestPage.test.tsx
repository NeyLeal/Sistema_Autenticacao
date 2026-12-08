import { screen, waitFor } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { fakeApi, problem } from '../test/fakeApi'
import { afterAnnouncementDelay, announcements, expectFieldError } from '../test/fieldError'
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

    await expectFieldError('E-mail', 'Informe um e-mail válido.')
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

    await expectFieldError('E-mail', 'Informe um e-mail válido.')
    expect(api.sent).toHaveLength(0)
  })

  it('announces the error once, again on each attempt, when Enter is pressed in the field', async () => {
    fakeApi()
    const { user } = renderPortal(route)
    const field = screen.getByLabelText('E-mail')
    const added: string[] = []
    const observer = new MutationObserver((records) => {
      records
        .filter(({ target }) => target instanceof Element && target.hasAttribute('aria-live'))
        .forEach(({ addedNodes }) => {
          addedNodes.forEach((node) => added.push(node.textContent ?? ''))
        })
    })
    observer.observe(document.body, { childList: true, subtree: true })

    await user.type(field, 'pessoa{Enter}')
    await afterAnnouncementDelay()
    expect(added).toEqual(['Informe um e-mail válido.'])
    expect(document.activeElement).toBe(field)
    expect(screen.queryByRole('alert')).toBeNull()

    await user.type(field, '{Enter}')
    await afterAnnouncementDelay()

    expect(added).toEqual(['Informe um e-mail válido.', 'Informe um e-mail válido.'])
    observer.disconnect()
  })

  it('announces a refusal from the server when the focus is still in the field', async () => {
    fakeApi(problem(400, ['email_invalido']))
    const { user } = renderPortal(route)

    await user.type(screen.getByLabelText('E-mail'), `${email}{Enter}`)

    await waitFor(() => {
      expect(announcements()).toEqual(['Informe um e-mail válido.'])
    })
    expect(screen.queryByRole('alert')).toBeNull()
  })
})
