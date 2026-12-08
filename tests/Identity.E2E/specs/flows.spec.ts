import { expect, test } from '@playwright/test'
import {
  createAccount,
  emailedPath,
  limitRun,
  newAddress,
  newSecret,
  signIn,
  storedText,
  watchRequests,
} from '../support/portal'

test.skip(limitRun, 'needs the high request limit')

test('registers, confirms, signs in, signs out and resets the password', async ({ page }) => {
  const watch = watchRequests(page)
  const address = newAddress()
  const first = newSecret()
  const second = newSecret()

  await createAccount(page, address, first)

  await signIn(page, address, first)
  await expect(page.getByText(address)).toBeVisible()
  expect(await storedText(page)).not.toContain(first)

  await page.getByRole('button', { name: 'Sair' }).click()
  await expect(page.getByRole('status')).toContainText('Você saiu')
  await page.goBack()
  await expect(page.getByRole('heading', { name: 'Entrar' })).toBeVisible()
  await expect(page.getByText(address)).toHaveCount(0)

  await page.goto('/esqueci-senha')
  await page.getByLabel('E-mail').fill(address)
  await page.getByRole('button', { name: 'Enviar link' }).click()
  await expect(page.getByRole('status')).toBeVisible()
  const resetPath = await emailedPath(address, '/redefinir-senha')
  const token = resetPath.split('#token=')[1] ?? ''
  await page.goto(resetPath)
  expect(await storedText(page)).not.toContain(token)
  await page.getByLabel('Nova senha').fill('curta')
  await page.getByRole('button', { name: 'Redefinir senha' }).click()
  await expect(page.getByRole('alert')).toContainText('Use ao menos 8 caracteres.')
  await page.getByLabel('Nova senha').fill(second)
  await page.getByRole('button', { name: 'Redefinir senha' }).click()
  await expect(page.getByRole('status')).toContainText('Senha redefinida')

  await signIn(page, address, first)
  await expect(page.getByRole('alert')).toContainText('E-mail ou senha incorretos.')

  for (const hostile of ['?next=https://exemplo.invalid', '?returnUrl=//exemplo.invalid', '#/\\exemplo.invalid']) {
    await page.context().clearCookies()
    await page.goto(`/entrar${hostile}`)
    await signIn(page, address, second)
    await expect(page.getByText(address)).toBeVisible()
    expect(new URL(page.url()).pathname).toBe('/')
  }

  expect(watch.foreign()).toEqual([])
  expect(watch.violations).toEqual([])
})
