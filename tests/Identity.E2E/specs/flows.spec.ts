import { expect, test } from '@playwright/test'
import {
  createAccount,
  emailedPath,
  expectFieldError,
  limitRun,
  newAddress,
  newSecret,
  previewOrigin,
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
  await page.reload()
  await expect(page.getByRole('heading', { name: 'Entrar' })).toBeVisible()
  await expect(page.getByRole('status')).toHaveCount(0)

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
  await expectFieldError(page, 'Nova senha', 'Use ao menos 8 caracteres.')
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

  for (const hostile of ['?next=https://exemplo.test', '?returnUrl=//exemplo.test', '#next=/x']) {
    await page.goto('/nao-existe')
    await page.goto(`/entrar${hostile}`)
    await expect(page.getByText(address)).toBeVisible()
    expect(page.url()).toBe(`${previewOrigin}/`)
    await page.goBack()
    await expect(page.getByRole('heading', { name: 'Página não encontrada' })).toBeVisible()
  }

  await page.evaluate(() => {
    history.pushState({ usr: { next: 'https://exemplo.test' }, next: 'https://exemplo.test' }, '', '/entrar')
  })
  await page.reload()
  await expect(page.getByText(address)).toBeVisible()
  expect(page.url()).toBe(`${previewOrigin}/`)
  expect(
    await page.evaluate(async () => [
      localStorage.length,
      sessionStorage.length,
      (await indexedDB.databases()).length,
    ]),
  ).toEqual([0, 0, 0])

  expect(watch.foreign()).toEqual([])
  expect(watch.violations).toEqual([])
})
