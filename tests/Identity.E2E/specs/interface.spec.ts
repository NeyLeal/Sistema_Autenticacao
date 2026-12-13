import { join } from 'node:path'
import AxeBuilder from '@axe-core/playwright'
import { expect, test, type Page } from '@playwright/test'
import { createAccount, expectFieldError, limitRun, newAddress, newSecret, signIn } from '../support/portal'

test.skip(limitRun, 'needs the high request limit')

const captureFolder = process.env.PORTAL_E2E_CAPTURAS
const widths = [320, 768, 1440]
const publicRoutes = {
  entrar: '/entrar',
  registro: '/registro',
  'esqueci-senha': '/esqueci-senha',
  'confirmar-email': `/confirmar-email#token=${'d'.repeat(43)}`,
  'redefinir-senha': `/redefinir-senha#token=${'d'.repeat(43)}`,
  'link-invalido': '/redefinir-senha',
  'nao-encontrada': '/nao-existe',
}

async function inspect(page: Page, name: string) {
  for (const colorScheme of ['light', 'dark'] as const) {
    await page.emulateMedia({ colorScheme })
    const { violations } = await new AxeBuilder({ page }).analyze()
    const blocking = violations.filter(
      ({ id, impact }) => id === 'aria-allowed-role' || impact === 'serious' || impact === 'critical',
    )
    expect(blocking.map(({ id }) => `${name} ${colorScheme} ${id}`)).toEqual([])

    for (const width of widths) {
      await page.setViewportSize({ width, height: 800 })
      const overflow = await page.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
      )
      expect(overflow, `${name} at ${width}`).toBeLessThanOrEqual(0)

      if (captureFolder) {
        await page.screenshot({ path: join(captureFolder, `${name}-${width}-${colorScheme}.png`), fullPage: true })
      }
    }
  }
}

for (const [name, path] of Object.entries(publicRoutes)) {
  test(`${name} is accessible and fits every width`, async ({ page }) => {
    await page.goto(path)
    await expect(page.getByRole('heading', { level: 1 })).toBeVisible()

    await inspect(page, name)
  })
}

test('the account page and the form errors are accessible and fit every width', async ({ page }) => {
  const address = newAddress()
  const secret = newSecret()
  await createAccount(page, address, secret)
  await inspect(page, 'conta-pronta')

  await page.getByRole('button', { name: 'Entrar' }).click()
  await expectFieldError(page, 'E-mail', 'Informe um e-mail válido.')
  await expect(page.getByRole('status')).toHaveCount(0)
  await inspect(page, 'entrar-erro')

  await signIn(page, address, secret)
  await expect(page.getByText(address)).toBeVisible()
  await inspect(page, 'conta')
})

test('the sign in form works with the keyboard only', async ({ page }) => {
  await page.goto('/entrar')
  await expect(page.getByRole('heading', { name: 'Entrar' })).toBeFocused()

  await page.keyboard.press('Tab')
  await expect(page.getByLabel('E-mail')).toBeFocused()
  await page.keyboard.press('Tab')
  await expect(page.getByLabel('Senha', { exact: true })).toBeFocused()
  await page.keyboard.press('Tab')
  await expect(page.getByRole('button', { name: 'Mostrar senha' })).toBeFocused()
  await page.keyboard.press('Tab')
  await expect(page.getByRole('button', { name: 'Entrar' })).toBeFocused()
  await page.keyboard.press('Enter')
  await expect(page.getByLabel('E-mail')).toBeFocused()
})
