import { expect, test } from '@playwright/test'
import { limitRun, newAddress, signIn, watchRequests } from '../support/portal'

test.skip(!limitRun, 'needs the default request limit')

test('shows the wait after the limit and does not send the credentials', async ({ page, request }) => {
  const watch = watchRequests(page)
  await expect
    .poll(async () => (await request.get('/api/v1/sessao/antiforgery')).status(), { intervals: [100] })
    .toBe(429)
  const sessionCheck = page.waitForResponse((response) => new URL(response.url()).pathname === '/api/v1/sessao')
  await page.goto('/entrar')
  expect((await sessionCheck).status()).toBe(401)

  await signIn(page, newAddress(), 'Valor!Secreto1')

  await expect(page.getByRole('alert')).toContainText('Muitas tentativas. Aguarde')
  await expect(page.getByRole('button', { name: /Aguarde \d+ s/ })).toHaveAttribute('aria-disabled', 'true')
  await page.waitForTimeout(2000)
  expect(watch.apiCalls().map((url) => new URL(url).pathname)).toEqual(['/api/v1/sessao', '/api/v1/sessao/antiforgery'])
})
