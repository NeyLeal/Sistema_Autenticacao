import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { expect, test } from '@playwright/test'
import { developmentOrigin, limitRun, previewOrigin, storedText, watchRequests } from '../support/portal'

test.skip(limitRun, 'needs the high request limit')

const unknownToken = 'c'.repeat(43)

test('forgets a refused link token everywhere', async ({ page }) => {
  const watch = watchRequests(page)
  await page.goto(`/confirmar-email#token=${unknownToken}`)
  expect(await storedText(page)).not.toContain(unknownToken)

  await page.getByLabel('Nova senha').fill('Valor!Secreto1')
  await page.getByRole('button', { name: 'Ativar conta' }).click()
  await expect(page.getByRole('alert')).toContainText('Link inválido ou vencido.')
  expect(await storedText(page)).not.toContain(unknownToken)

  const callsBeforeReload = watch.apiCalls().length
  await page.reload()
  await expect(page.getByRole('alert')).toContainText('Link inválido ou vencido.')
  expect(watch.apiCalls()).toHaveLength(callsBeforeReload)
  expect(watch.urls.filter((url) => url.includes(unknownToken) && !url.includes('#'))).toEqual([])
})

for (const [description, fragment] of [
  ['a short token', `#token=${'c'.repeat(42)}`],
  ['a long token', `#token=${'c'.repeat(44)}`],
  ['a plus sign', `#token=${'c'.repeat(42)}+`],
  ['a slash', `#token=${'c'.repeat(42)}/`],
  ['an equals sign', `#token=${'c'.repeat(42)}=`],
  ['a percent sign', `#token=${'c'.repeat(42)}%`],
  ['markup', '#token=<script>'],
  ['two tokens', '#token=a&token=b'],
] as const) {
  test(`treats ${description} as an invalid link without calling`, async ({ page }) => {
    const watch = watchRequests(page)

    await page.goto(`/redefinir-senha${fragment}`)

    await expect(page.getByRole('alert')).toContainText('Link inválido ou vencido.')
    expect(new URL(page.url()).hash).toBe('')
    expect(watch.apiCalls()).toEqual([])
  })
}

test('shows only a generic message when the problem carries markup', async ({ page }) => {
  const markup = '<img src=x onerror=alert(1)>'
  await page.route('**/api/v1/contas/registro', (route) =>
    route.fulfill({
      status: 400,
      contentType: 'application/problem+json',
      body: JSON.stringify({ title: markup, detail: markup, codigos: [markup] }),
    }),
  )
  await page.goto('/registro')

  await page.getByLabel('E-mail').fill('pessoa@exemplo.test')
  await page.getByRole('button', { name: 'Criar conta' }).click()

  await expect(page.getByRole('alert')).toHaveText('Algo deu errado. Tente de novo em instantes.')
  await expect(page.locator('img[src="x"]')).toHaveCount(0)
})

test('never puts the password in the address on a native form submission', async ({ page }) => {
  const watch = watchRequests(page)
  await page.goto('/entrar')
  await page.getByLabel('E-mail').fill('pessoa@exemplo.test')
  await page.getByLabel('Senha', { exact: true }).fill('Valor!Secreto1')

  const navigation = page.waitForEvent('framenavigated')
  await page.locator('form').evaluate((form: HTMLFormElement) => {
    form.submit()
  })
  await navigation

  expect(page.url()).not.toContain('Secreto')
  expect(watch.urls.filter((url) => url.includes('Secreto'))).toEqual([])
})

test('asks for the session once when there is none', async ({ page }) => {
  const watch = watchRequests(page)

  await page.goto('/')
  await expect(page.getByRole('heading', { name: 'Entrar' })).toBeVisible()
  await page.waitForTimeout(1500)

  expect(watch.apiCalls()).toEqual([`${previewOrigin}/api/v1/sessao`])
})

test('sends the protection headers and no source map', async ({ request }) => {
  const response = await request.get('/entrar')
  const headers = response.headers()

  expect(headers['content-security-policy']).toBe(
    "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
  )
  expect(headers['referrer-policy']).toBe('no-referrer')
  expect(headers['x-content-type-options']).toBe('nosniff')
  expect(headers['x-frame-options']).toBe('DENY')

  const script = /src="(\/assets\/[^"]+\.js)"/.exec(await response.text())?.[1] ?? ''
  const code = await (await request.get(script)).text()
  expect(code).not.toContain('sourceMappingURL')
})

for (const origin of [previewOrigin, developmentOrigin]) {
  test(`cannot be framed by another origin at ${origin}`, async ({ page }) => {
    const server = createServer((_request, response) => {
      response.setHeader('Content-Type', 'text/html')
      response.end(`<iframe src="${origin}/entrar"></iframe>`)
    })
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
    const { port } = server.address() as AddressInfo

    try {
      const headers = (await page.request.get(`${origin}/entrar`)).headers()
      expect(headers['x-frame-options']).toBe('DENY')
      expect(headers['content-security-policy']).toContain("frame-ancestors 'none'")
      expect(headers['referrer-policy']).toBe('no-referrer')

      await page.goto(`http://127.0.0.1:${port}/`, { waitUntil: 'load' })
      await page.waitForTimeout(1500)

      await expect(page.frameLocator('iframe').getByRole('heading', { name: 'Entrar' })).toHaveCount(0)
    } finally {
      server.close()
    }
  })
}
