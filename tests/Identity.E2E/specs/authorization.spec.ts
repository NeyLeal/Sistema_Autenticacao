import { createHash, randomBytes } from 'node:crypto'
import { createServer, type Server } from 'node:http'
import { join } from 'node:path'
import { expect, test, type Page } from '@playwright/test'
import { createAccount, limitRun, newAddress, newSecret, previewOrigin, signIn, storedText } from '../support/portal'

const clientId = process.env.PORTAL_E2E_CLIENT_ID ?? ''
const captures = process.env.PORTAL_E2E_CAPTURAS
const clientPort = 9123
const redirectUri = `http://127.0.0.1:${String(clientPort)}/retorno`
let client: Server

test.skip(limitRun, 'needs the high request limit')
test.skip(clientId === '', 'needs a public client registered for the redirect address')

test.beforeAll(async () => {
  client = createServer((_request, response) => {
    response.writeHead(200, { 'Content-Type': 'text/plain' }).end('cliente')
  })
  await new Promise<void>((done) => client.listen(clientPort, '127.0.0.1', done))
})

test.afterAll(() => {
  client.close()
})

function authorizationPath(state: string): string {
  const challenge = createHash('sha256').update(randomBytes(32).toString('base64url')).digest('base64url')
  const query = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    response_type: 'code',
    scope: 'openid email',
    code_challenge: challenge,
    code_challenge_method: 'S256',
    state,
  })

  return `/connect/authorize?${query.toString()}`
}

async function expectCodeAndState(page: Page, state: string) {
  await page.waitForURL((url) => url.href.startsWith(redirectUri))
  const answer = new URL(page.url()).searchParams
  expect(answer.get('state')).toBe(state)
  expect(answer.get('code')).toBeTruthy()
}

test('resumes the authorization request after signing in and with a session', async ({ page }) => {
  const address = newAddress()
  const secret = newSecret()
  await createAccount(page, address, secret)
  const firstState = 'marcador a&b=c#d+e'

  await page.goto(authorizationPath(firstState))
  await expect(page).toHaveURL(new RegExp(`^${previewOrigin}/entrar\\?retorno=`))
  await expect(page.getByRole('heading', { name: 'Entrar' })).toBeVisible()
  await expect(page.locator('body')).not.toContainText('marcador')
  expect(await page.title()).not.toContain('marcador')

  if (captures) {
    await page.screenshot({ path: join(captures, 'captura-entrar-retorno-desktop.png'), fullPage: true })
    await page.setViewportSize({ width: 375, height: 740 })
    await page.screenshot({ path: join(captures, 'captura-entrar-retorno-celular.png'), fullPage: true })
  }

  await signIn(page, address, secret)
  await expectCodeAndState(page, firstState)

  const secondState = 'segundo/?%20'
  await page.goto(`/entrar?retorno=${encodeURIComponent(authorizationPath(secondState))}`)
  await expectCodeAndState(page, secondState)

  await page.goto('/entrar?retorno=https%3A%2F%2Fexemplo.invalid')
  await expect(page.getByText(address)).toBeVisible()
  expect(await storedText(page)).not.toContain('exemplo.invalid')
})
