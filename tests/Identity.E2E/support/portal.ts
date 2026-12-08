import { randomBytes } from 'node:crypto'
import { expect, type Page } from '@playwright/test'

export const previewOrigin = 'https://localhost:4173'
export const developmentOrigin = 'https://localhost:5173'
export const limitRun = process.env.PORTAL_E2E_LIMITE === '1'

const mailbox = 'http://127.0.0.1:8025/api/v1'

export function newAddress(): string {
  return `portal-${randomBytes(6).toString('hex')}@exemplo.test`
}

export function newSecret(): string {
  return `Aa!${randomBytes(12).toString('hex')}`
}

export function watchRequests(page: Page) {
  const urls: string[] = []
  const violations: string[] = []
  page.on('request', (request) => urls.push(request.url()))
  page.on('console', (message) => {
    if (message.text().includes('Content Security Policy')) {
      violations.push(message.text())
    }
  })

  return {
    urls,
    violations,
    apiCalls: () => urls.filter((url) => new URL(url).pathname.startsWith('/api/')),
    foreign: () => urls.filter((url) => new URL(url).origin !== previewOrigin),
  }
}

interface MailSummary {
  ID: string
}

async function readJson<T>(url: string): Promise<T> {
  const response = await fetch(url)

  return (await response.json()) as T
}

async function findLink(address: string, route: string): Promise<string | null> {
  const query = encodeURIComponent(`to:${address}`)
  const { messages } = await readJson<{ messages: MailSummary[] }>(`${mailbox}/search?query=${query}`)

  for (const { ID } of messages) {
    const { Text } = await readJson<{ Text: string }>(`${mailbox}/message/${ID}`)
    const link = new RegExp(`https://\\S+${route}#token=[A-Za-z0-9_-]{43}`).exec(Text)

    if (link) {
      const url = new URL(link[0])

      return `${url.pathname}${url.hash}`
    }
  }

  return null
}

export async function emailedPath(address: string, route: string): Promise<string> {
  let path: string | null = null

  await expect
    .poll(
      async () => {
        path = await findLink(address, route)

        return path
      },
      { timeout: 20_000 },
    )
    .not.toBeNull()

  return path ?? ''
}

export async function storedText(page: Page): Promise<string> {
  return page.evaluate(() =>
    JSON.stringify([
      location.href,
      document.title,
      history.state,
      Object.entries(localStorage),
      Object.entries(sessionStorage),
    ]),
  )
}

export async function expectFieldError(page: Page, label: string, message: string) {
  const field = page.getByLabel(label, { exact: true })
  await expect(field).toBeFocused()
  await expect(field).toHaveAttribute('aria-invalid', 'true')
  await expect(field).toHaveAccessibleDescription(new RegExp(message.replaceAll('.', '\\.')))
  await expect(page.getByRole('alert')).toHaveCount(0)
}

export async function signIn(page: Page, address: string, secret: string) {
  await page.getByLabel('E-mail').fill(address)
  await page.getByLabel('Senha', { exact: true }).fill(secret)
  await page.getByRole('button', { name: 'Entrar' }).click()
}

export async function createAccount(page: Page, address: string, secret: string) {
  await page.goto('/registro')
  await page.getByLabel('E-mail').fill(address)
  await page.getByRole('button', { name: 'Criar conta' }).click()
  await expect(page.getByRole('status')).toBeVisible()
  await page.goto(await emailedPath(address, '/confirmar-email'))
  await page.getByLabel('Nova senha').fill(secret)
  await page.getByRole('button', { name: 'Ativar conta' }).click()
  await expect(page.getByRole('status')).toContainText('Sua conta está pronta')
}
