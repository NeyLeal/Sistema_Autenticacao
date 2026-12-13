import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer as createTcpServer, type AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createLogger, createServer, preview, type ProxyOptions } from 'vite'
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'
import config from './vite.config'

const marker = 'marcador-ficticio'
const folder = mkdtempSync(join(tmpdir(), 'portal-proxy-'))

beforeAll(() => {
  const placeholder = join(folder, 'placeholder.pem')
  writeFileSync(placeholder, 'placeholder')
  vi.stubEnv('PORTAL_CERT_PATH', placeholder)
  vi.stubEnv('PORTAL_KEY_PATH', placeholder)
})

afterAll(() => {
  vi.unstubAllEnvs()
  rmSync(folder, { recursive: true, force: true })
})

function freePort(): Promise<number> {
  return new Promise((done) => {
    const probe = createTcpServer()
    probe.listen(0, 'localhost', () => {
      const { port } = probe.address() as AddressInfo
      probe.close(() => {
        done(port)
      })
    })
  })
}

async function unavailable(proxy: Record<string, string | ProxyOptions> | undefined) {
  const target = `http://localhost:${String(await freePort())}`

  return Object.fromEntries(
    Object.entries(proxy ?? {}).map(([prefix, options]) => [
      prefix,
      { ...(options as ProxyOptions), target, agent: undefined },
    ]),
  )
}

function recordingLogger() {
  const lines: string[] = []
  const logger = createLogger('silent')
  logger.error = (message) => {
    lines.push(message)
  }

  return { logger, lines }
}

const modes = {
  development: async (logger: ReturnType<typeof createLogger>, port: number) => {
    const { server } = config({ command: 'serve', mode: 'development' })
    const running = await createServer({
      configFile: false,
      root: folder,
      customLogger: logger,
      optimizeDeps: { noDiscovery: true },
      server: { port, strictPort: true, ws: false, watch: null, proxy: await unavailable(server?.proxy) },
    })
    await running.listen()

    return () => running.close()
  },
  preview: async (logger: ReturnType<typeof createLogger>, port: number) => {
    const settings = config({ command: 'serve', mode: 'production' })
    const running = await preview({
      configFile: false,
      root: folder,
      customLogger: logger,
      build: { outDir: folder },
      preview: { port, strictPort: true, proxy: await unavailable(settings.preview?.proxy) },
    })

    return () => running.close()
  },
}

describe.each(Object.entries(modes))('proxy with the API unavailable in %s', (_mode, start) => {
  it.each(['/connect/authorize', '/api/v1/sessao'])('logs the failure of %s without the query', async (path) => {
    const { logger, lines } = recordingLogger()
    const port = await freePort()
    const close = await start(logger, port)

    try {
      const response = await fetch(`http://localhost:${String(port)}${path}?state=${marker}&redirect_uri=${marker}`)

      expect(response.status).toBe(502)
      expect(lines.join('\n')).toContain(`http proxy error: ${path}`)
      expect(lines.join('\n')).not.toContain(marker)
    } finally {
      await close()
    }
  })
})
