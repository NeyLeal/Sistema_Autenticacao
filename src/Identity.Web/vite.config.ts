import { readFileSync } from 'node:fs'
import { Agent } from 'node:https'
import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import type { ProxyOptions } from 'vite'
import { defineConfig } from 'vitest/config'

const apiTarget = 'https://localhost:5443'
const developmentPort = 5173
const previewPort = 4173

const protectionHeaders = {
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
}

const framingPolicy = "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
const buildPolicy = `default-src 'self'; script-src 'self'; style-src 'self'; ${framingPolicy}`

function requiredFile(variable: string): Buffer {
  const path = process.env[variable]

  if (!path) {
    throw new Error(`Defina ${variable} com o caminho do certificado de desenvolvimento (veja o README).`)
  }

  return readFileSync(path)
}

const omitQueryFromFailureLog: ProxyOptions['configure'] = (proxy) => {
  proxy.on('error', (_error, request) => {
    request.url = request.url?.split('?')[0]
  })
}

function localHttps() {
  const cert = requiredFile('PORTAL_CERT_PATH')
  const key = requiredFile('PORTAL_KEY_PATH')

  const toApi = {
    target: apiTarget,
    agent: new Agent({ ca: cert }),
    secure: true,
    changeOrigin: false,
    configure: omitQueryFromFailureLog,
  }

  return {
    https: { cert, key },
    proxy: { '/api/': toApi, '/connect/': toApi },
  }
}

export default defineConfig(({ command, mode }) => {
  const local = command === 'serve' && mode !== 'test' ? localHttps() : {}

  return {
    plugins: [react(), tailwindcss()],
    build: { sourcemap: false, assetsInlineLimit: 0 },
    server: {
      ...local,
      host: 'localhost',
      port: developmentPort,
      strictPort: true,
      fs: { strict: true },
      headers: { ...protectionHeaders, 'Content-Security-Policy': framingPolicy },
    },
    preview: {
      ...local,
      host: 'localhost',
      port: previewPort,
      strictPort: true,
      headers: { ...protectionHeaders, 'Content-Security-Policy': buildPolicy },
    },
    test: {
      environment: 'jsdom',
      environmentOptions: { jsdom: { url: 'https://localhost:5173/' } },
      setupFiles: ['src/test/setup.ts'],
    },
  }
})
