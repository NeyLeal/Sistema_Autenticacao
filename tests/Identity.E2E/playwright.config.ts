import { defineConfig } from '@playwright/test'
import { developmentOrigin, previewOrigin } from './support/portal'

const portal = '../../src/Identity.Web'

export default defineConfig({
  testDir: './specs',
  workers: 1,
  reporter: 'list',
  use: { baseURL: previewOrigin, channel: 'msedge', ignoreHTTPSErrors: true, locale: 'pt-BR' },
  webServer: [
    {
      command: `npm --prefix ${portal} run preview`,
      url: previewOrigin,
      ignoreHTTPSErrors: true,
      reuseExistingServer: false,
    },
    {
      command: `npm --prefix ${portal} run dev`,
      url: developmentOrigin,
      ignoreHTTPSErrors: true,
      reuseExistingServer: false,
    },
  ],
})
