import { render } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { createMemoryRouter } from 'react-router'
import { RouterProvider } from 'react-router/dom'
import { routes } from '../routes'
import { captureLinkToken } from '../security/linkToken'

interface RenderOptions {
  state?: unknown
  strict?: boolean
}

export function renderPortal(entry: string, { state = null, strict = false }: RenderOptions = {}) {
  window.history.replaceState(null, '', entry)
  captureLinkToken(window)
  const { pathname, search, hash } = window.location
  const router = createMemoryRouter(routes, { initialEntries: [{ pathname, search, hash, state }] })
  const view = render(<RouterProvider router={router} />, { reactStrictMode: strict })

  return { ...view, router, user: userEvent.setup() }
}
