import { render } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { createMemoryRouter } from 'react-router'
import { RouterProvider } from 'react-router/dom'
import { routes } from '../routes'
import { captureLinkToken } from '../security/linkToken'

export function renderPortal(entry: string) {
  window.history.replaceState(null, '', entry)
  captureLinkToken(window)
  const router = createMemoryRouter(routes, { initialEntries: [window.location.pathname + window.location.search] })
  const view = render(<RouterProvider router={router} />)

  return { ...view, router, user: userEvent.setup() }
}
