import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { createBrowserRouter } from 'react-router'
import { RouterProvider } from 'react-router/dom'
import { routes } from './routes'
import { installLinkTokenCapture } from './security/linkToken'
import './styles.css'

installLinkTokenCapture(window)

const router = createBrowserRouter(routes)
const container = document.getElementById('root')

if (container) {
  createRoot(container).render(
    <StrictMode>
      <RouterProvider router={router} />
    </StrictMode>,
  )
}
