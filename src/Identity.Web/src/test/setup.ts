import { cleanup } from '@testing-library/react'
import { afterEach, vi } from 'vitest'
import { discardLinkToken } from '../security/linkToken'

afterEach(() => {
  cleanup()
  discardLinkToken()
  vi.useRealTimers()
  vi.unstubAllGlobals()
  window.history.replaceState(null, '', '/')
})
