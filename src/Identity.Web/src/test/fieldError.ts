import { act, screen, waitFor } from '@testing-library/react'
import { expect } from 'vitest'
import { announcementDelayMilliseconds } from '../hooks/useFocusedFieldAnnouncement'

export function announcements(): string[] {
  return [...document.querySelectorAll('[aria-live]')].map((region) => region.textContent).filter(Boolean)
}

export async function afterAnnouncementDelay() {
  await act(() => new Promise((done) => setTimeout(done, announcementDelayMilliseconds * 1.5)))
}

export async function expectFieldError(label: string, message: string) {
  await waitFor(() => {
    expect(screen.getByLabelText(label).getAttribute('aria-invalid')).toBe('true')
  })
  await afterAnnouncementDelay()

  const field = screen.getByLabelText(label)
  const [errorId = ''] = (field.getAttribute('aria-describedby') ?? '').split(' ')

  expect(document.activeElement).toBe(field)
  expect(field.getAttribute('aria-invalid')).toBe('true')
  expect(document.getElementById(errorId)?.textContent).toBe(message)
  expect(screen.queryByRole('alert')).toBeNull()
  expect(announcements()).toEqual([])
}
