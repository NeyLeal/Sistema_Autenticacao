import { describe, expect, it } from 'vitest'
import { parseRetryAfter } from './retryAfter'

describe('Retry-After', () => {
  it.each([
    ['60', 60],
    [' 5 ', 5],
    ['999999', 3600],
    ['0', null],
    ['-1', null],
    ['1.5', null],
    ['Wed, 21 Oct 2026 07:28:00 GMT', null],
    ['', null],
    [null, null],
  ])('reads %j as %j', (header, expected) => {
    expect(parseRetryAfter(header)).toBe(expected)
  })
})
