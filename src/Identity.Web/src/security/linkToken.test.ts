import { describe, expect, it } from 'vitest'
import { captureLinkToken, parseLinkToken, peekLinkToken } from './linkToken'

const validToken = 'a'.repeat(43)

describe('link token', () => {
  it('reads a token with the issued shape', () => {
    expect(parseLinkToken(`#token=${validToken}`)).toBe(validToken)
  })

  it.each([
    ['42 characters', `#token=${'a'.repeat(42)}`],
    ['44 characters', `#token=${'a'.repeat(44)}`],
    ['a plus sign', `#token=${'a'.repeat(42)}+`],
    ['a slash', `#token=${'a'.repeat(42)}/`],
    ['an equals sign', `#token=${'a'.repeat(42)}=`],
    ['a percent sign', `#token=${'a'.repeat(42)}%`],
    ['markup', '#token=<script>'],
    ['two tokens', `#token=${validToken}&token=${validToken}`],
    ['no value', '#token='],
  ])('rejects a fragment with %s', (_description, fragment) => {
    expect(parseLinkToken(fragment)).toBeNull()
  })

  it('removes the fragment from the address and keeps the token only in memory', () => {
    window.history.replaceState({ key: 'k' }, '', `/confirmar-email#token=${validToken}`)

    captureLinkToken(window)

    expect(window.location.href).not.toContain(validToken)
    expect(JSON.stringify(window.history.state)).not.toContain(validToken)
    expect(JSON.stringify([Object.entries(window.localStorage), Object.entries(window.sessionStorage)])).not.toContain(validToken)
    expect(peekLinkToken('/confirmar-email')).toBe(validToken)
    expect(peekLinkToken('/redefinir-senha')).toBeNull()
  })

  it('removes an invalid token from the address too', () => {
    window.history.replaceState(null, '', '/redefinir-senha#token=short')

    captureLinkToken(window)

    expect(window.location.hash).toBe('')
    expect(peekLinkToken('/redefinir-senha')).toBeNull()
  })

  it('does not keep a token that arrives on another route', () => {
    window.history.replaceState(null, '', `/entrar#token=${validToken}`)

    captureLinkToken(window)

    expect(window.location.hash).toBe('')
    expect(peekLinkToken('/entrar')).toBeNull()
  })
})
