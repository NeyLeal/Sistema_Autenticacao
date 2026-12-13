import { describe, expect, it } from 'vitest'
import { authorizationPath, replacementPath } from '../test/returnPaths'
import { isReturnPath, readReturnPath } from './returnPath'

const prefix = '/connect/authorize?'
const ofLength = (length: number) => prefix + 'a'.repeat(length - prefix.length)

describe('authorization return path', () => {
  it.each([
    ['a simple request', `${prefix}client_id=portal`],
    ['a replacement character sent on purpose', `${prefix}a=\uFFFD`],
    ['encoded delimiters', `${prefix}redirect_uri=https%3A%2F%2Fcliente.test%2Fa%3Fb%3D1`],
    ['the maximum length', ofLength(4096)],
  ])('accepts %s', (_description, value) => {
    expect(isReturnPath(value)).toBe(true)
  })

  it.each([
    ['an empty value', ''],
    ['an absolute address', 'https://x'],
    ['an absolute address with the path', `https://x${prefix}a=1`],
    ['a protocol relative address', '//x'],
    ['a backslash address', '/\\x'],
    ['a similar route', '/connect/authorizeX?a=1'],
    ['a route without query', '/connect/authorize'],
    ['another route', '/connect/token?a=1'],
    ['an encoded prefix', '/connect%2Fauthorize?a=1'],
    ['a script address', 'javascript:alert(1)'],
    ['an encoded line break', `${prefix}a=%0A`],
    ['a raw control character', `${prefix}a=\u0000`],
    ['an encoded C1 control character', `${prefix}a=%C2%85`],
    ['an encoded backslash', `${prefix}a=%5C`],
    ['a raw backslash', `${prefix}a=\\`],
    ['a truncated encoding', `${prefix}a=%E0%A4%A`],
    ['more than the maximum length', ofLength(4097)],
  ])('rejects %s', (_description, value) => {
    expect(isReturnPath(value)).toBe(false)
  })

  it('reads the parameter decoding it only once', () => {
    expect(readReturnPath(`?retorno=${encodeURIComponent(authorizationPath)}`)).toBe(authorizationPath)
  })

  it('keeps a replacement character sent as valid UTF-8', () => {
    expect(readReturnPath(`?retorno=${encodeURIComponent(replacementPath)}`)).toBe(replacementPath)
  })

  it.each(['%FF', '%C3', '%ED%A0%80', '%G1'])('reads nothing from a value with the invalid bytes %s', (bytes) => {
    expect(readReturnPath(`?retorno=${encodeURIComponent(authorizationPath)}${bytes}`)).toBeNull()
  })

  it.each(['', '?', '?retorno=', '?next=%2Fconnect%2Fauthorize%3Fa%3D1', '?retorno=%2Fconnect%2Fauthorize%3Fa%3D%FF'])(
    'reads nothing from %j',
    (search) => {
      expect(readReturnPath(search)).toBeNull()
    },
  )
})
