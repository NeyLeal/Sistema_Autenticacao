const returnParameter = 'retorno'
const prefix = '/connect/authorize?'
const maximumLength = 4096
const forbiddenWhenDecoded = /[\p{Cc}\\]/u

function decode(value: string): string | null {
  try {
    return decodeURIComponent(value)
  } catch {
    return null
  }
}

export function isReturnPath(value: string): boolean {
  if (value.length > maximumLength || !value.startsWith(prefix)) {
    return false
  }

  const decoded = decode(value)

  return decoded !== null && decoded.startsWith(prefix) && !forbiddenWhenDecoded.test(decoded)
}

function readParameter(search: string, name: string): string | null {
  const assignment = `${name}=`
  const pair = search
    .replace(/^\?/, '')
    .split('&')
    .find((candidate) => candidate.startsWith(assignment))

  return pair === undefined ? null : decode(pair.slice(assignment.length).replaceAll('+', ' '))
}

export function readReturnPath(search: string): string | null {
  const value = readParameter(search, returnParameter)

  return value !== null && isReturnPath(value) ? value : null
}
