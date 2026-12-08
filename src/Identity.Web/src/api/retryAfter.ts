const longestWaitSeconds = 3600

export function parseRetryAfter(header: string | null): number | null {
  if (header === null || !/^\d+$/.test(header.trim())) {
    return null
  }

  const seconds = Number(header.trim())

  return seconds > 0 ? Math.min(seconds, longestWaitSeconds) : null
}
