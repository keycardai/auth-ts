import type { Challenge } from './types.js'

export function composeChallenges(challenges: readonly Challenge[]): string {
  return challenges.map(formatChallenge).join(', ')
}

export function formatChallenge(challenge: Challenge): string {
  if (challenge.token68 !== undefined) {
    return `${challenge.scheme} ${challenge.token68}`
  }
  const entries = challenge.params ? Object.entries(challenge.params) : []
  if (entries.length === 0) return challenge.scheme
  const params = entries
    .map(([key, value]) => `${key}=${quoteString(value)}`)
    .join(', ')
  return `${challenge.scheme} ${params}`
}

export function quoteString(value: string): string {
  const escaped = value.replace(/\\/g, '\\\\').replace(/"/g, '\\"')
  return `"${escaped}"`
}

/**
 * Convenience for schemes that return `Response` from `challenge(err)`
 * but only want the compact `Challenge` builder for the common case.
 * Wraps `composeChallenges(...)` in a `WWW-Authenticate` header on a
 * 401 (by default) Response.
 *
 * Overrides via `init`:
 * - `status` — override the default 401 (e.g. Digest schemes emitting
 *   407 for proxy auth).
 * - `headers` — extra headers merged in; `WWW-Authenticate` set by
 *   this helper wins over any in `init.headers`.
 * - `statusText` — pass through.
 *
 * For custom bodies or non-standard responses (redirects, JSON error
 * bodies), construct a `Response` directly.
 */
export function challengeResponse(
  challenges: readonly Challenge[],
  init?: ResponseInit,
): Response {
  const headers = new Headers(init?.headers)
  if (challenges.length > 0) {
    headers.set('WWW-Authenticate', composeChallenges(challenges))
  }
  return new Response(null, { status: 401, ...init, headers })
}
