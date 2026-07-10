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
