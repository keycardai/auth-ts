/**
 * Tests for the bundle's `createAuth`.
 *
 * The bundle's job is composition, so these assert on which schemes
 * got wired rather than on how any of them verifies — that belongs to
 * the scheme packages. Each scheme is identified by the challenge it
 * contributes to an unauthenticated response: Bearer speaks
 * `WWW-Authenticate` (RFC 6750 §3), AAuth speaks `AAuth-Requirement`.
 */

import { describe, expect, it } from 'vitest'
import { createAuth } from '../src/index.js'
import type { CreateAuthOptions } from '../src/index.js'

const ISSUER = 'https://id.example'
const RESOURCE = 'https://api.example'

async function challenged(options: CreateAuthOptions): Promise<Headers> {
  const auth = createAuth(options)
  const res = await auth.authenticate(async () => new Response('ok'))(
    new Request('https://api.example/v1/things'),
  )
  expect(res.status).toBe(401)
  return res.headers
}

describe('scheme wiring', () => {
  it('defaults to Bearer alone', async () => {
    const headers = await challenged({ issuer: ISSUER })
    expect(headers.get('www-authenticate')).toMatch(/^Bearer/)
    expect(headers.has('aauth-requirement')).toBe(false)
  })

  it('wires both when asked, so one resource serves clients and agents', async () => {
    const headers = await challenged({
      issuer: ISSUER,
      schemes: { bearer: true, aauth: { resource: RESOURCE } },
    })
    expect(headers.get('www-authenticate')).toMatch(/^Bearer/)
    expect(headers.get('aauth-requirement')).toContain('agent-token')
  })

  it('serves AAuth alone, with no OIDC issuer to name', async () => {
    const headers = await challenged({ schemes: { aauth: { resource: RESOURCE } } })
    expect(headers.has('www-authenticate')).toBe(false)
    expect(headers.get('aauth-requirement')).toContain('agent-token')
  })

  // Misconfigurations surface at construction, so a deployment that
  // cannot authenticate anyone fails to start rather than failing
  // every request.
  it('throws when Bearer is enabled without an issuer', () => {
    expect(() => createAuth({ schemes: { bearer: true } })).toThrow(/requires an `issuer`/)
  })

  it('throws when every scheme is disabled', () => {
    expect(() => createAuth({ issuer: ISSUER, schemes: { bearer: false } })).toThrow(
      /no schemes/,
    )
  })
})
