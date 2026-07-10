import { VerifyRejection } from '@keycardai/authenticate'
import type {
  Challenge,
  Scheme,
  SchemeResult,
  Verified,
  VerifyContext,
} from '@keycardai/authenticate'

const BASIC_PATTERN = /^Basic(?:\s+(.*))?$/i

export type BasicVerify<TSubject, TMetadata = void> = (
  username: string,
  password: string,
  ctx: VerifyContext,
) => Promise<Verified<TSubject, TMetadata>>

export type BasicOptions<TSubject, TMetadata = void> = {
  realm?: string
  charset?: 'UTF-8'
  verify: BasicVerify<TSubject, TMetadata>
}

export function basic<TSubject, TMetadata = void>(
  options: BasicOptions<TSubject, TMetadata>,
): Scheme<TSubject, TMetadata> {
  const baseParams: Record<string, string> = {}
  if (options.realm) baseParams.realm = options.realm
  if (options.charset) baseParams.charset = options.charset

  const defaultChallenge: Challenge = {
    scheme: 'Basic',
    ...(Object.keys(baseParams).length > 0 ? { params: baseParams } : {}),
  }

  return {
    async authenticate(req) {
      const header = req.headers.get('authorization')
      const match = header ? BASIC_PATTERN.exec(header) : null
      if (!match) {
        return {
          status: 'fail',
          challenge: defaultChallenge,
          cause: 'no-credentials',
        }
      }

      const encoded = (match[1] ?? '').trim()
      if (encoded.length === 0) {
        return {
          status: 'fail',
          challenge: defaultChallenge,
          cause: 'invalid-credentials',
        }
      }

      const decoded = safeDecodeUtf8Base64(encoded)
      if (decoded === null) {
        return {
          status: 'fail',
          challenge: defaultChallenge,
          cause: 'invalid-credentials',
        }
      }

      const separatorIdx = decoded.indexOf(':')
      if (separatorIdx === -1) {
        return {
          status: 'fail',
          challenge: defaultChallenge,
          cause: 'invalid-credentials',
        }
      }

      const username = decoded.slice(0, separatorIdx)
      const password = decoded.slice(separatorIdx + 1)

      let verified: Verified<TSubject, TMetadata>
      try {
        verified = await options.verify(username, password, { req })
      } catch (err) {
        if (err instanceof VerifyRejection) {
          return {
            status: 'fail',
            challenge: defaultChallenge,
            cause: err.failCause ?? 'invalid-credentials',
          }
        }
        throw err
      }

      if (verified === null) {
        return {
          status: 'fail',
          challenge: defaultChallenge,
          cause: 'invalid-credentials',
        }
      }

      return toSuccess<TSubject, TMetadata>(verified)
    },
  }
}

function safeDecodeUtf8Base64(encoded: string): string | null {
  try {
    const binary = atob(encoded)
    const bytes = new Uint8Array(binary.length)
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i)
    }
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes)
  } catch {
    return null
  }
}

function toSuccess<TSubject, TMetadata>(
  verified: TSubject | { subject: TSubject; metadata?: TMetadata },
): SchemeResult<TSubject, TMetadata> {
  if (isRichVerified<TSubject, TMetadata>(verified)) {
    return verified.metadata === undefined
      ? { status: 'success', subject: verified.subject }
      : {
          status: 'success',
          subject: verified.subject,
          metadata: verified.metadata,
        }
  }
  return { status: 'success', subject: verified }
}

function isRichVerified<TSubject, TMetadata>(
  v: TSubject | { subject: TSubject; metadata?: TMetadata },
): v is { subject: TSubject; metadata?: TMetadata } {
  return typeof v === 'object' && v !== null && 'subject' in v
}
