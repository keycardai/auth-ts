import { VerifyRejection } from '@keycardai/auth'
import type {
  Challenge,
  Scheme,
  SchemeResult,
  Verified,
  VerifyContext,
} from '@keycardai/auth'

const BASIC_PATTERN = /^Basic(?:\s+(.*))?$/i

export type BasicVerify<TSubject, TContext = void> = (
  username: string,
  password: string,
  ctx: VerifyContext,
) => Promise<Verified<TSubject, TContext>>

export type BasicOptions<TSubject, TContext = void> = {
  realm?: string
  charset?: 'UTF-8'
  verify: BasicVerify<TSubject, TContext>
}

export function basic<TSubject, TContext = void>(
  options: BasicOptions<TSubject, TContext>,
): Scheme<TSubject, TContext> {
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

      let verified: Verified<TSubject, TContext>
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

      return toSuccess<TSubject, TContext>(verified)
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

function toSuccess<TSubject, TContext>(
  verified: TSubject | { subject: TSubject; context?: TContext },
): SchemeResult<TSubject, TContext> {
  if (isRichVerified<TSubject, TContext>(verified)) {
    return verified.context === undefined
      ? { status: 'success', subject: verified.subject }
      : {
          status: 'success',
          subject: verified.subject,
          context: verified.context,
        }
  }
  return { status: 'success', subject: verified }
}

function isRichVerified<TSubject, TContext>(
  v: TSubject | { subject: TSubject; context?: TContext },
): v is { subject: TSubject; context?: TContext } {
  return typeof v === 'object' && v !== null && 'subject' in v
}
