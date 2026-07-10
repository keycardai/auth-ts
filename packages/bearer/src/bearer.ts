import { VerifyRejection } from '@keycardai/authenticate'
import type {
  Challenge,
  Scheme,
  SchemeResult,
  Verified,
  VerifyContext,
} from '@keycardai/authenticate'

const BEARER_PATTERN = /^Bearer(?:\s+(.*))?$/i

export type BearerVerify<TSubject, TMetadata = void> = (
  token: string,
  ctx: VerifyContext,
) => Promise<Verified<TSubject, TMetadata>>

export type BearerOptions<TSubject, TMetadata = void> = {
  realm?: string
  verify: BearerVerify<TSubject, TMetadata>
}

export function bearer<TSubject, TMetadata = void>(
  options: BearerOptions<TSubject, TMetadata>,
): Scheme<TSubject, TMetadata> {
  const baseParams: Record<string, string> = options.realm
    ? { realm: options.realm }
    : {}

  const noCredentialsChallenge: Challenge = {
    scheme: 'Bearer',
    ...(Object.keys(baseParams).length > 0 ? { params: baseParams } : {}),
  }

  return {
    async authenticate(req) {
      const header = req.headers.get('authorization')
      const match = header ? BEARER_PATTERN.exec(header) : null
      if (!match) {
        return {
          status: 'fail',
          challenge: noCredentialsChallenge,
          cause: 'no-credentials',
        }
      }

      const token = (match[1] ?? '').trim()
      if (token.length === 0) {
        return {
          status: 'fail',
          challenge: invalidTokenChallenge(baseParams),
          cause: 'invalid-credentials',
        }
      }

      let verified: Verified<TSubject, TMetadata>
      try {
        verified = await options.verify(token, { req })
      } catch (err) {
        if (err instanceof VerifyRejection) {
          return {
            status: 'fail',
            challenge: invalidTokenChallenge(baseParams),
            cause: err.failCause ?? 'invalid-credentials',
          }
        }
        throw err
      }

      if (verified === null) {
        return {
          status: 'fail',
          challenge: invalidTokenChallenge(baseParams),
          cause: 'invalid-credentials',
        }
      }

      return toSuccess<TSubject, TMetadata>(verified)
    },

    challengeForAuthorizationError(err) {
      const params: Record<string, string> = {
        ...baseParams,
        error: 'insufficient_scope',
      }
      const requiredScope = err.reason.requiredScope
      if (requiredScope && requiredScope.length > 0) {
        params.scope = requiredScope.join(' ')
      }
      return { scheme: 'Bearer', params }
    },
  }
}

function invalidTokenChallenge(
  baseParams: Record<string, string>,
): Challenge {
  return {
    scheme: 'Bearer',
    params: { ...baseParams, error: 'invalid_token' },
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
