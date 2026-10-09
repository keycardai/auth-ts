import type { SignatureErrorCode } from "@hellocoop/httpsig";

/**
 * The codes the HTTP Signature Keys specification calls recoverable — "where
 * the client can retry with corrected parameters" (§5) — and so the ones it
 * sanctions 401 for. Everything else is a malformed or invalid signature,
 * which its default status describes: "typically 400 Bad Request".
 */
const RECOVERABLE_CODES: ReadonlySet<SignatureErrorCode> = new Set([
  "unsupported_algorithm",
  "unsupported_scheme",
  "invalid_input",
]);

/**
 * What a signature-channel error looks like, structurally — the shape
 * {@link SignatureError} throws in, and the shape `signature()`'s
 * challenge accepts. Matched by the registry namespace rather than by
 * class so that a profile's own token-verification errors (an AAuth
 * agent token refused against its issuer's keys, say) render on the
 * signature channel without that profile's package and this one
 * having to share a class.
 */
export type SignatureErrorShape = Error & {
  namespace: "urn:ietf:params:sig-error";
  code: SignatureErrorCode;
  status: number;
  requiredInput?: readonly string[];
};

/** Structural guard for {@link SignatureErrorShape}, safe across packages. */
export function isSignatureError(err: unknown): err is SignatureErrorShape {
  return (
    err instanceof Error &&
    (err as { namespace?: unknown }).namespace === "urn:ietf:params:sig-error" &&
    typeof (err as { code?: unknown }).code === "string" &&
    typeof (err as { status?: unknown }).status === "number"
  );
}

/**
 * A rejected signature, thrown from verification. Carries the code to report
 * in `Signature-Error` and, for an `invalid_input`, the components a
 * signature must cover.
 *
 * `status` defaults per the HTTP Signature Keys specification's §5: 400 —
 * "typically 400 Bad Request" — for a malformed or invalid signature, and
 * 401 for the {@link RECOVERABLE_CODES} it sanctions retrying with corrected
 * parameters. A profile that answers differently says so per error: AAuth
 * uses 401 for every signature failure, and the `signature` scheme's
 * `status` option is how a mount states that once. Either way the value is
 * a 4xx, which is what auth-core's structural classification reads as an
 * authentication failure rather than a crash.
 */
export class SignatureError extends Error {
  readonly status: number;
  /** The registry the codes belong to. */
  readonly namespace = "urn:ietf:params:sig-error";
  readonly code: SignatureErrorCode;
  /** Components the signature must cover, for an `invalid_input`. */
  readonly requiredInput?: string[];

  constructor(
    message: string,
    options: {
      code?: SignatureErrorCode;
      status?: number;
      requiredInput?: string[];
      cause?: unknown;
    } = {},
  ) {
    super(message, options.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = "SignatureError";
    this.code = options.code ?? "invalid_signature";
    this.status = options.status ?? (RECOVERABLE_CODES.has(this.code) ? 401 : 400);
    if (options.requiredInput) this.requiredInput = options.requiredInput;
  }
}
