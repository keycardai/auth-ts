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
