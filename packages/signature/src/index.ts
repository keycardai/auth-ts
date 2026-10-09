export { SignatureError, type SignatureErrorShape, isSignatureError } from "./errors.js";
export { type HwkOptions, type HwkProof, hwk } from "./schemes/hwk.js";
export { type JwtOptions, type JwtProof, jwt } from "./schemes/jwt.js";
export {
  ACCEPTED_SIGNATURE_ALGORITHMS,
  type PublicJsonWebKey,
  REQUIRED_COMPONENTS,
  REQUIRED_COMPONENTS_BODYLESS,
  type SignatureSchemeOptions,
  type SignatureVerifyContext,
  signature,
  type VerifiedKeyScheme,
} from "./signature.js";
