import * as decaf448 from 'decaf448';
import {
  Decaf448Error,
  ELEMENT_LEN,
  Element,
  KeyPair,
  Keypair,
  PUBLIC_KEY_LEN,
  PublicKey,
  SCALAR_LEN,
  SECRET_KEY_LEN,
  Scalar,
  SecretKey,
  TWEAK_LEN,
  Tweak,
  WIDE_SCALAR_LEN,
  ctEq,
  ctIsZero,
  orderPublicKeys,
  sortPublicKeys,
  zeroize,
} from 'decaf448';
import * as wasm from './_wasm.js';
import * as bip32 from './bip32.js';
import { ErrorCode, Schnorr448Error } from './error.js';
import * as musig2 from './musig2.js';
import * as schnorr from './schnorr.js';

export const keys = Object.freeze({
  KeyPair,
  Keypair,
  PUBLIC_KEY_LEN,
  PublicKey,
  SECRET_KEY_LEN,
  SecretKey,
  TWEAK_LEN,
  Tweak,
  orderPublicKeys,
  sortPublicKeys,
});

export { bip32, decaf448, musig2, schnorr };

export function initSync(wasmSource) {
  wasm.initSync(wasmSource);
}

export function isInitialized() {
  return wasm.isInitialized();
}

export {
  Decaf448Error,
  ELEMENT_LEN,
  Element,
  ErrorCode,
  KeyPair,
  Keypair,
  PUBLIC_KEY_LEN,
  PublicKey,
  SCALAR_LEN,
  SECRET_KEY_LEN,
  Scalar,
  Schnorr448Error,
  SecretKey,
  TWEAK_LEN,
  Tweak,
  WIDE_SCALAR_LEN,
  ctEq,
  ctIsZero,
  orderPublicKeys,
  sortPublicKeys,
  zeroize,
};

export {
  AUX_RAND_LEN,
  DIGEST_LEN,
  SIGNATURE_LEN,
  Signature,
  sign,
  verify,
  verifyRaw,
} from './schnorr.js';

export {
  CHAIN_CODE_LEN,
  ChainCode,
  ChildIndex,
  EXTENDED_KEY_LEN,
  ExtendedPublicKey,
  ExtendedSecretKey,
  HARDENED_BIT,
  MIN_SEED_LEN,
  Xprv,
  Xpub,
  deriveChildPublic,
  deriveChildPublicWithTweak,
  deriveChildSecret,
  derivePath,
  derivePathStr,
  masterFromSeed,
  toExtendedPublic,
} from './bip32.js';

export {
  AGGNONCE_LEN,
  AggNonce,
  KEYAGG_CTX_LEN,
  KeyAggContext,
  PARTIAL_SIG_LEN,
  PUBNONCE_LEN,
  PartialSignature,
  PubNonce,
  SECNONCE_LEN,
  SESSION_LEN,
  SESSION_RAND_LEN,
  SecNonce,
  Session,
  counterNonceGen,
  deterministicSign,
  keyAgg,
  nonceAgg,
  nonceGen,
  sortPubkeys,
} from './musig2.js';
