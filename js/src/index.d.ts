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

export {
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
  decaf448,
  orderPublicKeys,
  sortPublicKeys,
  zeroize,
};

export declare namespace keys {
  export {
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
  };
}

declare module 'decaf448' {
  interface SecretKey {
    sign(digest: Uint8Array, auxRand?: Uint8Array | null): Signature;
    signDeterministic(digest: Uint8Array): Signature;
    signHedged(digest: Uint8Array, auxRand: Uint8Array): Signature;
  }

  interface PublicKey {
    verify(digest: Uint8Array, signature: Signature): void;
  }

  interface KeyPair {
    sign(digest: Uint8Array, auxRand?: Uint8Array | null): Signature;
    signDeterministic(digest: Uint8Array): Signature;
    signHedged(digest: Uint8Array, auxRand: Uint8Array): Signature;
    verify(digest: Uint8Array, signature: Signature): void;
  }
}

export function initSync(wasmSource: BufferSource | WebAssembly.Module): void;
export function isInitialized(): boolean;

// ============================================================================
// Errors
// ============================================================================

export const ErrorCode: {
  readonly INVALID_SECRET_KEY: 'INVALID_SECRET_KEY';
  readonly INVALID_PUBLIC_KEY: 'INVALID_PUBLIC_KEY';
  readonly INVALID_SIGNATURE: 'INVALID_SIGNATURE';
  readonly VERIFICATION_FAILED: 'VERIFICATION_FAILED';
  readonly INVALID_SEED: 'INVALID_SEED';
  readonly HARDENED_PUBLIC_DERIVATION: 'HARDENED_PUBLIC_DERIVATION';
  readonly DERIVATION_FAILED: 'DERIVATION_FAILED';
  readonly INVALID_SIGNER_COUNT: 'INVALID_SIGNER_COUNT';
  readonly INVALID_NONCE: 'INVALID_NONCE';
  readonly INVALID_CONTEXT: 'INVALID_CONTEXT';
  readonly INVALID_PARTIAL_SIG: 'INVALID_PARTIAL_SIG';
  readonly INVALID_EXTRA_INPUT: 'INVALID_EXTRA_INPUT';
  readonly INVALID_TWEAK: 'INVALID_TWEAK';
  readonly INVALID_SCALAR: 'INVALID_SCALAR';
  readonly INVALID_ELEMENT: 'INVALID_ELEMENT';
  readonly INVALID_LENGTH: 'INVALID_LENGTH';
  readonly INVALID_HEX: 'INVALID_HEX';
  readonly INVALID_CHILD_INDEX: 'INVALID_CHILD_INDEX';
};

export type ErrorCodeValue = (typeof ErrorCode)[keyof typeof ErrorCode];

export class Schnorr448Error extends Decaf448Error {
  readonly code: ErrorCodeValue;
  readonly expected?: number;
  readonly actual?: number;
  constructor(
    code: ErrorCodeValue,
    messageOrDetails?: string | { message?: string; expected?: number; actual?: number },
    extraDetails?: { expected?: number; actual?: number },
  );
  static invalidLength(expected: number, actual: number): Schnorr448Error;
  static fromProtoStatus(rc: number, keyIsPublic?: boolean): Schnorr448Error;
}

// ============================================================================
// Schnorr Signatures (`schnorr.js`)
// ============================================================================

export const SIGNATURE_LEN = 112;
export const DIGEST_LEN = 32;
export const AUX_RAND_LEN = 32;

export type Digest = Uint8Array;
export type AuxRand = Uint8Array;

export class Signature {
  private constructor();
  static fromBytes(bytes: Uint8Array): Signature;
  static fromSlice(bytes: Uint8Array): Signature;
  static fromComponents(r: Uint8Array, s: Uint8Array): Signature;
  static fromHex(hex: string): Signature;
  toBytes(): Uint8Array;
  toHex(): string;
  toUpperHex(): string;
  rBytes(): Uint8Array;
  sBytes(): Uint8Array;
  rElement(): Element;
  sScalar(): Scalar;
  equals(other: unknown): boolean;
  compare(other: Signature): -1 | 0 | 1;
  toString(): string;
}

export function sign(sk: SecretKey, digest: Uint8Array, auxRand?: Uint8Array | null): Signature;
export function verify(pk: PublicKey, digest: Uint8Array, sig: Signature): void;
export function verifyRaw(pkBytes: Uint8Array, digest: Uint8Array, sigBytes: Uint8Array): void;

export declare namespace schnorr {
  export { AUX_RAND_LEN, DIGEST_LEN, SIGNATURE_LEN, Signature, sign, verify, verifyRaw };
}

// ============================================================================
// BIP-32 Hierarchical Key Derivation (`bip32.js`)
// ============================================================================

export const CHAIN_CODE_LEN = 32;
export const EXTENDED_KEY_LEN = 88;
export const MIN_SEED_LEN = 16;
export const HARDENED_BIT = 0x80000000;

export type ChildIndexLike = ChildIndex | number | string;

export class ChainCode {
  private constructor();
  static fromBytes(bytes: Uint8Array): ChainCode;
  static fromSlice(bytes: Uint8Array): ChainCode;
  static fromHex(hex: string): ChainCode;
  toBytes(): Uint8Array;
  toHex(): string;
  toUpperHex(): string;
  equals(other: unknown): boolean;
  compare(other: ChainCode): -1 | 0 | 1;
  toString(): string;
}

export class ChildIndex {
  private constructor();
  static normal(index: number): ChildIndex;
  static hardened(index: number): ChildIndex;
  static fromRaw(raw: number): ChildIndex;
  static fromString(str: string): ChildIndex;
  static parse(str: string): ChildIndex;
  toRaw(): number;
  index(): number;
  isHardened(): boolean;
  isNormal(): boolean;
  equals(other: unknown): boolean;
  compare(other: ChildIndex): -1 | 0 | 1;
  toString(): string;
}

export class ExtendedSecretKey implements Disposable {
  private constructor();
  static masterFromSeed(seed: Uint8Array): ExtendedSecretKey;
  static fromParts(seckey: SecretKey, chainCode: ChainCode): ExtendedSecretKey;
  static fromBytes(bytes: Uint8Array): ExtendedSecretKey;
  static fromSlice(bytes: Uint8Array): ExtendedSecretKey;
  static fromHex(hex: string): ExtendedSecretKey;
  toBytes(): Uint8Array;
  secretKey(): SecretKey;
  secretKeyBytes(): Uint8Array;
  chainCode(): ChainCode;
  publicKey(): PublicKey;
  toExtendedPublic(): ExtendedPublicKey;
  deriveChild(index: ChildIndexLike): ExtendedSecretKey;
  derivePath(path: Iterable<ChildIndexLike>): ExtendedSecretKey;
  derivePathStr(path: string): ExtendedSecretKey;
  sign(digest: Uint8Array, auxRand?: Uint8Array | null): Signature;
  signDeterministic(digest: Uint8Array): Signature;
  signHedged(digest: Uint8Array, auxRand: Uint8Array): Signature;
  clone(): ExtendedSecretKey;
  equals(other: unknown): boolean;
  zeroize(): void;
  [Symbol.dispose](): void;
  toString(): 'ExtendedSecretKey([REDACTED])';
}

export type Xprv = ExtendedSecretKey;
export const Xprv: typeof ExtendedSecretKey;

export type DerivedXpubWithTweak = [ExtendedPublicKey, Tweak] & {
  readonly xpub: ExtendedPublicKey;
  readonly tweak: Tweak;
};

export class ExtendedPublicKey {
  private constructor();
  static fromExtendedSecret(xprv: ExtendedSecretKey): ExtendedPublicKey;
  static fromParts(pubkey: PublicKey, chainCode: ChainCode): ExtendedPublicKey;
  static fromBytes(bytes: Uint8Array): ExtendedPublicKey;
  static fromSlice(bytes: Uint8Array): ExtendedPublicKey;
  static fromHex(hex: string): ExtendedPublicKey;
  toBytes(): Uint8Array;
  toHex(): string;
  toUpperHex(): string;
  publicKey(): PublicKey;
  publicKeyBytes(): Uint8Array;
  chainCode(): ChainCode;
  deriveChild(index: ChildIndexLike): ExtendedPublicKey;
  deriveChildWithTweak(index: ChildIndexLike): DerivedXpubWithTweak;
  derivePath(path: Iterable<ChildIndexLike>): ExtendedPublicKey;
  derivePathStr(path: string): ExtendedPublicKey;
  verify(digest: Uint8Array, signature: Signature): void;
  equals(other: unknown): boolean;
  compare(other: ExtendedPublicKey): -1 | 0 | 1;
  toString(): string;
}

export type Xpub = ExtendedPublicKey;
export const Xpub: typeof ExtendedPublicKey;

export function masterFromSeed(seed: Uint8Array): ExtendedSecretKey;
export function toExtendedPublic(xprv: ExtendedSecretKey): ExtendedPublicKey;
export function deriveChildSecret(
  parent: ExtendedSecretKey,
  index: ChildIndexLike,
): ExtendedSecretKey;
export function deriveChildPublic(
  parent: ExtendedPublicKey,
  index: ChildIndexLike,
): ExtendedPublicKey;
export function deriveChildPublicWithTweak(
  parent: ExtendedPublicKey,
  index: ChildIndexLike,
): DerivedXpubWithTweak;
export function derivePath(
  key: ExtendedSecretKey,
  path: Iterable<ChildIndexLike>,
): ExtendedSecretKey;
export function derivePath(
  key: ExtendedPublicKey,
  path: Iterable<ChildIndexLike>,
): ExtendedPublicKey;
export function derivePathStr(key: ExtendedSecretKey, path: string): ExtendedSecretKey;
export function derivePathStr(key: ExtendedPublicKey, path: string): ExtendedPublicKey;

export declare namespace bip32 {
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
  };
}

// ============================================================================
// MuSig2* (BIP-0327) Two-Round Multi-Signatures (`musig2.js`)
// ============================================================================

export const SESSION_RAND_LEN = 32;
export const SECNONCE_LEN = 168;
export const PUBNONCE_LEN = 112;
export const AGGNONCE_LEN = 112;
export const PARTIAL_SIG_LEN = 56;
export const KEYAGG_CTX_LEN = 200;
export const SESSION_LEN = 368;

export class SecNonce implements Disposable {
  private constructor();
  publicKey(): PublicKey;
  isConsumed(): boolean;
  readonly consumed: boolean;
  zeroize(): void;
  [Symbol.dispose](): void;
  toString(): 'SecNonce([REDACTED])';
}

export class PubNonce {
  private constructor();
  static fromBytes(bytes: Uint8Array): PubNonce;
  static fromSlice(bytes: Uint8Array): PubNonce;
  static fromHex(hex: string): PubNonce;
  toBytes(): Uint8Array;
  toHex(): string;
  toUpperHex(): string;
  equals(other: unknown): boolean;
  compare(other: PubNonce): -1 | 0 | 1;
  toString(): string;
}

export class AggNonce {
  private constructor();
  static fromBytes(bytes: Uint8Array): AggNonce;
  static fromSlice(bytes: Uint8Array): AggNonce;
  static fromHex(hex: string): AggNonce;
  toBytes(): Uint8Array;
  toHex(): string;
  toUpperHex(): string;
  equals(other: unknown): boolean;
  compare(other: AggNonce): -1 | 0 | 1;
  toString(): string;
}

export class PartialSignature {
  private constructor();
  static fromBytes(bytes: Uint8Array): PartialSignature;
  static fromSlice(bytes: Uint8Array): PartialSignature;
  static fromHex(hex: string): PartialSignature;
  toBytes(): Uint8Array;
  toHex(): string;
  toUpperHex(): string;
  equals(other: unknown): boolean;
  compare(other: PartialSignature): -1 | 0 | 1;
  toString(): string;
}

export class KeyAggContext {
  private constructor();
  static aggregate(pubkeys: readonly PublicKey[]): KeyAggContext;
  static fromBytes(bytes: Uint8Array): KeyAggContext;
  static fromSlice(bytes: Uint8Array): KeyAggContext;
  static fromHex(hex: string): KeyAggContext;
  applyTweak(tweak: Tweak): KeyAggContext;
  aggregatePublicKey(): PublicKey;
  tweakAcc(): Tweak;
  keyaggListHash(): Uint8Array;
  secondKeyBytes(): Uint8Array;
  startSession(aggnonce: AggNonce, digest: Uint8Array): Session;
  toBytes(): Uint8Array;
  toHex(): string;
  equals(other: unknown): boolean;
  toString(): string;
}

export class Session {
  constructor(ctx: KeyAggContext, aggnonce: AggNonce, digest: Uint8Array);
  static new(ctx: KeyAggContext, aggnonce: AggNonce, digest: Uint8Array): Session;
  static init(ctx: KeyAggContext, aggnonce: AggNonce, digest: Uint8Array): Session;
  keyaggContext(): KeyAggContext;
  nonceCoeff(): Scalar;
  nonceCoeffBytes(): Uint8Array;
  finalNonce(): PublicKey;
  finalNonceBytes(): Uint8Array;
  challenge(): Scalar;
  challengeBytes(): Uint8Array;
  partialSign(secnonce: SecNonce, sk: SecretKey): PartialSignature;
  partialVerify(psig: PartialSignature, pubnonce: PubNonce, pk: PublicKey): void;
  aggregatePartialSigs(psigs: readonly PartialSignature[]): Signature;
  partialSigAgg(psigs: readonly PartialSignature[]): Signature;
  toBytes(): Uint8Array;
  equals(other: unknown): boolean;
  toString(): string;
}

export interface NonceGenOptions {
  readonly seckey?: SecretKey | null;
  readonly aggPubkey?: PublicKey | null;
  readonly digest?: Uint8Array | null;
  readonly extraIn?: Uint8Array | null;
}

export type NoncePair = [SecNonce, PubNonce] & {
  readonly secnonce: SecNonce;
  readonly pubnonce: PubNonce;
};

export type DeterministicSignResult = [PubNonce, PartialSignature] & {
  readonly pubnonce: PubNonce;
  readonly partialSig: PartialSignature;
};

export function sortPubkeys(pubkeys: PublicKey[]): PublicKey[];
export function keyAgg(pubkeys: readonly PublicKey[]): KeyAggContext;
export function nonceGen(
  sessionRand: Uint8Array,
  pk: PublicKey,
  opts?: NonceGenOptions,
): NoncePair;
export function counterNonceGen(
  counter: bigint | number,
  sk: SecretKey,
  pk: PublicKey,
  aggPubkey?: PublicKey | NonceGenOptions | null,
  digest?: Uint8Array | null,
  extraIn?: Uint8Array | null,
): NoncePair;
export function nonceAgg(pubnonces: readonly PubNonce[]): AggNonce;
export function deterministicSign(
  sk: SecretKey,
  aggOtherNonce: AggNonce,
  pubkeys: readonly PublicKey[],
  tweaks: readonly Tweak[] | null | undefined,
  digest: Uint8Array,
  auxRand?: Uint8Array | null,
): DeterministicSignResult;

export declare namespace musig2 {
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
  };
}
