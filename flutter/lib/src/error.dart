import 'package:decaf448/decaf448.dart';

import 'ffi.dart';

/// Machine-readable error codes for all [Schnorr448Exception] variants.
enum Schnorr448ErrorCode {
  invalidSecretKey,
  invalidPublicKey,
  invalidSignature,
  verificationFailed,
  invalidSeed,
  hardenedPublicDerivation,
  derivationFailed,
  invalidSignerCount,
  invalidNonce,
  invalidContext,
  invalidPartialSig,
  invalidExtraInput,
  invalidTweak,
  invalidScalar,
  invalidElement,
  invalidLength,
  invalidHex,
  invalidChildIndex,
}

/// Sealed exception hierarchy thrown by Schnorr, BIP-32, and MuSig2* operations.
///
/// Extends [Decaf448Exception] so callers can catch [Decaf448Exception] uniformly
/// across core group/key operations and protocol operations, while preserving
/// exhaustive `switch (e)` matching on [Schnorr448Exception].
sealed class Schnorr448Exception extends Decaf448Exception {
  final Schnorr448ErrorCode schnorrCode;

  const Schnorr448Exception(
    this.schnorrCode,
    Decaf448ErrorCode coreCode,
    String message,
  ) : super(coreCode, message);

  /// Maps a negative `schnorr448_status_t` C ABI status code to a typed [Schnorr448Exception].
  factory Schnorr448Exception.fromProtoStatus(
    int rc, {
    bool keyIsPublic = false,
  }) {
    switch (rc) {
      case schnorr448ErrInvalidKey:
        return keyIsPublic
            ? const Schnorr448InvalidPublicKeyException()
            : const Schnorr448InvalidSecretKeyException();
      case schnorr448ErrInvalidSig:
        return const InvalidSignatureException();
      case schnorr448ErrVerifyFailed:
        return const VerificationFailedException();
      case schnorr448ErrInvalidSeed:
        return const InvalidSeedException();
      case schnorr448ErrHardenedPub:
        return const HardenedPublicDerivationException();
      case schnorr448ErrDerivation:
        return const DerivationFailedException();
      case schnorr448ErrInvalidSignerCount:
        return const InvalidSignerCountException();
      case schnorr448ErrInvalidNonce:
        return const InvalidNonceException();
      case schnorr448ErrInvalidContext:
        return const InvalidContextException();
      case schnorr448ErrInvalidPartialSig:
        return const InvalidPartialSigException();
      case schnorr448ErrInvalidExtraIn:
        return const InvalidExtraInputException();
      case schnorr448ErrInvalidTweak:
        return const Schnorr448InvalidTweakException();
      case decaf448ErrInvalidScalar:
        return const Schnorr448InvalidScalarException();
      case decaf448ErrInvalidElement:
        return const Schnorr448InvalidElementException();
      default:
        throw StateError('Unexpected libschnorr448 status code: $rc');
    }
  }

  @override
  String toString() => 'Schnorr448Exception(${schnorrCode.name}): $message';
}

/// Secret key is zero, `>= l`, or zeroized during a protocol operation.
final class Schnorr448InvalidSecretKeyException extends Schnorr448Exception {
  const Schnorr448InvalidSecretKeyException([
    String message = 'Invalid Decaf448 secret key (zero or non-canonical >= l)',
  ]) : super(
         Schnorr448ErrorCode.invalidSecretKey,
         Decaf448ErrorCode.invalidSecretKey,
         message,
       );

  @override
  bool operator ==(Object other) =>
      other is Schnorr448InvalidSecretKeyException;

  @override
  int get hashCode => Schnorr448ErrorCode.invalidSecretKey.hashCode;
}

/// Public key is non-canonical or equals the identity element during a protocol operation.
final class Schnorr448InvalidPublicKeyException extends Schnorr448Exception {
  const Schnorr448InvalidPublicKeyException([
    String message =
        'Invalid Decaf448 public key (non-canonical or identity element)',
  ]) : super(
         Schnorr448ErrorCode.invalidPublicKey,
         Decaf448ErrorCode.invalidPublicKey,
         message,
       );

  @override
  bool operator ==(Object other) =>
      other is Schnorr448InvalidPublicKeyException;

  @override
  int get hashCode => Schnorr448ErrorCode.invalidPublicKey.hashCode;
}

/// Signature has a non-canonical `R` encoding or scalar `s >= l`.
final class InvalidSignatureException extends Schnorr448Exception {
  const InvalidSignatureException([
    String message =
        'Invalid Schnorr signature encoding (non-canonical R or s >= l)',
  ]) : super(
         Schnorr448ErrorCode.invalidSignature,
         Decaf448ErrorCode.invalidElement,
         message,
       );

  @override
  bool operator ==(Object other) => other is InvalidSignatureException;

  @override
  int get hashCode => Schnorr448ErrorCode.invalidSignature.hashCode;
}

/// Schnorr or MuSig2* partial signature verification equation did not hold.
final class VerificationFailedException extends Schnorr448Exception {
  const VerificationFailedException([
    String message = 'Schnorr signature verification failed',
  ]) : super(
         Schnorr448ErrorCode.verificationFailed,
         Decaf448ErrorCode.invalidPublicKey,
         message,
       );

  @override
  bool operator ==(Object other) => other is VerificationFailedException;

  @override
  int get hashCode => Schnorr448ErrorCode.verificationFailed.hashCode;
}

/// BIP-32 master seed is shorter than 16 bytes.
final class InvalidSeedException extends Schnorr448Exception {
  const InvalidSeedException([
    String message = 'BIP-32 seed must be at least 16 bytes',
  ]) : super(
         Schnorr448ErrorCode.invalidSeed,
         Decaf448ErrorCode.invalidLength,
         message,
       );

  @override
  bool operator ==(Object other) => other is InvalidSeedException;

  @override
  int get hashCode => Schnorr448ErrorCode.invalidSeed.hashCode;
}

/// Hardened child index (`>= 0x80000000`) is not supported for public derivation.
final class HardenedPublicDerivationException extends Schnorr448Exception {
  const HardenedPublicDerivationException([
    String message =
        'Cannot derive hardened child index from extended public key',
  ]) : super(
         Schnorr448ErrorCode.hardenedPublicDerivation,
         Decaf448ErrorCode.invalidPublicKey,
         message,
       );

  @override
  bool operator ==(Object other) => other is HardenedPublicDerivationException;

  @override
  int get hashCode => Schnorr448ErrorCode.hardenedPublicDerivation.hashCode;
}

/// Derived key, aggregate key, tweaked key, or nonce cancelled to zero/identity.
final class DerivationFailedException extends Schnorr448Exception {
  const DerivationFailedException([
    String message =
        'Derived key, aggregate key, or nonce cancelled to zero/identity',
  ]) : super(
         Schnorr448ErrorCode.derivationFailed,
         Decaf448ErrorCode.invalidSecretKey,
         message,
       );

  @override
  bool operator ==(Object other) => other is DerivationFailedException;

  @override
  int get hashCode => Schnorr448ErrorCode.derivationFailed.hashCode;
}

/// Signer, nonce, or partial-signature collection is empty or exceeds `UINT32_MAX`.
final class InvalidSignerCountException extends Schnorr448Exception {
  const InvalidSignerCountException([
    String message =
        'Invalid MuSig2* signer, nonce, or partial-signature count',
  ]) : super(
         Schnorr448ErrorCode.invalidSignerCount,
         Decaf448ErrorCode.invalidLength,
         message,
       );

  @override
  bool operator ==(Object other) => other is InvalidSignerCountException;

  @override
  int get hashCode => Schnorr448ErrorCode.invalidSignerCount.hashCode;
}

/// MuSig2* nonce is non-canonical, identity (where disallowed), zeroed/reused, or pk-mismatched.
final class InvalidNonceException extends Schnorr448Exception {
  const InvalidNonceException([
    String message = 'Invalid MuSig2* nonce (non-canonical, identity, zeroed, or mismatched)',
  ]) : super(
         Schnorr448ErrorCode.invalidNonce,
         Decaf448ErrorCode.invalidElement,
         message,
       );

  @override
  bool operator ==(Object other) => other is InvalidNonceException;

  @override
  int get hashCode => Schnorr448ErrorCode.invalidNonce.hashCode;
}

/// MuSig2* `KeyAggContext` or `Session` contains non-canonical or invalid fields.
final class InvalidContextException extends Schnorr448Exception {
  const InvalidContextException([
    String message =
        'Invalid MuSig2* key-aggregation context or signing session',
  ]) : super(
         Schnorr448ErrorCode.invalidContext,
         Decaf448ErrorCode.invalidElement,
         message,
       );

  @override
  bool operator ==(Object other) => other is InvalidContextException;

  @override
  int get hashCode => Schnorr448ErrorCode.invalidContext.hashCode;
}

/// MuSig2* partial signature scalar is non-canonical (`>= l`).
final class InvalidPartialSigException extends Schnorr448Exception {
  const InvalidPartialSigException([
    String message =
        'Invalid MuSig2* partial signature scalar (non-canonical >= l)',
  ]) : super(
         Schnorr448ErrorCode.invalidPartialSig,
         Decaf448ErrorCode.invalidScalar,
         message,
       );

  @override
  bool operator ==(Object other) => other is InvalidPartialSigException;

  @override
  int get hashCode => Schnorr448ErrorCode.invalidPartialSig.hashCode;
}

/// MuSig2* `extraIn` length exceeds `UINT32_MAX`.
final class InvalidExtraInputException extends Schnorr448Exception {
  const InvalidExtraInputException([
    String message = 'MuSig2* extra_in length exceeds UINT32_MAX',
  ]) : super(
         Schnorr448ErrorCode.invalidExtraInput,
         Decaf448ErrorCode.invalidLength,
         message,
       );

  @override
  bool operator ==(Object other) => other is InvalidExtraInputException;

  @override
  int get hashCode => Schnorr448ErrorCode.invalidExtraInput.hashCode;
}

/// Additive tweak is non-canonical (`>= l`) or zeroized during a protocol operation.
final class Schnorr448InvalidTweakException extends Schnorr448Exception {
  const Schnorr448InvalidTweakException([
    String message = 'Invalid Decaf448 tweak scalar (non-canonical >= l)',
  ]) : super(
         Schnorr448ErrorCode.invalidTweak,
         Decaf448ErrorCode.invalidTweak,
         message,
       );

  @override
  bool operator ==(Object other) => other is Schnorr448InvalidTweakException;

  @override
  int get hashCode => Schnorr448ErrorCode.invalidTweak.hashCode;
}

/// Scalar is non-canonical (`>= l`).
final class Schnorr448InvalidScalarException extends Schnorr448Exception {
  const Schnorr448InvalidScalarException([
    String message = 'Invalid Decaf448 scalar (non-canonical >= l)',
  ]) : super(
         Schnorr448ErrorCode.invalidScalar,
         Decaf448ErrorCode.invalidScalar,
         message,
       );

  @override
  bool operator ==(Object other) => other is Schnorr448InvalidScalarException;

  @override
  int get hashCode => Schnorr448ErrorCode.invalidScalar.hashCode;
}

/// Group element is not a valid canonical RFC 9496 Decaf448 encoding.
final class Schnorr448InvalidElementException extends Schnorr448Exception {
  const Schnorr448InvalidElementException([
    String message = 'Invalid RFC 9496 Decaf448 element encoding',
  ]) : super(
         Schnorr448ErrorCode.invalidElement,
         Decaf448ErrorCode.invalidElement,
         message,
       );

  @override
  bool operator ==(Object other) => other is Schnorr448InvalidElementException;

  @override
  int get hashCode => Schnorr448ErrorCode.invalidElement.hashCode;
}

/// Input byte buffer length did not match the expected fixed size.
final class Schnorr448InvalidLengthException extends Schnorr448Exception {
  final int expected;
  final int actual;

  Schnorr448InvalidLengthException({
    required this.expected,
    required this.actual,
  }) : super(
         Schnorr448ErrorCode.invalidLength,
         Decaf448ErrorCode.invalidLength,
         'Expected $expected bytes, got $actual',
       );

  @override
  bool operator ==(Object other) =>
      other is Schnorr448InvalidLengthException &&
      expected == other.expected &&
      actual == other.actual;

  @override
  int get hashCode => Object.hash(expected, actual);
}

/// Hexadecimal string has invalid length or contains non-hexadecimal characters.
final class Schnorr448InvalidHexException extends Schnorr448Exception {
  const Schnorr448InvalidHexException([
    String message = 'Invalid hexadecimal string',
  ]) : super(
         Schnorr448ErrorCode.invalidHex,
         Decaf448ErrorCode.invalidHex,
         message,
       );

  @override
  bool operator ==(Object other) => other is Schnorr448InvalidHexException;

  @override
  int get hashCode => Schnorr448ErrorCode.invalidHex.hashCode;
}

/// BIP-32 child index or derivation path string is malformed or out of range (`>= 2^31`).
final class InvalidChildIndexException extends Schnorr448Exception {
  const InvalidChildIndexException([
    String message = 'Invalid BIP-32 child index or derivation path',
  ]) : super(
         Schnorr448ErrorCode.invalidChildIndex,
         Decaf448ErrorCode.invalidScalar,
         message,
       );

  @override
  bool operator ==(Object other) => other is InvalidChildIndexException;

  @override
  int get hashCode => Schnorr448ErrorCode.invalidChildIndex.hashCode;
}
