import 'dart:ffi';
import 'dart:typed_data';

import 'package:decaf448/decaf448.dart';

import 'error.dart';
import 'ffi.dart';
import 'util.dart';

/// Canonical `(R || s)` Schnorr signature length in bytes (`112`).
const int signatureLen = 112;

/// Fixed pre-hashed message digest length in bytes (`32`).
const int digestLen = 32;

/// Auxiliary randomness length in bytes (`32`).
const int auxRandLen = 32;

/// Canonical 112-byte Schnorr signature `(R || s)` over Decaf448.
///
/// Consists of a canonical 56-byte RFC 9496 Decaf448 nonce commitment `R`
/// (`bytes[0..56]`) followed by a canonical 56-byte little-endian scalar `s`
/// strictly in `[0, l - 1]` (`bytes[56..112]`).
final class Signature implements Comparable<Signature> {
  static const int len = signatureLen;

  final Uint8List _rawBytes;

  Signature._(this._rawBytes);

  /// Internal constructor from validated 112-byte signature buffer.
  factory Signature.fromValidatedBytesInternal(Uint8List rawBytes) =>
      Signature._(rawBytes);

  /// Internal read-only view of raw bytes.
  Uint8List get rawBytesInternal => _rawBytes;

  /// Validates and constructs a canonical 112-byte `(R || s)` Schnorr [Signature].
  factory Signature.fromBytes(Uint8List bytes) {
    requireExactLength(bytes, signatureLen);
    final rSlice = bytes.sublist(0, elementLen);
    final sSlice = bytes.sublist(elementLen, signatureLen);
    bool valid;
    try {
      valid =
          isValidDecaf(() => Element.validate(rSlice)) &&
          isValidDecaf(() => Scalar.validate(sSlice));
    } finally {
      zeroizeBytes(sSlice);
    }
    if (!valid) {
      throw const InvalidSignatureException();
    }
    return Signature._(Uint8List.fromList(bytes));
  }

  /// Constructs a signature from raw 56-byte `R` and `s` components, validating both.
  factory Signature.fromComponents(Uint8List r, Uint8List s) {
    requireExactLength(r, elementLen);
    requireExactLength(s, scalarLen);
    final combined = Uint8List(signatureLen);
    combined.setRange(0, elementLen, r);
    combined.setRange(elementLen, signatureLen, s);
    try {
      return Signature.fromBytes(combined);
    } finally {
      combined.fillRange(elementLen, signatureLen, 0);
    }
  }

  /// Parses and validates a signature from a 224-character hexadecimal string.
  factory Signature.fromHex(String hex) => Signature.fromBytes(
    decodeSchnorrHex(hex, signatureLen, wipeOnError: false),
  );

  /// Returns a fresh 112-byte copy of the canonical `(R || s)` signature encoding.
  Uint8List toBytes() => Uint8List.fromList(_rawBytes);

  /// Encodes this signature as lowercase hexadecimal.
  String toHex() => encodeHexLower(_rawBytes);

  /// Encodes this signature as uppercase hexadecimal.
  String toUpperHex() => encodeHexUpper(_rawBytes);

  /// Alias for [toUpperHex].
  String toHexUpper() => toUpperHex();

  /// Returns a fresh 56-byte copy of the canonical nonce commitment `R` (`bytes[0..56]`).
  Uint8List rBytes() => _rawBytes.sublist(0, elementLen);

  /// Returns a fresh 56-byte copy of the canonical response scalar `s` (`bytes[56..112]`).
  Uint8List sBytes() => _rawBytes.sublist(elementLen, signatureLen);

  /// Returns the nonce commitment `R` as a validated Decaf448 [Element].
  Element rElement() => Element.fromBytes(rBytes());

  /// Returns the response scalar `s` as an off-heap validated [Scalar].
  Scalar sScalar() {
    final rawS = sBytes();
    try {
      return Scalar.fromBytes(rawS);
    } finally {
      zeroizeBytes(rawS);
    }
  }

  bool operator <(Signature other) => compareTo(other) < 0;
  bool operator <=(Signature other) => compareTo(other) <= 0;
  bool operator >(Signature other) => compareTo(other) > 0;
  bool operator >=(Signature other) => compareTo(other) >= 0;

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) {
      return true;
    }
    if (other is! Signature) {
      return false;
    }
    return ctEq(_rawBytes, other._rawBytes);
  }

  @override
  int get hashCode => Object.hashAll(_rawBytes);

  @override
  int compareTo(Signature other) =>
      compareUnsignedLex(_rawBytes, other._rawBytes);

  @override
  String toString() => toHex();
}

Signature signSeckeyPointer(
  Pointer<Decaf448SeckeyStruct> skPtr,
  Uint8List digest,
  Uint8List? auxRand,
) {
  requireExactLength(digest, digestLen);
  if (auxRand != null) {
    requireExactLength(auxRand, auxRandLen);
  }
  return withWipedScratch((arena) {
    final digestPtr = arena.stageFixed<Schnorr448DigestStruct>(
      digest,
      digestLen,
    );
    final auxPtr = auxRand != null
        ? arena.stageFixed<Schnorr448AuxRandStruct>(auxRand, auxRandLen)
        : nullptr;
    final outSigPtr = arena.allocStruct<Schnorr448SigStruct>(signatureLen);
    final rc = Schnorr448Ffi.sign(outSigPtr, skPtr, digestPtr, auxPtr);
    if (rc != schnorr448Ok) {
      throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic: false);
    }
    return Signature._(arena.readBytes(outSigPtr, signatureLen));
  });
}

/// Produces a 112-byte hedged deterministic Schnorr [Signature] over a 32-byte
/// pre-hashed [digest] under [sk].
///
/// Passing `auxRand: null` produces the identical deterministic signature to 32 zero bytes.
Signature sign(SecretKey sk, Uint8List digest, {Uint8List? auxRand}) =>
    sk.withPointer((skPtr) => signSeckeyPointer(skPtr, digest, auxRand));

/// Produces a purely deterministic 112-byte Schnorr [Signature] (`auxRand = null`).
Signature signDeterministic(SecretKey sk, Uint8List digest) => sign(sk, digest);

/// Produces a 112-byte Schnorr [Signature] hedged with 32 bytes of [auxRand].
Signature signHedged(SecretKey sk, Uint8List digest, Uint8List auxRand) {
  requireExactLength(auxRand, auxRandLen);
  return sign(sk, digest, auxRand: auxRand);
}

/// Strictly verifies a 112-byte `(R || s)` Schnorr [Signature] over a 32-byte
/// [digest] against [pk].
void verify(PublicKey pk, Uint8List digest, Signature sig) {
  requireExactLength(digest, digestLen);
  withWipedScratch((arena) {
    final pkPtr = arena.stageFixed<Decaf448PubkeyStruct>(
      pk.toBytes(),
      publicKeyLen,
    );
    final digestPtr = arena.stageFixed<Schnorr448DigestStruct>(
      digest,
      digestLen,
    );
    final sigPtr = arena.stageFixed<Schnorr448SigStruct>(
      sig._rawBytes,
      signatureLen,
    );
    final rc = Schnorr448Ffi.verify(pkPtr, digestPtr, sigPtr);
    if (rc != schnorr448Ok) {
      throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic: true);
    }
  });
}

/// Verifies raw unparsed public key (`56` B) and signature (`112` B) byte buffers
/// over a 32-byte [digest] in a single C ABI call.
void verifyRaw(Uint8List pk, Uint8List digest, Uint8List sig) {
  requireExactLength(pk, publicKeyLen);
  requireExactLength(digest, digestLen);
  requireExactLength(sig, signatureLen);
  withWipedScratch((arena) {
    final pkPtr = arena.stageFixed<Decaf448PubkeyStruct>(pk, publicKeyLen);
    final digestPtr = arena.stageFixed<Schnorr448DigestStruct>(
      digest,
      digestLen,
    );
    final sigPtr = arena.stageFixed<Schnorr448SigStruct>(sig, signatureLen);
    final rc = Schnorr448Ffi.verify(pkPtr, digestPtr, sigPtr);
    if (rc != schnorr448Ok) {
      throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic: true);
    }
  });
}

/// Schnorr signing methods on `package:decaf448`'s [SecretKey].
extension Schnorr448SecretKeyExt on SecretKey {
  /// Signs a 32-byte pre-hashed [digest] using hedged deterministic Schnorr signing.
  Signature sign(Uint8List digest, {Uint8List? auxRand}) =>
      withPointer((skPtr) => signSeckeyPointer(skPtr, digest, auxRand));

  /// Signs a 32-byte [digest] deterministically (`auxRand = null`).
  Signature signDeterministic(Uint8List digest) => sign(digest);

  /// Signs a 32-byte [digest] hedged with 32 bytes of auxiliary randomness [auxRand].
  Signature signHedged(Uint8List digest, Uint8List auxRand) {
    requireExactLength(auxRand, auxRandLen);
    return sign(digest, auxRand: auxRand);
  }
}

/// Schnorr verification methods on `package:decaf448`'s [PublicKey].
extension Schnorr448PublicKeyExt on PublicKey {
  /// Strictly verifies a 112-byte Schnorr [sig] over a 32-byte [digest].
  void verify(Uint8List digest, Signature sig) =>
      Schnorr448.verify(this, digest, sig);
}

/// Schnorr signing & verification methods on `package:decaf448`'s [KeyPair].
extension Schnorr448KeyPairExt on KeyPair {
  /// Signs a 32-byte pre-hashed [digest] using this key pair's secret key.
  Signature sign(Uint8List digest, {Uint8List? auxRand}) {
    final sk = secretKey();
    try {
      return sk.sign(digest, auxRand: auxRand);
    } finally {
      sk.close();
    }
  }

  /// Signs a 32-byte [digest] deterministically (`auxRand = null`).
  Signature signDeterministic(Uint8List digest) => sign(digest);

  /// Signs a 32-byte [digest] hedged with 32 bytes of auxiliary randomness [auxRand].
  Signature signHedged(Uint8List digest, Uint8List auxRand) {
    requireExactLength(auxRand, auxRandLen);
    return sign(digest, auxRand: auxRand);
  }

  /// Strictly verifies a 112-byte Schnorr [sig] over [digest] against this key pair's public key.
  void verify(Uint8List digest, Signature sig) =>
      Schnorr448.verify(publicKey(), digest, sig);
}

/// Static namespace providing top-level Schnorr signing and verification helpers.
abstract final class Schnorr448 {
  static Signature sign(SecretKey sk, Uint8List digest, {Uint8List? auxRand}) =>
      sk.withPointer((skPtr) => signSeckeyPointer(skPtr, digest, auxRand));

  static void verify(PublicKey pk, Uint8List digest, Signature sig) {
    requireExactLength(digest, digestLen);
    withWipedScratch((arena) {
      final pkPtr = arena.stageFixed<Decaf448PubkeyStruct>(
        pk.toBytes(),
        publicKeyLen,
      );
      final digestPtr = arena.stageFixed<Schnorr448DigestStruct>(
        digest,
        digestLen,
      );
      final sigPtr = arena.stageFixed<Schnorr448SigStruct>(
        sig._rawBytes,
        signatureLen,
      );
      final rc = Schnorr448Ffi.verify(pkPtr, digestPtr, sigPtr);
      if (rc != schnorr448Ok) {
        throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic: true);
      }
    });
  }

  static void verifyRaw(Uint8List pk, Uint8List digest, Uint8List sig) {
    requireExactLength(pk, publicKeyLen);
    requireExactLength(digest, digestLen);
    requireExactLength(sig, signatureLen);
    withWipedScratch((arena) {
      final pkPtr = arena.stageFixed<Decaf448PubkeyStruct>(pk, publicKeyLen);
      final digestPtr = arena.stageFixed<Schnorr448DigestStruct>(
        digest,
        digestLen,
      );
      final sigPtr = arena.stageFixed<Schnorr448SigStruct>(sig, signatureLen);
      final rc = Schnorr448Ffi.verify(pkPtr, digestPtr, sigPtr);
      if (rc != schnorr448Ok) {
        throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic: true);
      }
    });
  }
}
