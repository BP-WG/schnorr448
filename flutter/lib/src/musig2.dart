import 'dart:ffi';
import 'dart:typed_data';

import 'package:decaf448/decaf448.dart';

import 'error.dart';
import 'ffi.dart';
import 'schnorr.dart';
import 'util.dart';

/// Caller-supplied fresh MuSig2* session randomness length in bytes (`32`).
const int sessionRandLen = 32;

/// Single-use MuSig2* secret nonce length in bytes (`168`).
const int secNonceLen = 168;

/// Individual signer MuSig2* public nonce length in bytes (`112`).
const int pubNonceLen = 112;

/// Aggregated MuSig2* public nonce length in bytes (`112`).
const int aggNonceLen = 112;

/// MuSig2* partial signature scalar length in bytes (`56`).
const int partialSigLen = 56;

/// Cached MuSig2* key-aggregation context length in bytes (`200`).
const int keyAggCtxLen = 200;

/// Cached MuSig2* signing session length in bytes (`368`).
const int sessionLen = 368;

/// Single-use MuSig2* secret nonce `(k1, k2, pk)` bound to a signer's public key.
///
/// Backed directly by an off-heap 168-byte [SecretPointer]. Exposes neither
/// `copy()` nor `toBytes()`, redacts [toString], and enforces single-use semantics:
/// [Session.partialSign] unconditionally wipes and frees the native buffer on BOTH
/// success and error paths, and any subsequent attempt to sign (including after
/// [close]/[dispose]) fails immediately with [InvalidNonceException].
final class SecNonce {
  final SecretPointer _secret;
  final PublicKey _boundPublicKey;
  bool _consumed = false;

  SecNonce._(this._secret, this._boundPublicKey);

  /// Returns the signer [PublicKey] bound to this secret nonce at generation time.
  PublicKey publicKey() => _boundPublicKey;

  /// Whether this secret nonce has been consumed or zeroized.
  bool get isClosed => _consumed || _secret.isClosed;

  PartialSignature _consumeForPartialSign(
    PartialSignature Function(Pointer<Schnorr448Musig2SecnonceStruct> snPtr)
    block,
  ) {
    if (_consumed || _secret.isClosed) {
      _secret.close();
      throw const InvalidNonceException();
    }
    _consumed = true;
    try {
      return _secret.withPointer(
        () => const InvalidNonceException(),
        (ptr) => block(ptr.cast<Schnorr448Musig2SecnonceStruct>()),
      );
    } finally {
      _secret.close();
    }
  }

  /// Deterministically wipes this secret nonce's off-heap memory via `decaf448_zeroize`.
  void zeroize() {
    _consumed = true;
    _secret.zeroize();
  }

  /// Alias for [zeroize].
  void close() => zeroize();

  /// Flutter-idiomatic alias for [zeroize].
  void dispose() => zeroize();

  @override
  String toString() =>
      isClosed ? 'SecNonce([ZEROIZED])' : 'SecNonce([REDACTED])';
}

/// Individual signer 112-byte MuSig2* public nonce `R1 || R2`.
final class PubNonce implements Comparable<PubNonce> {
  static const int len = pubNonceLen;

  final Uint8List _rawBytes;

  PubNonce._(this._rawBytes);

  /// Validates and constructs a [PubNonce] from 112 bytes (`R1 || R2`).
  /// Rejects non-canonical encodings or identity components with [InvalidNonceException].
  factory PubNonce.fromBytes(Uint8List bytes) {
    requireExactLength(bytes, pubNonceLen);
    final valid =
        isValidDecaf(
          () => PublicKey.validate(bytes.sublist(0, publicKeyLen)),
        ) &&
        isValidDecaf(
          () => PublicKey.validate(bytes.sublist(publicKeyLen, pubNonceLen)),
        );
    if (!valid) {
      throw const InvalidNonceException();
    }
    return PubNonce._(Uint8List.fromList(bytes));
  }

  /// Parses and validates a [PubNonce] from a 224-character hexadecimal string.
  factory PubNonce.fromHex(String hex) => PubNonce.fromBytes(
    decodeSchnorrHex(hex, pubNonceLen, wipeOnError: false),
  );

  /// Returns a fresh 112-byte copy of the canonical `(R1 || R2)` encoding.
  Uint8List toBytes() => Uint8List.fromList(_rawBytes);

  /// Encodes this public nonce as lowercase hexadecimal.
  String toHex() => encodeHexLower(_rawBytes);

  /// Encodes this public nonce as uppercase hexadecimal.
  String toUpperHex() => encodeHexUpper(_rawBytes);

  /// Alias for [toUpperHex].
  String toHexUpper() => toUpperHex();

  bool operator <(PubNonce other) => compareTo(other) < 0;
  bool operator <=(PubNonce other) => compareTo(other) <= 0;
  bool operator >(PubNonce other) => compareTo(other) > 0;
  bool operator >=(PubNonce other) => compareTo(other) >= 0;

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) {
      return true;
    }
    if (other is! PubNonce) {
      return false;
    }
    return ctEq(_rawBytes, other._rawBytes);
  }

  @override
  int get hashCode => Object.hashAll(_rawBytes);

  @override
  int compareTo(PubNonce other) =>
      compareUnsignedLex(_rawBytes, other._rawBytes);

  @override
  String toString() => toHex();
}

/// Aggregated 112-byte MuSig2* public nonce `R1 || R2`.
///
/// Per BIP-0327 (`cbytes_ext` / `cpoint_ext`), either component may be the
/// canonical identity element (`Uint8List(56)`).
final class AggNonce implements Comparable<AggNonce> {
  static const int len = aggNonceLen;

  final Uint8List _rawBytes;

  AggNonce._(this._rawBytes);

  /// Validates and constructs an [AggNonce] from 112 bytes (`R1 || R2`),
  /// permitting canonical identity components (`Uint8List(56)`).
  factory AggNonce.fromBytes(Uint8List bytes) {
    requireExactLength(bytes, aggNonceLen);
    final valid =
        isValidDecaf(() => Element.validate(bytes.sublist(0, elementLen))) &&
        isValidDecaf(
          () => Element.validate(bytes.sublist(elementLen, aggNonceLen)),
        );
    if (!valid) {
      throw const InvalidNonceException();
    }
    return AggNonce._(Uint8List.fromList(bytes));
  }

  /// Parses and validates an [AggNonce] from a 224-character hexadecimal string.
  factory AggNonce.fromHex(String hex) => AggNonce.fromBytes(
    decodeSchnorrHex(hex, aggNonceLen, wipeOnError: false),
  );

  /// Returns a fresh 112-byte copy of the canonical `(R1 || R2)` encoding.
  Uint8List toBytes() => Uint8List.fromList(_rawBytes);

  /// Encodes this aggregated nonce as lowercase hexadecimal.
  String toHex() => encodeHexLower(_rawBytes);

  /// Encodes this aggregated nonce as uppercase hexadecimal.
  String toUpperHex() => encodeHexUpper(_rawBytes);

  /// Alias for [toUpperHex].
  String toHexUpper() => toUpperHex();

  bool operator <(AggNonce other) => compareTo(other) < 0;
  bool operator <=(AggNonce other) => compareTo(other) <= 0;
  bool operator >(AggNonce other) => compareTo(other) > 0;
  bool operator >=(AggNonce other) => compareTo(other) >= 0;

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) {
      return true;
    }
    if (other is! AggNonce) {
      return false;
    }
    return ctEq(_rawBytes, other._rawBytes);
  }

  @override
  int get hashCode => Object.hashAll(_rawBytes);

  @override
  int compareTo(AggNonce other) =>
      compareUnsignedLex(_rawBytes, other._rawBytes);

  @override
  String toString() => toHex();
}

/// Canonical 56-byte MuSig2* partial signature scalar `s_i` strictly in `[0, l - 1]`.
final class PartialSignature implements Comparable<PartialSignature> {
  static const int len = partialSigLen;

  final Uint8List _rawBytes;

  PartialSignature._(this._rawBytes);

  /// Validates and constructs a [PartialSignature] from 56 little-endian bytes.
  factory PartialSignature.fromBytes(Uint8List bytes) {
    requireExactLength(bytes, partialSigLen);
    if (!isValidDecaf(() => Scalar.validate(bytes))) {
      throw const InvalidPartialSigException();
    }
    return PartialSignature._(Uint8List.fromList(bytes));
  }

  /// Parses and validates a [PartialSignature] from a 112-character hexadecimal string.
  factory PartialSignature.fromHex(String hex) => PartialSignature.fromBytes(
    decodeSchnorrHex(hex, partialSigLen, wipeOnError: false),
  );

  /// Returns a fresh 56-byte copy of the canonical little-endian scalar encoding.
  Uint8List toBytes() => Uint8List.fromList(_rawBytes);

  /// Encodes this partial signature as lowercase hexadecimal.
  String toHex() => encodeHexLower(_rawBytes);

  /// Encodes this partial signature as uppercase hexadecimal.
  String toUpperHex() => encodeHexUpper(_rawBytes);

  /// Alias for [toUpperHex].
  String toHexUpper() => toUpperHex();

  bool operator <(PartialSignature other) => compareTo(other) < 0;
  bool operator <=(PartialSignature other) => compareTo(other) <= 0;
  bool operator >(PartialSignature other) => compareTo(other) > 0;
  bool operator >=(PartialSignature other) => compareTo(other) >= 0;

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) {
      return true;
    }
    if (other is! PartialSignature) {
      return false;
    }
    return ctEq(_rawBytes, other._rawBytes);
  }

  @override
  int get hashCode => Object.hashAll(_rawBytes);

  @override
  int compareTo(PartialSignature other) =>
      compareUnsignedLex(_rawBytes, other._rawBytes);

  @override
  String toString() => toHex();
}

/// Cached 200-byte MuSig2* key-aggregation context.
final class KeyAggContext {
  static const int len = keyAggCtxLen;

  final Uint8List _rawBytes;

  KeyAggContext._(this._rawBytes);

  /// Non-interactively aggregates [pubkeys] into a [KeyAggContext].
  factory KeyAggContext.aggregate(List<PublicKey> pubkeys) => keyAgg(pubkeys);

  /// Validates and deserializes a [KeyAggContext] from its 200-byte C ABI representation.
  factory KeyAggContext.fromBytes(Uint8List bytes) {
    requireExactLength(bytes, keyAggCtxLen);
    final taccSlice = bytes.sublist(56, 112);
    final secondSlice = bytes.sublist(144, 200);
    bool valid;
    try {
      valid =
          isValidDecaf(() => PublicKey.validate(bytes.sublist(0, 56))) &&
          isValidDecaf(() => Tweak.validate(taccSlice)) &&
          (ctIsZero(secondSlice) ||
              isValidDecaf(() => PublicKey.validate(secondSlice)));
    } finally {
      zeroizeBytes(taccSlice);
    }
    if (!valid) {
      throw const InvalidContextException();
    }
    return KeyAggContext._(Uint8List.fromList(bytes));
  }

  /// Applies a plain additive [tweak] (`Q' = Q + t * G`, `tacc' = (tacc + t) mod l`).
  KeyAggContext applyTweak(Tweak tweak) => tweak.withPointer(
    (twPtr) => withWipedScratch((arena) {
      final ctxPtr = arena.stageFixed<Schnorr448Musig2KeyaggCtxStruct>(
        _rawBytes,
        keyAggCtxLen,
      );
      final outPtr = arena.allocStruct<Schnorr448Musig2KeyaggCtxStruct>(
        keyAggCtxLen,
      );
      final rc = Schnorr448Ffi.musig2ApplyTweak(outPtr, ctxPtr, twPtr);
      if (rc != schnorr448Ok) {
        throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic: true);
      }
      return KeyAggContext._(arena.readBytes(outPtr, keyAggCtxLen));
    }),
  );

  /// Returns the current (possibly tweaked) aggregate [PublicKey] `Q`.
  PublicKey aggregatePublicKey() =>
      PublicKey.fromBytes(_rawBytes.sublist(0, 56));

  /// Returns the accumulated additive [Tweak] scalar `tacc` mod `l`.
  Tweak tweakAcc() {
    final rawTacc = _rawBytes.sublist(56, 112);
    try {
      return Tweak.fromBytes(rawTacc);
    } finally {
      zeroizeBytes(rawTacc);
    }
  }

  /// Returns a fresh 32-byte copy of the tagged SHA-256 hash `L` of the participant public-key list.
  Uint8List keyaggListHash() => _rawBytes.sublist(112, 144);

  /// Returns a fresh 56-byte copy of the second distinct key (or 56 zero bytes if all keys are equal).
  Uint8List secondKeyBytes() => _rawBytes.sublist(144, 200);

  /// Initializes a cached MuSig2* signing [Session] from this context, [aggnonce], and [digest].
  Session startSession(AggNonce aggnonce, Uint8List digest) =>
      Session.init(this, aggnonce, digest);

  /// Serializes this context into its canonical 200-byte C ABI representation.
  Uint8List toBytes() => Uint8List.fromList(_rawBytes);

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) {
      return true;
    }
    if (other is! KeyAggContext) {
      return false;
    }
    return ctEq(_rawBytes, other._rawBytes);
  }

  @override
  int get hashCode => Object.hashAll(_rawBytes);

  @override
  String toString() => 'KeyAggContext(aggPubkey=${aggregatePublicKey()})';
}

/// Cached 368-byte MuSig2* signing session.
final class Session {
  static const int len = sessionLen;

  final Uint8List _rawBytes;

  Session._(this._rawBytes);

  /// Initializes a cached MuSig2* signing [Session] from [ctx], [aggnonce], and 32-byte [digest].
  factory Session(KeyAggContext ctx, AggNonce aggnonce, Uint8List digest) =>
      Session.init(ctx, aggnonce, digest);

  /// Initializes a cached MuSig2* signing [Session] from [ctx], [aggnonce], and 32-byte [digest].
  factory Session.init(KeyAggContext ctx, AggNonce aggnonce, Uint8List digest) {
    requireExactLength(digest, digestLen);
    return withWipedScratch((arena) {
      final ctxPtr = arena.stageFixed<Schnorr448Musig2KeyaggCtxStruct>(
        ctx._rawBytes,
        keyAggCtxLen,
      );
      final aggPtr = arena.stageFixed<Schnorr448Musig2AggnonceStruct>(
        aggnonce._rawBytes,
        aggNonceLen,
      );
      final digestPtr = arena.stageFixed<Schnorr448DigestStruct>(
        digest,
        digestLen,
      );
      final outPtr = arena.allocStruct<Schnorr448Musig2SessionStruct>(
        sessionLen,
      );
      final rc = Schnorr448Ffi.musig2SessionInit(
        outPtr,
        ctxPtr,
        aggPtr,
        digestPtr,
      );
      if (rc != schnorr448Ok) {
        throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic: true);
      }
      return Session._(arena.readBytes(outPtr, sessionLen));
    });
  }

  /// Returns the cached [KeyAggContext] bound to this signing session.
  KeyAggContext keyaggContext() =>
      KeyAggContext._(_rawBytes.sublist(0, keyAggCtxLen));

  /// Returns a fresh 56-byte copy of the aggregated nonce binding coefficient `b`.
  Uint8List nonceCoeffBytes() => _rawBytes.sublist(200, 256);

  /// Returns the final effective nonce commitment `R` for this signing session.
  PublicKey finalNonce() => PublicKey.fromBytes(_rawBytes.sublist(256, 312));

  /// Returns a fresh 56-byte copy of the Schnorr challenge scalar `e`.
  Uint8List challengeBytes() => _rawBytes.sublist(312, 368);

  /// Serializes this session into its 368-byte C ABI representation.
  Uint8List toBytes() => Uint8List.fromList(_rawBytes);

  /// Produces a 56-byte [PartialSignature] for this session, unconditionally consuming [secnonce].
  PartialSignature partialSign(SecNonce secnonce, SecretKey sk) =>
      secnonce._consumeForPartialSign(
        (snPtr) => sk.withPointer(
          (skPtr) => withWipedScratch((arena) {
            final outPsigPtr = arena.allocStruct<Schnorr448Musig2PsigStruct>(
              partialSigLen,
            );
            final sessionPtr = arena.stageFixed<Schnorr448Musig2SessionStruct>(
              _rawBytes,
              sessionLen,
            );
            final rc = Schnorr448Ffi.musig2PartialSign(
              outPsigPtr,
              snPtr,
              skPtr,
              sessionPtr,
            );
            if (rc != schnorr448Ok) {
              throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic: false);
            }
            return PartialSignature._(
              arena.readBytes(outPsigPtr, partialSigLen),
            );
          }),
        ),
      );

  /// Verifies an individual signer's [psig] against [pubnonce] and [pk] for this session.
  void partialVerify(PartialSignature psig, PubNonce pubnonce, PublicKey pk) {
    withWipedScratch((arena) {
      final psigPtr = arena.stageFixed<Schnorr448Musig2PsigStruct>(
        psig._rawBytes,
        partialSigLen,
      );
      final pnPtr = arena.stageFixed<Schnorr448Musig2PubnonceStruct>(
        pubnonce._rawBytes,
        pubNonceLen,
      );
      final pkPtr = arena.stageFixed<Decaf448PubkeyStruct>(
        pk.toBytes(),
        publicKeyLen,
      );
      final sessionPtr = arena.stageFixed<Schnorr448Musig2SessionStruct>(
        _rawBytes,
        sessionLen,
      );
      final rc = Schnorr448Ffi.musig2PartialVerify(
        psigPtr,
        pnPtr,
        pkPtr,
        sessionPtr,
      );
      if (rc != schnorr448Ok) {
        throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic: true);
      }
    });
  }

  /// Aggregates [psigs] for this session into a 112-byte Decaf448 Schnorr [Signature].
  Signature aggregatePartialSigs(List<PartialSignature> psigs) {
    if (psigs.isEmpty || psigs.length > 0xffffffff) {
      throw const InvalidSignerCountException();
    }
    return withWipedScratch((arena) {
      final psigsBytes = arena.allocBytes(psigs.length * partialSigLen);
      final psigsView = psigsBytes.asTypedList(psigs.length * partialSigLen);
      for (var i = 0; i < psigs.length; i++) {
        psigsView.setRange(
          i * partialSigLen,
          (i + 1) * partialSigLen,
          psigs[i]._rawBytes,
        );
      }
      final sessionPtr = arena.stageFixed<Schnorr448Musig2SessionStruct>(
        _rawBytes,
        sessionLen,
      );
      final outSigPtr = arena.allocStruct<Schnorr448SigStruct>(signatureLen);
      final rc = Schnorr448Ffi.musig2PartialSigAgg(
        outSigPtr,
        psigsBytes.cast<Schnorr448Musig2PsigStruct>(),
        psigs.length,
        sessionPtr,
      );
      if (rc != schnorr448Ok) {
        throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic: true);
      }
      return Signature.fromValidatedBytesInternal(
        arena.readBytes(outSigPtr, signatureLen),
      );
    });
  }

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) {
      return true;
    }
    if (other is! Session) {
      return false;
    }
    return ctEq(_rawBytes, other._rawBytes);
  }

  @override
  int get hashCode => Object.hashAll(_rawBytes);

  @override
  String toString() =>
      'Session(aggPubkey=${keyaggContext().aggregatePublicKey()}, finalNonce=${finalNonce()})';
}

/// Optional defense-in-depth inputs bound into [nonceGen]'s transcript.
final class NonceGenOptions {
  final SecretKey? seckey;
  final PublicKey? aggPubkey;
  final Uint8List? digest;
  final Uint8List? extraIn;

  const NonceGenOptions({
    this.seckey,
    this.aggPubkey,
    this.digest,
    this.extraIn,
  });
}

/// Sorts [pubkeys] in-place in ascending unsigned lexicographical byte order (BIP-0327 `KeySort`).
void sortPubkeys(List<PublicKey> pubkeys) {
  if (pubkeys.isEmpty || pubkeys.length > 0xffffffff) {
    throw const InvalidSignerCountException();
  }
  sortPublicKeysInPlace(pubkeys);
}

/// Non-interactively aggregates [pubkeys] into a cached [KeyAggContext].
KeyAggContext keyAgg(List<PublicKey> pubkeys) {
  if (pubkeys.isEmpty || pubkeys.length > 0xffffffff) {
    throw const InvalidSignerCountException();
  }
  return withWipedScratch((arena) {
    final pksBytes = arena.allocBytes(pubkeys.length * publicKeyLen);
    final pksView = pksBytes.asTypedList(pubkeys.length * publicKeyLen);
    for (var i = 0; i < pubkeys.length; i++) {
      pksView.setRange(
        i * publicKeyLen,
        (i + 1) * publicKeyLen,
        pubkeys[i].toBytes(),
      );
    }
    final outPtr = arena.allocStruct<Schnorr448Musig2KeyaggCtxStruct>(
      keyAggCtxLen,
    );
    final rc = Schnorr448Ffi.musig2KeyAgg(
      outPtr,
      pksBytes.cast<Decaf448PubkeyStruct>(),
      pubkeys.length,
    );
    if (rc != schnorr448Ok) {
      throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic: true);
    }
    return KeyAggContext._(arena.readBytes(outPtr, keyAggCtxLen));
  });
}

/// Applies a plain additive [tweak] to [ctx].
KeyAggContext applyTweak(KeyAggContext ctx, Tweak tweak) =>
    ctx.applyTweak(tweak);

/// Generates a fresh single-use MuSig2* `(SecNonce, PubNonce)` pair bound to [pk]
/// from caller-supplied 32-byte fresh [sessionRand] and optional defense-in-depth [opts].
(SecNonce, PubNonce) nonceGen(
  Uint8List sessionRand,
  PublicKey pk, [
  NonceGenOptions opts = const NonceGenOptions(),
]) {
  requireExactLength(sessionRand, sessionRandLen);
  final digest = opts.digest;
  if (digest != null) {
    requireExactLength(digest, digestLen);
  }
  final extra = opts.extraIn;
  if (extra != null && extra.length > 0xffffffff) {
    throw const InvalidExtraInputException();
  }

  final snSecret = SecretPointer.allocate(secNonceLen);
  var succeeded = false;
  try {
    return withWipedScratch((arena) {
      final outPnPtr = arena.allocStruct<Schnorr448Musig2PubnonceStruct>(
        pubNonceLen,
      );
      final randPtr = arena.stageFixed<Schnorr448Musig2SessionRandStruct>(
        sessionRand,
        sessionRandLen,
      );
      final pkPtr = arena.stageFixed<Decaf448PubkeyStruct>(
        pk.toBytes(),
        publicKeyLen,
      );
      final aggPk = opts.aggPubkey;
      final aggpkPtr = aggPk != null
          ? arena.stageFixed<Decaf448PubkeyStruct>(
              aggPk.toBytes(),
              publicKeyLen,
            )
          : nullptr;
      final digestPtr = digest != null
          ? arena.stageFixed<Schnorr448DigestStruct>(digest, digestLen)
          : nullptr;

      Pointer<Uint8> extraPtr = nullptr;
      var extraLen = 0;
      if (extra != null && extra.isNotEmpty) {
        extraLen = extra.length;
        extraPtr = arena.allocBytes(extraLen);
        extraPtr.asTypedList(extraLen).setAll(0, extra);
      }

      final sk = opts.seckey;
      final rc = snSecret.withPointer(() => const InvalidNonceException(), (
        snPtr,
      ) {
        final typedSn = snPtr.cast<Schnorr448Musig2SecnonceStruct>();
        if (sk != null) {
          return sk.withPointer(
            (skPtr) => Schnorr448Ffi.musig2NonceGen(
              typedSn,
              outPnPtr,
              randPtr,
              skPtr,
              pkPtr,
              aggpkPtr,
              digestPtr,
              extraPtr,
              extraLen,
            ),
          );
        }
        return Schnorr448Ffi.musig2NonceGen(
          typedSn,
          outPnPtr,
          randPtr,
          nullptr,
          pkPtr,
          aggpkPtr,
          digestPtr,
          extraPtr,
          extraLen,
        );
      });
      if (rc != schnorr448Ok) {
        throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic: sk == null);
      }

      final boundPkBytes = snSecret.withPointer(
        () => const InvalidNonceException(),
        (snPtr) => snPtr.asTypedList(secNonceLen).sublist(112, 168),
      );
      final boundPk = PublicKey.fromBytes(boundPkBytes);
      final pubNonce = PubNonce._(arena.readBytes(outPnPtr, pubNonceLen));
      final secNonce = SecNonce._(snSecret, boundPk);
      succeeded = true;
      return (secNonce, pubNonce);
    });
  } finally {
    if (!succeeded) {
      snSecret.close();
    }
  }
}

/// Generates a deterministic counter-mode MuSig2* `(SecNonce, PubNonce)` pair for
/// RNG-less embedded devices.
(SecNonce, PubNonce) counterNonceGen(
  int counter,
  SecretKey sk,
  PublicKey pk, {
  PublicKey? aggPubkey,
  Uint8List? digest,
  Uint8List? extraIn,
}) {
  if (digest != null) {
    requireExactLength(digest, digestLen);
  }
  if (extraIn != null && extraIn.length > 0xffffffff) {
    throw const InvalidExtraInputException();
  }

  final snSecret = SecretPointer.allocate(secNonceLen);
  var succeeded = false;
  try {
    return withWipedScratch((arena) {
      final outPnPtr = arena.allocStruct<Schnorr448Musig2PubnonceStruct>(
        pubNonceLen,
      );
      final pkPtr = arena.stageFixed<Decaf448PubkeyStruct>(
        pk.toBytes(),
        publicKeyLen,
      );
      final aggpkPtr = aggPubkey != null
          ? arena.stageFixed<Decaf448PubkeyStruct>(
              aggPubkey.toBytes(),
              publicKeyLen,
            )
          : nullptr;
      final digestPtr = digest != null
          ? arena.stageFixed<Schnorr448DigestStruct>(digest, digestLen)
          : nullptr;

      Pointer<Uint8> extraPtr = nullptr;
      var extraLen = 0;
      if (extraIn != null && extraIn.isNotEmpty) {
        extraLen = extraIn.length;
        extraPtr = arena.allocBytes(extraLen);
        extraPtr.asTypedList(extraLen).setAll(0, extraIn);
      }

      final rc = snSecret.withPointer(
        () => const InvalidNonceException(),
        (snPtr) => sk.withPointer(
          (skPtr) => Schnorr448Ffi.musig2CounterNonceGen(
            snPtr.cast<Schnorr448Musig2SecnonceStruct>(),
            outPnPtr,
            counter,
            skPtr,
            pkPtr,
            aggpkPtr,
            digestPtr,
            extraPtr,
            extraLen,
          ),
        ),
      );
      if (rc != schnorr448Ok) {
        throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic: false);
      }

      final boundPkBytes = snSecret.withPointer(
        () => const InvalidNonceException(),
        (snPtr) => snPtr.asTypedList(secNonceLen).sublist(112, 168),
      );
      final boundPk = PublicKey.fromBytes(boundPkBytes);
      final pubNonce = PubNonce._(arena.readBytes(outPnPtr, pubNonceLen));
      final secNonce = SecNonce._(snSecret, boundPk);
      succeeded = true;
      return (secNonce, pubNonce);
    });
  } finally {
    if (!succeeded) {
      snSecret.close();
    }
  }
}

/// Aggregates [pubnonces] from all participants into a single 112-byte [AggNonce].
AggNonce nonceAgg(List<PubNonce> pubnonces) {
  if (pubnonces.isEmpty || pubnonces.length > 0xffffffff) {
    throw const InvalidSignerCountException();
  }
  return withWipedScratch((arena) {
    final pnsBytes = arena.allocBytes(pubnonces.length * pubNonceLen);
    final pnsView = pnsBytes.asTypedList(pubnonces.length * pubNonceLen);
    for (var i = 0; i < pubnonces.length; i++) {
      pnsView.setRange(
        i * pubNonceLen,
        (i + 1) * pubNonceLen,
        pubnonces[i]._rawBytes,
      );
    }
    final outPtr = arena.allocStruct<Schnorr448Musig2AggnonceStruct>(
      aggNonceLen,
    );
    final rc = Schnorr448Ffi.musig2NonceAgg(
      outPtr,
      pnsBytes.cast<Schnorr448Musig2PubnonceStruct>(),
      pubnonces.length,
    );
    if (rc != schnorr448Ok) {
      throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic: true);
    }
    return AggNonce._(arena.readBytes(outPtr, aggNonceLen));
  });
}

/// Initializes a cached MuSig2* signing [Session] from [ctx], [aggnonce], and [digest].
Session sessionInit(KeyAggContext ctx, AggNonce aggnonce, Uint8List digest) =>
    Session.init(ctx, aggnonce, digest);

/// Produces a 56-byte [PartialSignature] for [session] under [sk], consuming [secnonce].
PartialSignature partialSign(
  SecNonce secnonce,
  SecretKey sk,
  Session session,
) => session.partialSign(secnonce, sk);

/// Verifies an individual signer's [psig] against [pubnonce], [pk], and [session].
void partialVerify(
  PartialSignature psig,
  PubNonce pubnonce,
  PublicKey pk,
  Session session,
) => session.partialVerify(psig, pubnonce, pk);

/// Aggregates [psigs] for [session] into a 112-byte Decaf448 Schnorr [Signature].
Signature partialSigAgg(List<PartialSignature> psigs, Session session) =>
    session.aggregatePartialSigs(psigs);

/// Stateless last-signer MuSig2* signing (BIP-0327 `DeterministicSign`) requiring no
/// persistent [SecNonce] state or RNG.
(PubNonce, PartialSignature) deterministicSign(
  SecretKey sk,
  AggNonce aggOtherNonce,
  List<PublicKey> pubkeys, {
  List<Tweak> tweaks = const <Tweak>[],
  required Uint8List digest,
  Uint8List? auxRand,
}) {
  if (pubkeys.isEmpty || pubkeys.length > 0xffffffff) {
    throw const InvalidSignerCountException();
  }
  if (tweaks.length > 0xffffffff) {
    throw const Schnorr448InvalidTweakException();
  }
  requireExactLength(digest, digestLen);
  if (auxRand != null) {
    requireExactLength(auxRand, auxRandLen);
  }

  return sk.withPointer(
    (skPtr) => withWipedScratch((arena) {
      final outPnPtr = arena.allocStruct<Schnorr448Musig2PubnonceStruct>(
        pubNonceLen,
      );
      final outPsigPtr = arena.allocStruct<Schnorr448Musig2PsigStruct>(
        partialSigLen,
      );
      final aggOtherPtr = arena.stageFixed<Schnorr448Musig2AggnonceStruct>(
        aggOtherNonce._rawBytes,
        aggNonceLen,
      );
      final pksBytes = arena.allocBytes(pubkeys.length * publicKeyLen);
      final pksView = pksBytes.asTypedList(pubkeys.length * publicKeyLen);
      for (var i = 0; i < pubkeys.length; i++) {
        pksView.setRange(
          i * publicKeyLen,
          (i + 1) * publicKeyLen,
          pubkeys[i].toBytes(),
        );
      }

      Pointer<Decaf448TweakStruct> tweaksPtr = nullptr;
      if (tweaks.isNotEmpty) {
        final twBytes = arena.allocBytes(tweaks.length * tweakLen);
        final twView = twBytes.asTypedList(tweaks.length * tweakLen);
        for (var i = 0; i < tweaks.length; i++) {
          tweaks[i].withPointer((twPtr) {
            twView.setRange(
              i * tweakLen,
              (i + 1) * tweakLen,
              twPtr.cast<Uint8>().asTypedList(tweakLen),
            );
          });
        }
        tweaksPtr = twBytes.cast<Decaf448TweakStruct>();
      }

      final digestPtr = arena.stageFixed<Schnorr448DigestStruct>(
        digest,
        digestLen,
      );
      final auxPtr = auxRand != null
          ? arena.stageFixed<Schnorr448AuxRandStruct>(auxRand, auxRandLen)
          : nullptr;

      final rc = Schnorr448Ffi.musig2DeterministicSign(
        outPnPtr,
        outPsigPtr,
        skPtr,
        aggOtherPtr,
        pksBytes.cast<Decaf448PubkeyStruct>(),
        pubkeys.length,
        tweaksPtr,
        tweaks.length,
        digestPtr,
        auxPtr,
      );
      if (rc != schnorr448Ok) {
        throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic: false);
      }
      return (
        PubNonce._(arena.readBytes(outPnPtr, pubNonceLen)),
        PartialSignature._(arena.readBytes(outPsigPtr, partialSigLen)),
      );
    }),
  );
}
