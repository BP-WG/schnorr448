import 'dart:ffi';
import 'dart:typed_data';

import 'package:decaf448/decaf448.dart';

import 'error.dart';
import 'ffi.dart';
import 'schnorr.dart';
import 'util.dart';

/// BIP-32 chain code length in bytes (`32`).
const int chainCodeLen = 32;

/// Serialized extended key (`xprv` / `xpub`) length in bytes (`88` = `56` + `32`).
const int extendedKeyLen = secretKeyLen + chainCodeLen;

/// Minimum permitted master seed length in bytes (`16` bytes = 128 bits).
const int minSeedLen = 16;

/// Bit 31 mask distinguishing hardened (`>= 0x80000000`) from normal (`< 0x80000000`) child indices.
const int hardenedBit = 0x80000000;

/// 32-byte HMAC-SHA256 chain code bound to an extended key.
final class ChainCode implements Comparable<ChainCode> {
  static const int len = chainCodeLen;

  final Uint8List _rawBytes;

  ChainCode._(this._rawBytes);

  /// Constructs a chain code from 32 bytes.
  factory ChainCode.fromBytes(Uint8List bytes) {
    requireExactLength(bytes, chainCodeLen);
    return ChainCode._(Uint8List.fromList(bytes));
  }

  /// Parses a chain code from a 64-character hexadecimal string.
  factory ChainCode.fromHex(String hex) => ChainCode.fromBytes(
    decodeSchnorrHex(hex, chainCodeLen, wipeOnError: false),
  );

  /// Returns a fresh 32-byte copy of this chain code.
  Uint8List toBytes() => Uint8List.fromList(_rawBytes);

  /// Encodes this chain code as lowercase hexadecimal.
  String toHex() => encodeHexLower(_rawBytes);

  /// Encodes this chain code as uppercase hexadecimal.
  String toUpperHex() => encodeHexUpper(_rawBytes);

  /// Alias for [toUpperHex].
  String toHexUpper() => toUpperHex();

  bool operator <(ChainCode other) => compareTo(other) < 0;
  bool operator <=(ChainCode other) => compareTo(other) <= 0;
  bool operator >(ChainCode other) => compareTo(other) > 0;
  bool operator >=(ChainCode other) => compareTo(other) >= 0;

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) {
      return true;
    }
    if (other is! ChainCode) {
      return false;
    }
    return ctEq(_rawBytes, other._rawBytes);
  }

  @override
  int get hashCode => Object.hashAll(_rawBytes);

  @override
  int compareTo(ChainCode other) =>
      compareUnsignedLex(_rawBytes, other._rawBytes);

  @override
  String toString() => toHex();
}

/// BIP-32 child derivation index (normal `0..2^31 - 1` or hardened `2^31..2^32 - 1`).
final class ChildIndex implements Comparable<ChildIndex> {
  final int _raw;

  const ChildIndex._(this._raw);

  /// Constructs a non-hardened child index in `0..<0x80000000`.
  factory ChildIndex.normal(int index) {
    if (index < 0 || index >= hardenedBit) {
      throw const InvalidChildIndexException();
    }
    return ChildIndex._(index);
  }

  /// Constructs a hardened child index (`hardenedBit | index`) for `index` in `0..<0x80000000`.
  factory ChildIndex.hardened(int index) {
    if (index < 0 || index >= hardenedBit) {
      throw const InvalidChildIndexException();
    }
    return ChildIndex._(hardenedBit | index);
  }

  /// Wraps a raw 32-bit BIP-32 index (`>= 0x80000000` is hardened, `< 0x80000000` is normal).
  factory ChildIndex.fromRaw(int raw) {
    if (raw < 0 || raw > 0xffffffff) {
      throw const InvalidChildIndexException();
    }
    return ChildIndex._(raw);
  }

  /// Parses a BIP-32 child index component such as `'7'`, `"44'"`, `'44h'`, or `'44H'`.
  factory ChildIndex.parse(String s) {
    if (s.isEmpty) {
      throw const InvalidChildIndexException();
    }
    var digits = s;
    var hardened = false;
    final last = s.codeUnitAt(s.length - 1);
    if (last == 0x27 || last == 0x68 || last == 0x48) {
      digits = s.substring(0, s.length - 1);
      hardened = true;
    }
    if (digits.isEmpty) {
      throw const InvalidChildIndexException();
    }
    for (var i = 0; i < digits.length; i++) {
      final cu = digits.codeUnitAt(i);
      if (cu < 0x30 || cu > 0x39) {
        throw const InvalidChildIndexException();
      }
    }
    final value = int.tryParse(digits);
    if (value == null || value < 0 || value >= hardenedBit) {
      throw const InvalidChildIndexException();
    }
    return hardened ? ChildIndex.hardened(value) : ChildIndex.normal(value);
  }

  /// Raw 32-bit BIP-32 index (including [hardenedBit] if hardened).
  int get raw => _raw;

  /// Returns the raw 32-bit BIP-32 index.
  int toRaw() => _raw;

  /// 31-bit index value with [hardenedBit] cleared (`0..<0x80000000`).
  int get index => _raw & 0x7fffffff;

  /// Whether this child index is hardened (`>= 0x80000000`).
  bool get isHardened => (_raw & hardenedBit) != 0;

  /// Whether this child index is non-hardened (`< 0x80000000`).
  bool get isNormal => !isHardened;

  bool operator <(ChildIndex other) => _raw < other._raw;
  bool operator <=(ChildIndex other) => _raw <= other._raw;
  bool operator >(ChildIndex other) => _raw > other._raw;
  bool operator >=(ChildIndex other) => _raw >= other._raw;

  @override
  bool operator ==(Object other) => other is ChildIndex && _raw == other._raw;

  @override
  int get hashCode => _raw.hashCode;

  @override
  int compareTo(ChildIndex other) => _raw.compareTo(other._raw);

  @override
  String toString() => isHardened ? "$index'" : '$index';
}

/// Parses a BIP-32 derivation path string such as `'m'`, `"m/44'/0'/0/7"`, or `'0/7'`.
List<ChildIndex> parseDerivationPath(String path) {
  if (path.isEmpty) {
    throw const InvalidChildIndexException();
  }
  if (path == 'm' || path == 'M') {
    return const <ChildIndex>[];
  }
  var rest = path;
  if (path.startsWith('m/') || path.startsWith('M/')) {
    rest = path.substring(2);
    if (rest.isEmpty) {
      throw const InvalidChildIndexException();
    }
  }
  return rest.split('/').map(ChildIndex.parse).toList(growable: false);
}

/// Convenience alias for [ExtendedSecretKey].
typedef Xprv = ExtendedSecretKey;

/// Convenience alias for [ExtendedPublicKey].
typedef Xpub = ExtendedPublicKey;

/// Extended private key (`xprv`: 56-byte [SecretKey] + 32-byte [ChainCode] = 88 bytes).
///
/// Stored off-heap in a [SecretPointer] wiped via `decaf448_zeroize` on
/// [close]/[dispose]/[zeroize] or GC finalization, compared in constant time,
/// and redacted in [toString].
final class ExtendedSecretKey {
  static const int len = extendedKeyLen;

  final SecretPointer _secret;

  ExtendedSecretKey._(this._secret);

  /// Derives a master extended secret key from [seed] (`seed.length >= 16`).
  factory ExtendedSecretKey.masterFromSeed(Uint8List seed) {
    final out = SecretPointer.allocate(extendedKeyLen);
    try {
      withWipedScratch((arena) {
        final seedPtr = arena.allocBytes(seed.length);
        if (seed.isNotEmpty) {
          seedPtr.asTypedList(seed.length).setAll(0, seed);
        }
        final rc = out.withPointer(
          () => const Schnorr448InvalidSecretKeyException(),
          (outPtr) => Schnorr448Ffi.bip32MasterFromSeed(
            outPtr.cast<Schnorr448XprvStruct>(),
            seedPtr,
            seed.length,
          ),
        );
        if (rc != schnorr448Ok) {
          throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic: false);
        }
      });
      return ExtendedSecretKey._(out);
    } on Object {
      out.close();
      rethrow;
    }
  }

  /// Combines a validated [SecretKey] and [ChainCode] into an [ExtendedSecretKey].
  factory ExtendedSecretKey.fromParts(SecretKey seckey, ChainCode chainCode) =>
      seckey.withPointer((skPtr) {
        final out = SecretPointer.allocate(extendedKeyLen);
        out.withPointer(() => const Schnorr448InvalidSecretKeyException(), (
          dstPtr,
        ) {
          final dst = dstPtr.asTypedList(extendedKeyLen);
          dst.setRange(
            0,
            secretKeyLen,
            skPtr.cast<Uint8>().asTypedList(secretKeyLen),
          );
          dst.setRange(secretKeyLen, extendedKeyLen, chainCode._rawBytes);
        });
        return ExtendedSecretKey._(out);
      });

  /// Parses an 88-byte serialized extended secret key (`seckey[56] || chain_code[32]`).
  factory ExtendedSecretKey.fromBytes(Uint8List bytes) {
    requireExactLength(bytes, extendedKeyLen);
    final skSlice = bytes.sublist(0, secretKeyLen);
    try {
      if (!isValidDecaf(() => SecretKey.validate(skSlice))) {
        throw const Schnorr448InvalidSecretKeyException();
      }
      return ExtendedSecretKey._(SecretPointer.copyOf(bytes));
    } finally {
      zeroizeBytes(skSlice);
    }
  }

  /// Parses an extended secret key from a 176-character hexadecimal string.
  factory ExtendedSecretKey.fromHex(String hex) {
    final decoded = decodeSchnorrHex(hex, extendedKeyLen, wipeOnError: true);
    try {
      return ExtendedSecretKey.fromBytes(decoded);
    } finally {
      zeroizeBytes(decoded);
    }
  }

  /// Whether this extended secret key has been zeroized.
  bool get isClosed => _secret.isClosed;

  /// Invokes [block] with the off-heap `schnorr448_xprv_t*` pointer, or throws if closed.
  R withPointer<R>(R Function(Pointer<Schnorr448XprvStruct> ptr) block) =>
      _secret.withPointer(
        () => const Schnorr448InvalidSecretKeyException(
          'ExtendedSecretKey has been zeroized',
        ),
        (ptr) => block(ptr.cast<Schnorr448XprvStruct>()),
      );

  /// Serializes this extended secret key into 88 bytes (`seckey[56] || chain_code[32]`).
  Uint8List toBytes() => _secret.toBytes(
    () => const Schnorr448InvalidSecretKeyException(
      'ExtendedSecretKey has been zeroized',
    ),
  );

  /// Encodes this extended secret key as lowercase hexadecimal.
  String toHex() {
    final raw = toBytes();
    try {
      return encodeHexLower(raw);
    } finally {
      zeroizeBytes(raw);
    }
  }

  /// Encodes this extended secret key as uppercase hexadecimal.
  String toUpperHex() {
    final raw = toBytes();
    try {
      return encodeHexUpper(raw);
    } finally {
      zeroizeBytes(raw);
    }
  }

  /// Alias for [toUpperHex].
  String toHexUpper() => toUpperHex();

  /// Returns a fresh 56-byte copy of the embedded secret key bytes.
  Uint8List secretKeyBytes() => withPointer((ptr) {
    final out = Uint8List(secretKeyLen);
    out.setAll(0, ptr.cast<Uint8>().asTypedList(secretKeyLen));
    return out;
  });

  /// Returns an independent off-heap [SecretKey] copy for this extended key.
  SecretKey secretKey() {
    final raw = secretKeyBytes();
    try {
      return SecretKey.fromBytes(raw);
    } finally {
      zeroizeBytes(raw);
    }
  }

  /// Returns the 32-byte [ChainCode] bound to this extended key.
  ChainCode chainCode() => withPointer((ptr) {
    final src = ptr.cast<Uint8>().asTypedList(extendedKeyLen);
    return ChainCode._(src.sublist(secretKeyLen, extendedKeyLen));
  });

  /// Derives the [ExtendedPublicKey] (`xpub`) corresponding to this extended secret key.
  ExtendedPublicKey toExtendedPublic() =>
      ExtendedPublicKey.fromExtendedSecret(this);

  /// Derives the standalone [PublicKey] corresponding to this extended secret key.
  PublicKey publicKey() => toExtendedPublic().publicKey();

  /// Derives a hardened or non-hardened child [ExtendedSecretKey] at [index].
  ExtendedSecretKey deriveChild(ChildIndex index) => deriveChildRaw(index.raw);

  /// Derives a hardened or non-hardened child [ExtendedSecretKey] at raw 32-bit [rawIndex].
  ExtendedSecretKey deriveChildRaw(int rawIndex) {
    final checked = ChildIndex.fromRaw(rawIndex);
    return withPointer((parentPtr) {
      final out = SecretPointer.allocate(extendedKeyLen);
      final rc = out.withPointer(
        () => const Schnorr448InvalidSecretKeyException(),
        (outPtr) => Schnorr448Ffi.bip32DeriveXprv(
          outPtr.cast<Schnorr448XprvStruct>(),
          parentPtr,
          checked.raw,
        ),
      );
      if (rc != schnorr448Ok) {
        out.close();
        throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic: false);
      }
      return ExtendedSecretKey._(out);
    });
  }

  /// Iteratively derives a descendant [ExtendedSecretKey] along [path], wiping intermediate keys.
  ExtendedSecretKey derivePath(Iterable<ChildIndex> path) {
    var current = copy();
    try {
      for (final step in path) {
        final next = current.deriveChild(step);
        current.close();
        current = next;
      }
      return current;
    } on Object {
      current.close();
      rethrow;
    }
  }

  /// Iteratively derives a descendant [ExtendedSecretKey] along raw 32-bit indices [path].
  ExtendedSecretKey derivePathRaw(Iterable<int> path) =>
      derivePath(path.map(ChildIndex.fromRaw));

  /// Derives a descendant [ExtendedSecretKey] along a BIP-32 path string (e.g. `"m/44'/0'/0/7"`).
  ExtendedSecretKey derivePathStr(String path) =>
      derivePath(parseDerivationPath(path));

  /// Signs a 32-byte [digest] with this extended key's secret key and optional [auxRand].
  Signature sign(Uint8List digest, {Uint8List? auxRand}) => withPointer(
    (xprvPtr) => signSeckeyPointer(
      xprvPtr.cast<Decaf448SeckeyStruct>(),
      digest,
      auxRand,
    ),
  );

  /// Signs a 32-byte [digest] deterministically (`auxRand = null`).
  Signature signDeterministic(Uint8List digest) => sign(digest);

  /// Signs a 32-byte [digest] hedged with 32 bytes of [auxRand].
  Signature signHedged(Uint8List digest, Uint8List auxRand) {
    requireExactLength(auxRand, auxRandLen);
    return sign(digest, auxRand: auxRand);
  }

  /// Creates an independent off-heap copy of this extended secret key.
  ExtendedSecretKey copy() => ExtendedSecretKey._(
    _secret.clone(
      () => const Schnorr448InvalidSecretKeyException(
        'ExtendedSecretKey has been zeroized',
      ),
    ),
  );

  /// Alias for [copy].
  ExtendedSecretKey clone() => copy();

  /// Securely wipes all 88 bytes (secret key + chain code) via `decaf448_zeroize`.
  void zeroize() => _secret.zeroize();

  /// Alias for [zeroize].
  void close() => _secret.close();

  /// Flutter-idiomatic alias for [zeroize].
  void dispose() => _secret.dispose();

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) {
      return !isClosed;
    }
    if (other is! ExtendedSecretKey || isClosed || other.isClosed) {
      return false;
    }
    final a = toBytes();
    final b = other.toBytes();
    try {
      return ctEq(a, b);
    } finally {
      zeroizeBytes(a);
      zeroizeBytes(b);
    }
  }

  @override
  int get hashCode {
    final raw = toBytes();
    try {
      return Object.hashAll(raw);
    } finally {
      zeroizeBytes(raw);
    }
  }

  @override
  String toString() => isClosed
      ? 'ExtendedSecretKey([ZEROIZED])'
      : 'ExtendedSecretKey([REDACTED])';
}

/// Extended public key (`xpub`: 56-byte [PublicKey] + 32-byte [ChainCode] = 88 bytes).
final class ExtendedPublicKey implements Comparable<ExtendedPublicKey> {
  static const int len = extendedKeyLen;

  final Uint8List _rawBytes;

  ExtendedPublicKey._(this._rawBytes);

  /// Derives the extended public key corresponding to [xprv].
  factory ExtendedPublicKey.fromExtendedSecret(ExtendedSecretKey xprv) =>
      xprv.withPointer(
        (xprvPtr) => withWipedScratch((arena) {
          final outPtr = arena.allocStruct<Schnorr448XpubStruct>(
            extendedKeyLen,
          );
          final rc = Schnorr448Ffi.bip32XpubFromXprv(outPtr, xprvPtr);
          if (rc != schnorr448Ok) {
            throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic: false);
          }
          return ExtendedPublicKey._(arena.readBytes(outPtr, extendedKeyLen));
        }),
      );

  /// Combines a validated [PublicKey] and [ChainCode] into an [ExtendedPublicKey].
  factory ExtendedPublicKey.fromParts(PublicKey pubkey, ChainCode chainCode) {
    final combined = Uint8List(extendedKeyLen);
    combined.setRange(0, publicKeyLen, pubkey.toBytes());
    combined.setRange(publicKeyLen, extendedKeyLen, chainCode._rawBytes);
    return ExtendedPublicKey._(combined);
  }

  /// Parses an 88-byte serialized extended public key (`pubkey[56] || chain_code[32]`).
  factory ExtendedPublicKey.fromBytes(Uint8List bytes) {
    requireExactLength(bytes, extendedKeyLen);
    final pkSlice = bytes.sublist(0, publicKeyLen);
    final PublicKey pk;
    try {
      pk = PublicKey.fromBytes(pkSlice);
    } on Decaf448Exception {
      throw const Schnorr448InvalidPublicKeyException();
    }
    final cc = ChainCode.fromBytes(bytes.sublist(publicKeyLen, extendedKeyLen));
    return ExtendedPublicKey.fromParts(pk, cc);
  }

  /// Parses an extended public key from a 176-character hexadecimal string.
  factory ExtendedPublicKey.fromHex(String hex) => ExtendedPublicKey.fromBytes(
    decodeSchnorrHex(hex, extendedKeyLen, wipeOnError: false),
  );

  /// Serializes this extended public key into 88 bytes (`pubkey[56] || chain_code[32]`).
  Uint8List toBytes() => Uint8List.fromList(_rawBytes);

  /// Encodes this extended public key as lowercase hexadecimal.
  String toHex() => encodeHexLower(_rawBytes);

  /// Encodes this extended public key as uppercase hexadecimal.
  String toUpperHex() => encodeHexUpper(_rawBytes);

  /// Alias for [toUpperHex].
  String toHexUpper() => toUpperHex();

  /// Returns the 56-byte [PublicKey] embedded in this extended public key.
  PublicKey publicKey() => PublicKey.fromBytes(publicKeyBytes());

  /// Returns a fresh 56-byte copy of the canonical public key encoding.
  Uint8List publicKeyBytes() => _rawBytes.sublist(0, publicKeyLen);

  /// Returns the 32-byte [ChainCode] bound to this extended public key.
  ChainCode chainCode() =>
      ChainCode._(_rawBytes.sublist(publicKeyLen, extendedKeyLen));

  /// Derives a non-hardened child [ExtendedPublicKey] at [index].
  ExtendedPublicKey deriveChild(ChildIndex index) => deriveChildRaw(index.raw);

  /// Derives a non-hardened child [ExtendedPublicKey] at raw 32-bit [rawIndex].
  ExtendedPublicKey deriveChildRaw(int rawIndex) {
    final checked = ChildIndex.fromRaw(rawIndex);
    return withWipedScratch((arena) {
      final parentPtr = arena.stageFixed<Schnorr448XpubStruct>(
        _rawBytes,
        extendedKeyLen,
      );
      final outPtr = arena.allocStruct<Schnorr448XpubStruct>(extendedKeyLen);
      final rc = Schnorr448Ffi.bip32DeriveXpub(outPtr, parentPtr, checked.raw);
      if (rc != schnorr448Ok) {
        throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic: true);
      }
      return ExtendedPublicKey._(arena.readBytes(outPtr, extendedKeyLen));
    });
  }

  /// Derives a non-hardened child [ExtendedPublicKey] together with its additive [Tweak] at [index].
  (ExtendedPublicKey, Tweak) deriveChildWithTweak(ChildIndex index) =>
      deriveChildRawWithTweak(index.raw);

  /// Derives a non-hardened child [ExtendedPublicKey] together with its additive [Tweak] at [rawIndex].
  (ExtendedPublicKey, Tweak) deriveChildRawWithTweak(int rawIndex) {
    final checked = ChildIndex.fromRaw(rawIndex);
    return withWipedScratch((arena) {
      final parentPtr = arena.stageFixed<Schnorr448XpubStruct>(
        _rawBytes,
        extendedKeyLen,
      );
      final outXpubPtr = arena.allocStruct<Schnorr448XpubStruct>(
        extendedKeyLen,
      );
      final outTweakPtr = arena.allocStruct<Decaf448TweakStruct>(tweakLen);
      final rc = Schnorr448Ffi.bip32DeriveXpubTweak(
        outXpubPtr,
        outTweakPtr,
        parentPtr,
        checked.raw,
      );
      if (rc != schnorr448Ok) {
        throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic: true);
      }
      final tweakBytes = arena.readBytes(outTweakPtr, tweakLen);
      try {
        return (
          ExtendedPublicKey._(arena.readBytes(outXpubPtr, extendedKeyLen)),
          Tweak.fromBytes(tweakBytes),
        );
      } finally {
        zeroizeBytes(tweakBytes);
      }
    });
  }

  /// Iteratively derives a descendant [ExtendedPublicKey] along [path].
  ExtendedPublicKey derivePath(Iterable<ChildIndex> path) {
    var current = this;
    for (final step in path) {
      current = current.deriveChild(step);
    }
    return current;
  }

  /// Iteratively derives a descendant [ExtendedPublicKey] along raw 32-bit indices [path].
  ExtendedPublicKey derivePathRaw(Iterable<int> path) =>
      derivePath(path.map(ChildIndex.fromRaw));

  /// Derives a descendant [ExtendedPublicKey] along a non-hardened BIP-32 path string.
  ExtendedPublicKey derivePathStr(String path) =>
      derivePath(parseDerivationPath(path));

  /// Verifies a Schnorr [signature] over [digest] against this extended public key.
  void verify(Uint8List digest, Signature signature) =>
      Schnorr448.verify(publicKey(), digest, signature);

  bool operator <(ExtendedPublicKey other) => compareTo(other) < 0;
  bool operator <=(ExtendedPublicKey other) => compareTo(other) <= 0;
  bool operator >(ExtendedPublicKey other) => compareTo(other) > 0;
  bool operator >=(ExtendedPublicKey other) => compareTo(other) >= 0;

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) {
      return true;
    }
    if (other is! ExtendedPublicKey) {
      return false;
    }
    return ctEq(_rawBytes, other._rawBytes);
  }

  @override
  int get hashCode => Object.hashAll(_rawBytes);

  @override
  int compareTo(ExtendedPublicKey other) =>
      compareUnsignedLex(_rawBytes, other._rawBytes);

  @override
  String toString() => toHex();
}

/// Derives a master [ExtendedSecretKey] from [seed] (`seed.length >= 16`).
ExtendedSecretKey masterFromSeed(Uint8List seed) =>
    ExtendedSecretKey.masterFromSeed(seed);

/// Extracts the [ExtendedPublicKey] corresponding to [xprv].
ExtendedPublicKey toExtendedPublic(ExtendedSecretKey xprv) =>
    xprv.toExtendedPublic();

/// Derives a hardened or non-hardened child [ExtendedSecretKey] from [parent] at [index].
ExtendedSecretKey deriveChildSecret(
  ExtendedSecretKey parent,
  ChildIndex index,
) => parent.deriveChild(index);

/// Derives a hardened or non-hardened child [ExtendedSecretKey] from [parent] at [rawIndex].
ExtendedSecretKey deriveChildSecretRaw(
  ExtendedSecretKey parent,
  int rawIndex,
) => parent.deriveChildRaw(rawIndex);

/// Derives a non-hardened child [ExtendedPublicKey] from [parent] at [index].
ExtendedPublicKey deriveChildPublic(
  ExtendedPublicKey parent,
  ChildIndex index,
) => parent.deriveChild(index);

/// Derives a non-hardened child [ExtendedPublicKey] from [parent] at [rawIndex].
ExtendedPublicKey deriveChildPublicRaw(
  ExtendedPublicKey parent,
  int rawIndex,
) => parent.deriveChildRaw(rawIndex);

/// Derives a non-hardened child [ExtendedPublicKey] and its intermediate additive [Tweak].
(ExtendedPublicKey, Tweak) deriveChildPublicWithTweak(
  ExtendedPublicKey parent,
  ChildIndex index,
) => parent.deriveChildWithTweak(index);

/// Derives a non-hardened child [ExtendedPublicKey] and its intermediate additive [Tweak].
(ExtendedPublicKey, Tweak) deriveChildPublicRawWithTweak(
  ExtendedPublicKey parent,
  int rawIndex,
) => parent.deriveChildRawWithTweak(rawIndex);
