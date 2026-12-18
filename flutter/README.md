# `schnorr448` — Flutter & Dart Bindings

Idiomatic **Flutter & Dart 3.10+** native FFI package (`package:schnorr448/schnorr448.dart`) for **hedged deterministic SHA-256 Schnorr signatures**, **HMAC-SHA256 BIP-32-like hierarchical key derivation**, and **MuSig2\*** ($n$-of-$n$ two-round Schnorr multi-signatures modeled on BIP-0327) over the RFC 9496 **Decaf448** prime-order elliptic curve group—built on `package:decaf448` and the freestanding, constant-time Zig implementation in `libschnorr448`.

Uses modern Dart **Build Hooks** (`hooks` + `code_assets`, formerly Native Assets / `package_ffi`) and leaf `@Native(..., isLeaf: true)` FFI calls—works seamlessly in **Flutter mobile/desktop apps** (`android`, `ios`, `macos`, `linux`, `windows`) and **standalone `dart test` / `dart compile exe` CLI/server binaries** without Flutter framework boilerplate or manual `DynamicLibrary.open` paths.

## Highlights

- **Direct `decaf448` Unification**: Re-exports `Scalar`, `Element`, `SecretKey`, `PublicKey`, `Tweak`, `KeyPair` (`Keypair`), `orderPublicKeys`, `sortPublicKeys`, `zeroize`, `ctEq`, `ctIsZero`, and `Decaf448Exception` directly from `package:decaf448`, adding Dart extension methods (`sk.sign(...)`, `pk.verify(...)`, `kp.sign(...)`) and sealed `Schnorr448Exception extends Decaf448Exception`.
- **Hedged Deterministic Schnorr Signatures (`112 B` `R || s`)**: `Signature`, `sign`, `signDeterministic`, `signHedged`, `verify`, and `verifyRaw` over 32-byte digests.
- **Homomorphic BIP-32 Key Derivation (`88 B`)**: `ChainCode`, `ChildIndex` (`ChildIndex.parse`, `parseDerivationPath`), `ExtendedSecretKey` (`Xprv`), and `ExtendedPublicKey` (`Xpub`) with non-hardened public/private homomorphism and `deriveChildWithTweak` for watch-only MuSig2\* aggregate key derivation.
- **MuSig2\* Multi-Signatures (BIP-0327)**: `sortPubkeys`, `keyAgg` (`KeyAggContext`), `applyTweak`, `nonceGen`, `counterNonceGen`, `nonceAgg` (`AggNonce`), `sessionInit` (`Session`), single-use `partialSign` (`SecNonce`), `partialVerify`, `aggregatePartialSigs`, and stateless `deterministicSign`.
- **Off-Heap Secret Memory Hygiene**: `ExtendedSecretKey` and single-use `SecNonce` store secret scalars off-heap via `SecretPointer`, wiped via `decaf448_zeroize` on deterministic `.close()` / `.dispose()` / `.zeroize()` or `NativeFinalizer` GC cleanup, and redact secrets in `toString()`.
- **12 Precompiled Flutter/Dart Targets**: `./flutter/scripts/package.sh` cross-compiles zero-`libc` native artifacts across Android (`arm64-v8a`, `armeabi-v7a`, `x86_64`), iOS (`arm64` device + `arm64`/`x64` simulators), macOS (`arm64`, `x64`), Linux (`x64`, `arm64`), and Windows (`x64`, `arm64`).

## Quick Start

```dart
import 'dart:typed_data';
import 'package:schnorr448/schnorr448.dart';

void main() {
  final master = ExtendedSecretKey.masterFromSeed(
    Uint8List(32)..fillRange(0, 32, 0x42),
  );
  final child = master.derivePathStr("m/44'/7");
  try {
    final xpub = child.toExtendedPublic();
    final digest = Uint8List(digestLen)..fillRange(0, digestLen, 0x11);
    final auxRand = Uint8List(auxRandLen)..fillRange(0, auxRandLen, 0xa5);

    final sig = child.signHedged(digest, auxRand);
    xpub.verify(digest, sig);
  } finally {
    child.dispose();
    master.dispose();
  }
}
```

## Running Tests & Packaging

```sh
# Run dart analyze --fatal-infos + full conformance, RFC 9496, Schnorr/BIP-32, MuSig2*, and C ABI tests:
./flutter/scripts/test.sh

# Cross-compile all 12 Flutter/Dart targets and verify zero-Zig prebuilt CodeAssets:
./flutter/scripts/package.sh --version 0.2.0
```

## License

Apache-2.0
