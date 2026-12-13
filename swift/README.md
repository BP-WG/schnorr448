# Schnorr448 Swift Package

Zero-dependency Swift 6 wrapper (`Schnorr448`) for `libschnorr448` and `libdecaf448`, delegating 100% of field, scalar, group, encoding, BIP-32, Schnorr, MuSig2*, and `decaf448_zeroize` operations to the compiled Zig C ABI:

- Automatically compiles `libschnorr448.a` and `libdecaf448.a` via `ZigBuildPlugin` (`zig build-lib`), or links prebuilt static archives when `SCHNORR448_LIB_DIR` (and optional `DECAF448_LIB_DIR`) is set.
- Exposes `Scalar`, `Element`, `SecretKey`, `PublicKey`, `Keypair`, `Tweak`, `Signature`, `ChainCode`, `ChildIndex`, `ExtendedSecretKey` / `Xprv`, `ExtendedPublicKey` / `Xpub`, and MuSig2* (`SecNonce`, `NoncePair`, `PubNonce`, `AggNonce`, `PartialSignature`, `KeyAggContext`, `Session`, `NonceGenOptions`).
- Enforces compile-time noncopyable (`~Copyable`) single-use `SecNonce`, automatic heap-boxed `deinit` zeroization (`decaf448_zeroize`), constant-time secret comparisons, typed `throws(Schnorr448Error)`, and redacted `debugDescription`.

## Building & Testing

```sh
swift test --package-path swift
```
