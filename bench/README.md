# `schnorr448.zig` Benchmarks (`v0.1.0` vs `v0.2.0` & Ecosystem Comparison)

This directory contains the zero-dependency native Zig microbenchmark suite (`bench/bench.zig`) for single-signer Schnorr signatures, BIP-32 hierarchical key derivation, and BIP-0327 MuSig2\* multi-signatures over RFC 9496 Decaf448.

## Running the Benchmarks

```sh
zig build bench -Doptimize=ReleaseFast
```

Each operation executes warmup iterations followed by **7 timed trials** using monotonic `std.Io.Timestamp` (`awake` clock) and `std.mem.doNotOptimizeAway` barriers on both inputs and outputs so LLVM cannot hoist or dead-code-eliminate timed work.

---

## Before vs. After Upgrading to `decaf448.zig` `v0.2.0`

Measured on **Apple M3 Max** (`aarch64-macos`, Zig `0.17.1`, `-Doptimize=ReleaseFast`). Figures below report the median across consecutive full benchmark runs (each run taking the median of 7 trials):

- **Before (`v0.1.0`)**: `deps/decaf448.zig` at `af7a0c5` (`v0.1.0` baseline arithmetic)
- **After (`v0.2.0`)**: `deps/decaf448.zig` at `ce0dab7` (`v0.2.0` constant-time fixes, $4 \times 16$ Comb base-point table, 4-bit windowed variable-base scalar multiplication, 16-limb $2^{28}$-radix Karatsuba field arithmetic, and single-exponentiation inverse-square-root decoding)

| Operation | `v0.1.0` Median | `v0.2.0` Median | `v0.2.0` Throughput | Speedup |
| --- | ---: | ---: | ---: | ---: |
| **Single-Signer Schnorr (`112 B` `R \|\| s`)** | | | | |
| `schnorr.sign (deterministic)` | `1,084.79 us` | **`70.41 us`** | `14,203 ops/s` | **15.41x** |
| `schnorr.sign (hedged)` | `1,086.65 us` | **`70.43 us`** | `14,199 ops/s` | **15.43x** |
| `schnorr.verify` | `1,087.69 us` | **`125.47 us`** | `7,970 ops/s` | **8.67x** |
| **BIP-32 Hierarchical Key Derivation (`88 B`)** | | | | |
| `bip32.masterFromSeed (32B)` | `929.0 ns` | **`566.3 ns`** | `1,765,738 ops/s` | **1.64x** |
| `bip32.deriveChildSecret (hardened)` | `1,030.0 ns` | **`677.4 ns`** | `1,476,205 ops/s` | **1.52x** |
| `bip32.deriveChildSecret (normal)` | `544.04 us` | **`35.98 us`** | `27,796 ops/s` | **15.12x** |
| `bip32.deriveChildPublicWithTweak` | `592.31 us` | **`43.99 us`** | `22,734 ops/s` | **13.46x** |
| **MuSig2\* Multi-Signatures (BIP-0327 over Decaf448)** | | | | |
| `musig2.keyAgg (2-of-2)` | `592.76 us` | **`106.41 us`** | `9,398 ops/s` | **5.57x** |
| `musig2.keyAgg (3-of-3)` | `1,138.29 us` | **`196.23 us`** | `5,096 ops/s` | **5.80x** |
| `musig2.applyTweak` | `613.18 us` | **`51.37 us`** | `19,466 ops/s` | **11.94x** |
| `musig2.nonceGen (hedged)` | `1,133.76 us` | **`87.02 us`** | `11,492 ops/s` | **13.03x** |
| `musig2.nonceAgg (2-of-2)` | `145.85 us` | **`50.00 us`** | `20,000 ops/s` | **2.92x** |
| `musig2.nonceAgg (3-of-3)` | `194.96 us` | **`66.71 us`** | `14,991 ops/s` | **2.92x** |
| `musig2.sessionInit` | `639.44 us` | **`122.74 us`** | `8,147 ops/s` | **5.21x** |
| `musig2.partialSign` *(incl. fault self-verify)* | `3,728.20 us` | **`303.17 us`** | `3,299 ops/s` | **12.30x** |
| `musig2.partialVerify` | `1,702.93 us` | **`238.84 us`** | `4,187 ops/s` | **7.13x** |
| `musig2.partialSigAgg (2-of-2)` | `72.15 us` | **`24.79 us`** | `40,336 ops/s` | **2.91x** |
| `musig2.deterministicSign (2-of-2)` | `6,733.76 us` | **`526.32 us`** | `1,900 ops/s` | **12.79x** |
| `musig2 2-of-2 round-trip (cached ctx)` | `10,584.97 us` | **`980.51 us`** | `1,020 ops/s` | **10.80x** |
| `musig2 2-of-2 round-trip (full)` | `11,195.91 us` | **`1,086.13 us`** | `921 ops/s` | **10.31x** |
| `musig2 3-of-3 round-trip (full)` | `16,619.69 us` | **`1,581.24 us`** | `632 ops/s` | **10.51x** |

### Why Each Protocol Path Accelerated

1. **Generator multiplication (`15.6x` faster in `decaf448 v0.2.0`: `532.3 us` $\to$ `34.2 us`)**:
   - `schnorr.sign` computes two base-point multiplications (`pk = x * G` and `R = k * G`), dropping from `1.09 ms` to **`70.4 us`** (**15.4x**).
   - `bip32.deriveChildSecret (normal)` (`1x scalarMulBase`: **15.1x**), `musig2.nonceGen` (`2x scalarMulBase`: **13.1x**), and `musig2.partialSign` (`derivePublicKey` + BIP-0327 footnote-13 self-verification: **11.4x**) benefit directly from the precomputed $4 \times 16$ affine Comb table with constant-time table selection.
2. **Variable-base scalar multiplication (`5.7x` faster: `553.0 us` $\to$ `96.2 us`)**:
   - `schnorr.verify` (`s * G == R + e * P`: **8.8x**), `musig2.keyAgg` (**5.6x–5.8x**), `musig2.sessionInit` (`R1 + b * R2`: **5.2x**), and `musig2.partialVerify` (**7.2x**) use the 4-bit fixed-window constant-time ladder.
3. **Canonical RFC 9496 point `decode` (`2.9x` faster) & `encode` (`7.7x` faster)**:
   - `musig2.nonceAgg` and `musig2.partialSigAgg` (whose cost is dominated by strict RFC 9496 canonical point validation and re-encoding) speed up by **2.9x**.
4. **Constant-time hardening**:
   - `decaf448 v0.2.0` replaces compiler-optimizable conditional branches in field/scalar reductions and table lookups with `valueBarrier`-hardened masks verified via AArch64 disassembly inspection and Welch's $t$-test (`dudect`).
   - All FFI/Wasm wrapper build scripts (`rust/`, `swift/`, `kotlin/`, `python/`, `js/`) now also repeat per-module `-OReleaseFast` / `-OReleaseSmall` flags after `-Mroot` so `-Mdecaf448` never resets to Zig's default `Debug` mode.

---

## Comparison with Other Curve448 / Decaf448 Signature & Multi-Signature Libraries

### 1. Protocol & Feature Matrix

`schnorr448.zig` is currently the **only** open-source library implementing native **RFC 9496 Decaf448 Schnorr signatures**, homomorphic **BIP-32** key derivation, and non-interactive **BIP-0327 MuSig2\*** key/signature aggregation. Other Curve448 libraries either expose only the Decaf448 group alongside clamped cofactor-4 RFC 8032 `Ed448`, or implement interactive DKG/dealer `FROST(Ed448, SHAKE256)` over raw 57-byte Edwards448 points:

| Library | Lang | Prime-Order Decaf448 Group | Native Decaf448 Schnorr (`56B` pk / `112B` sig) | Cofactor-4 `Ed448` (`57B` pk / `114B` sig) | Homomorphic BIP-32 Tweaking | Multi-Party Schnorr | Constant-Time / `no_std` |
| --- | --- | :---: | :---: | :---: | :---: | --- | --- |
| **`schnorr448.zig` (`v0.2.0`)** | Zig + C, Rust, Swift, Kotlin, Python, JS/Wasm | Yes (RFC 9496) | **Yes** (hedged + det. SHA-256) | Out of scope (prime-order only) | **Yes** (`xprv`/`xpub` + tweak export) | **BIP-0327 `MuSig2*`** ($n$-of-$n$, non-interactive `keyAgg`, BIP-32 tweaks, stateless `deterministicSign`) | Yes (`zero-libc`, `no-alloc`, Cortex-M4 & Wasm) |
| **`libdecaf` / `libgoldilocks`** | C | Yes | No | Yes (RFC 8032 EdDSA) | No (clamped EdDSA keys) | None | Yes |
| **`crrl` (`v0.9.0`)** | Rust | Yes (`decaf448`) | No | Yes (`ed448`) | No | **RFC 9591 `FROST(Ed448)`** (requires DKG / dealer; 57B Ed448, no `MuSig2` `keyAgg`) | Yes (`no_std`) |
| **`frost-ed448` (`v3.0.0`, Zcash)** | Rust | Via `ed448-goldilocks` (unused by sigs) | No | Yes (RFC 9591 Schnorr on Ed448) | No (`frost-rerandomized` randomizer only) | **RFC 9591 `FROST(Ed448)`** (requires DKG / dealer; 57B Ed448, no `MuSig2` `keyAgg`) | `no_std` + `alloc` |
| **`ed448-goldilocks-plus` (`v0.18`) / `cx448` (`v0.1`)** | Rust | Yes | No | Yes (RFC 8032 EdDSA) | No | None | `no_std` |
| **`curve448` (`v0.1`)** | Rust | Yes | No | Yes (RFC 8032 EdDSA) | No | None | Pure Rust |
| **`@noble/curves` (`v1.x`)** | JS / TS | Yes | No | Yes (RFC 8032 EdDSA) | No | None (`MuSig2` is `secp256k1`-only) | JS `BigInt` (non-CT) |

#### Why Decaf448 `MuSig2*` vs. Cofactor-4 `Ed448` / `FROST(Ed448)` Matters

- **Homomorphic BIP-32 & Plain Tweaking**: RFC 8032 `Ed448` hashes a 57-byte seed and bit-clamps the secret scalar (`s[0] &= 0xFC`, `s[55] |= 0x80`, `s[56] = 0`), breaking additive key tweaking and watch-only `xpub` derivation. Because Decaf448 is an exact prime-order quotient group ($\ell \approx 2^{446}$, cofactor $1$) with canonical 56-byte scalars, `schnorr448.zig` supports exact homomorphic `xpub` derivation whose child tweaks compose directly with `musig2.applyTweak`.
- **Non-Interactive Key Aggregation (`MuSig2*`) vs. DKG (`FROST`)**: `frost-ed448` and `crrl::frost::ed448` require an interactive Distributed Key Generation ceremony (or trusted dealer) to establish a shared group key before signing. `schnorr448.zig`'s `MuSig2*` aggregates arbitrary pre-existing independent 56-byte `PublicKey`s non-interactively (`106.8 us` for 2-of-2) and produces standard 112-byte Schnorr signatures indistinguishable from single-signer keys on-chain or on-wire.

### 2. Performance Comparison on Identical Hardware (Apple M3 Max, `aarch64-macos`)

Combining the measured `decaf448.zig v0.2.0` cross-library primitive benchmarks on the same Apple M3 Max (`deps/decaf448.zig/bench/README.md`: `clang -O3` for C `libdecaf`, `cargo --release` for Rust crates, `zig -OReleaseFast` for `schnorr448.zig`) with each library's signing/verification group-operation counts:

| Implementation | Underlying Group Primitives (`scalarMulBase` / `scalarMul` / `decode` / `encode`) | Single-Sig `sign` (from `sk`, derives `pk` + `R`) | Single-Sig `verify` (constant-time) | 2-Round Multi-Sig Round 1 (`nonceGen`) | Full 2-of-2 Multi-Sig Session |
| --- | --- | ---: | ---: | ---: | ---: |
| **`schnorr448.zig v0.2.0`** *(Decaf448 Schnorr & MuSig2\*)* | **`34.2` / `96.2` / `22.5` / `7.7 us`** | **`70.4 us`** *(35.8 us if `pk` cached)* | **`124.0 us`** | **`86.5 us`** | **`1,030 us`** *(cached ctx, incl. 2x fault self-verify)* |
| `schnorr448.zig v0.1.0` *(Decaf448 baseline)* | `532.3` / `553.0` / `65.9` / `59.4 us` | `1,086.7 us` | `1,087.7 us` | `1,133.8 us` | `10,585 us` |
| C `libdecaf` (`clang -O3`, *Ed448 EdDSA only*) | `39.7` / `98.8` / `19.6` / `18.3 us` | `~98–115 us` *(Ed448)* | `~115–158 us` *(Ed448)* | — *(no MuSig2/FROST)* | — |
| Rust `crrl 0.9` (`--release`, *Ed448 & FROST-Ed448*) | `44.9` / `128.4` / `22.6` / `21.2 us` | `~112 us` *(`~66 us` w/ cached `pk`)* | `~175–195 us` | `~132 us` *(FROST R1)* | `~950–1,150 us` *(FROST 2-of-2, after DKG)* |
| Rust `frost-ed448 3.0` / `ed448-goldilocks-plus 0.18` | `69.9` / `139.2` / `35.4` / `33.2 us` | `~173 us` *(`~103 us` w/ cached `pk`)* | `~245–280 us` | `~206 us` *(FROST R1)* | `~1,350–1,650 us` *(FROST 2-of-2, after DKG)* |
| Rust `cx448 0.1.1` (`--release`, *Ed448 EdDSA only*) | `68.5` / `144.8` / `35.1` / `32.4 us` | `~170 us` *(`~101 us` w/ cached `pk`)* | `~248–283 us` | — *(no MuSig2/FROST)* | — |
| Rust `curve448 0.1.0` (`--release`, *Ed448 EdDSA only*) | `350.0` / `366.8` / `19.9` / `19.1 us` | `~720 us` *(`~370 us` w/ cached `pk`)* | `~756 us` | — *(no MuSig2/FROST)* | — |

Key takeaways:
- Upgrading to `decaf448.zig v0.2.0` moves `schnorr448.zig` from **~1.09 ms** single-signer sign/verify and **~11.2 ms** 2-of-2 MuSig2 sessions to **`70.4 us` sign (`14.2k sig/s`)**, **`124.0 us` verify (`8.1k verifications/s`)**, and **`1.03 ms` (`1.13 ms` uncached) full 2-of-2 MuSig2\* sessions**.
- Even though `schnorr448.zig` enforces full RFC 9496 canonical prime-order encoding/decoding, derives `pk = x * G` inside `schnorr.sign` to prevent caller `sk`/`pk` mismatch attacks, and executes BIP-0327 footnote-13 fault-detection self-verification inside every `musig2.partialSign`, its `v0.2.0` single-signer and multi-signer throughput matches or exceeds C `libdecaf`, `crrl`, `frost-ed448`, `ed448-goldilocks-plus`, `cx448`, and `curve448`.
