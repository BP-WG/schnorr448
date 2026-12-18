# `schnorr448.zig` Benchmarks (`v0.1.0` vs `v0.2.0` & Ecosystem Comparison)

This directory contains the zero-dependency native Zig microbenchmark suite (`bench/bench.zig`) for `decaf448.KeyPair`, single-signer Schnorr signatures, BIP-32 hierarchical key derivation, and BIP-0327 MuSig2\* multi-signatures over RFC 9496 Decaf448.

## Running the Benchmarks

```sh
zig build bench -Doptimize=ReleaseFast
```

Each operation executes warmup iterations followed by **7 timed trials** using monotonic `std.Io.Timestamp` (`awake` clock) and `std.mem.doNotOptimizeAway` barriers on both inputs and outputs so LLVM cannot hoist or dead-code-eliminate timed work.

---

## Before vs. After Upgrading to `decaf448.zig` `v0.2.0` (`f6d9863`)

Measured on **Apple M3 Max** (`aarch64-macos`, Zig `0.17.1`, `-Doptimize=ReleaseFast`). Figures below report the **median across 5 consecutive full benchmark runs** (each run taking the median of 7 trials):

- **Before (`v0.1.0`)**: `deps/decaf448.zig` at `af7a0c5` (`v0.1.0` baseline arithmetic)
- **Current (`v0.2.0`)**: `deps/decaf448.zig` at `f6d9863` (`v0.2.0-2-gf6d9863`: 2-lane SIMD limb-pair $\mathbb{F}_p$ arithmetic, completed-coordinate point formulas, inlined squaring chain, barrier-protected $4 \times 16$ Comb base-point table, 4-bit windowed variable-base scalar multiplication, `Scalar.ctSelect`, `KeyPair`, and `sortPublicKeys` Batcher odd-even merge sort) + deduplicated `schnorr448.zig` (`HmacState` midstates, `expandTaggedPairToScalars`, single-pass `buildKeyAggContextInto`, and cached-point `verifyPartialEquation`)

| Operation | `v0.1.0` Median | `v0.2.0` Median | `v0.2.0` Throughput | Speedup |
| --- | ---: | ---: | ---: | ---: |
| **Decaf448 `KeyPair` & Single-Signer Schnorr (`112 B` `R \|\| s`)** | | | | |
| `KeyPair.fromSecretKey` | `532.31 us` | **`34.84 us`** | `28,703 ops/s` | **15.28x** |
| `KeyPair.tweakAdd` | `580.64 us` | **`34.91 us`** | `28,645 ops/s` | **16.63x** |
| `schnorr.sign (deterministic)` | `1,084.79 us` | **`70.34 us`** | `14,217 ops/s` | **15.42x** |
| `schnorr.sign (hedged)` | `1,086.65 us` | **`70.68 us`** | `14,148 ops/s` | **15.37x** |
| `schnorr.verify` | `1,087.69 us` | **`125.03 us`** | `7,998 ops/s` | **8.70x** |
| **BIP-32 Hierarchical Key Derivation (`88 B`)** | | | | |
| `bip32.masterFromSeed (32B)` | `929.0 ns` | **`567.3 ns`** | `1,762,736 ops/s` | **1.64x** |
| `bip32.deriveChildSecret (hardened)` | `1,030.0 ns` | **`674.1 ns`** | `1,483,459 ops/s` | **1.53x** |
| `bip32.deriveChildSecret (normal)` | `544.04 us` | **`35.75 us`** | `27,972 ops/s` | **15.22x** |
| `bip32.deriveChildPublicWithTweak` | `592.31 us` | **`43.98 us`** | `22,738 ops/s` | **13.47x** |
| **MuSig2\* Multi-Signatures (BIP-0327 over Decaf448)** | | | | |
| `musig2.sortPubkeys (8 keys, CT)` | — *(non-CT sort)* | **`256.2 ns`** | `3,903,201 ops/s` | — |
| `musig2.keyAgg (2-of-2)` | `592.76 us` | **`106.46 us`** | `9,393 ops/s` | **5.57x** |
| `musig2.keyAgg (3-of-3)` | `1,138.29 us` | **`195.96 us`** | `5,103 ops/s` | **5.81x** |
| `musig2.applyTweak` | `613.18 us` | **`51.05 us`** | `19,589 ops/s` | **12.01x** |
| `musig2.nonceGen (hedged)` | `1,133.76 us` | **`86.74 us`** | `11,529 ops/s` | **13.07x** |
| `musig2.counterNonceGen` | `1,134.10 us` | **`86.65 us`** | `11,541 ops/s` | **13.09x** |
| `musig2.nonceAgg (2-of-2)` | `145.85 us` | **`49.85 us`** | `20,060 ops/s` | **2.93x** |
| `musig2.nonceAgg (3-of-3)` | `194.96 us` | **`66.53 us`** | `15,031 ops/s` | **2.93x** |
| `musig2.sessionInit` | `639.44 us` | **`123.07 us`** | `8,126 ops/s` | **5.20x** |
| `musig2.partialSign` *(incl. fault self-verify)* | `3,728.20 us` | **`302.05 us`** | `3,311 ops/s` | **12.34x** |
| `musig2.partialVerify` | `1,702.93 us` | **`238.30 us`** | `4,196 ops/s` | **7.15x** |
| `musig2.partialSigAgg (2-of-2)` | `72.15 us` | **`24.58 us`** | `40,684 ops/s` | **2.94x** |
| `musig2.deterministicSign (2-of-2)` | `6,733.76 us` | **`526.26 us`** | `1,900 ops/s` | **12.80x** |
| `musig2 2-of-2 round-trip (cached ctx)` | `10,584.97 us` | **`981.87 us`** | `1,019 ops/s` | **10.78x** |
| `musig2 2-of-2 round-trip (full)` | `11,195.91 us` | **`1,089.07 us`** | `918 ops/s` | **10.28x** |
| `musig2 3-of-3 round-trip (full)` | `16,619.69 us` | **`1,583.41 us`** | `632 ops/s` | **10.50x** |

### Why Each Protocol Path Accelerated

1. **Generator multiplication (`20.2x` faster in-memory `Element.scalarMulBase`: `26.35 us`; `15.5x` wire-to-wire `derivePublicKey`: `34.25 us`)**:
   - `schnorr.sign` computes two base-point multiplications (`pk = x * G` and `R = k * G`), dropping from `1.09 ms` to **`70.3 us`** (**15.4x**); `KeyPair.fromSecretKey` (`34.8 us`) and `KeyPair.tweakAdd` (`34.9 us`) cache the derived `public_key` alongside `secret_key`.
   - `bip32.deriveChildSecret (normal)` (`35.8 us`, **15.2x**), `musig2.nonceGen` / `counterNonceGen` (`86.7 us`, **13.1x**), and `musig2.partialSign` (`302.1 us`, **12.3x**, reusing the derived signer point `P = x * G` inside BIP-0327 footnote-13 self-verification) benefit directly from the 2-lane NEON `umlal` limb-pair field product and barrier-protected $4 \times 16$ Comb table.
2. **Variable-base scalar multiplication (`6.9x` faster in-memory `Element.scalarMul`: `79.70 us`; `5.8x` wire-to-wire: `95.67 us`)**:
   - `schnorr.verify` (`s * G == R + e * P`: `125.0 us`, **8.7x**), `musig2.keyAgg` (`106.5 us` / `196.0 us`, **5.6x–5.8x**), `musig2.sessionInit` (`R1 + b * R2`: `123.1 us`, **5.2x**), and `musig2.partialVerify` (`238.3 us`, **7.2x**) use the signed 4-bit fixed-window constant-time ladder over completed coordinates.
3. **Canonical RFC 9496 point `decode` (`7.49 us`) & `encode` (`7.56 us`) + protocol deduplication**:
   - `musig2.nonceAgg` and `musig2.partialSigAgg` speed up by **2.9x**; `bip32.masterFromSeed` (`567 ns`) and hardened `deriveChildSecret` (`674 ns`) reuse precomputed `HmacState` pad midstates; `musig2.deterministicSign` (`526.3 us`, **12.8x**) folds `keyAgg` + `tweaks` into `buildKeyAggContextInto` and expands `(k1, k2)` via `expandTaggedPairToScalars`.
4. **End-to-end constant-time verification (`zig build ct-check`)**:
   - Both `libschnorr448` (`18` C ABI functions) and the pure-Zig `schnorr448` shim (`tools/ct-trace/zig_shim.zig`) are verified under bare-metal QEMU instruction + memory-access tracing across **18 target/CPU/optimize configurations** (`300` traced calls per configuration across ARM Cortex-M4, AArch64, x86-64 SSE2/AVX2, and RISC-V in `ReleaseFast`, `ReleaseSafe`, `ReleaseSmall`, and `Debug`).

---

## Comparison with Other Curve448 / Decaf448 Signature & Multi-Signature Libraries

### 1. Protocol & Feature Matrix

`schnorr448.zig` is currently the **only** open-source library implementing native **RFC 9496 Decaf448 Schnorr signatures**, homomorphic **BIP-32** key derivation, and non-interactive **BIP-0327 MuSig2\*** key/signature aggregation:

| Library | Lang | Prime-Order Decaf448 Group | Native Decaf448 Schnorr (`56B` pk / `112B` sig) | Cofactor-4 `Ed448` (`57B` pk / `114B` sig) | Homomorphic BIP-32 Tweaking | Multi-Party Schnorr | Constant-Time / `no_std` |
| --- | --- | :---: | :---: | :---: | :---: | --- | --- |
| **`schnorr448.zig` (`v0.2.0`)** | Zig + C, Rust, Swift, Kotlin, Python, JS/Wasm | Yes (via `decaf448`) | **Yes** (hedged + det. SHA-256) | Out of scope (prime-order only) | **Yes** (`xprv`/`xpub` + tweak export) | **BIP-0327 `MuSig2*`** ($n$-of-$n$, non-interactive `keyAgg`, BIP-32 tweaks, stateless `deterministicSign`) | Yes (`zero-libc`, `no-alloc`, QEMU `ct-check`, Cortex-M4 & Wasm) |
| **`libdecaf` / `libgoldilocks`** | C | Yes | No | Yes (RFC 8032 EdDSA) | No (clamped EdDSA keys) | None | Yes |
| **`crrl` (`v0.9.0`)** | Rust | Yes (`decaf448`) | No | Yes (`ed448`) | No | **RFC 9591 `FROST(Ed448)`** (requires DKG / dealer; 57B Ed448, no `MuSig2` `keyAgg`) | Yes (`no_std`) |
| **`frost-ed448` (`v3.0.0`, Zcash)** | Rust | Via `ed448-goldilocks` (unused by sigs) | No | Yes (RFC 9591 Schnorr on Ed448) | No (`frost-rerandomized` randomizer only) | **RFC 9591 `FROST(Ed448)`** (requires DKG / dealer; 57B Ed448, no `MuSig2` `keyAgg`) | `no_std` + `alloc` |
| **`ed448-goldilocks-plus` (`v0.18`) / `cx448` (`v0.1`)** | Rust | Yes | No | Yes (RFC 8032 EdDSA) | No | None | `no_std` |
| **`curve448` (`v0.1`)** | Rust | Yes | No | Yes (RFC 8032 EdDSA) | No | None | Pure Rust |
| **`@noble/curves` (`v1.x`)** | JS / TS | Yes | No | Yes (RFC 8032 EdDSA) | No | None (`MuSig2` is `secp256k1`-only) | JS `BigInt` (non-CT) |

### 2. Performance Comparison on Identical Hardware (Apple M3 Max, `aarch64-macos`)

Combining the measured `decaf448.zig v0.2.0` (`f6d9863`) 6-way primitive benchmarks (`deps/decaf448.zig/bench/README.md`) with our 5-run `schnorr448.zig` medians on the same Apple M3 Max:

| Implementation | Underlying Primitives (`scalarMulBase` / `scalarMul` / `decode` / `encode`) | Single-Sig `sign` (from `sk`, derives `pk` + `R`) | Single-Sig `verify` (constant-time) | 2-Round Multi-Sig Round 1 (`nonceGen`) | Full 2-of-2 Multi-Sig Session |
| --- | --- | ---: | ---: | ---: | ---: |
| **`schnorr448.zig v0.2.0`** *(Decaf448 Schnorr & MuSig2\*)* | **`26.4` / `79.7` / `7.5` / `7.6 us`** *(in-mem)*; **`34.3` / `95.7 us`** *(wire)* | **`70.3 us`** *(~35.5 us if `pk` cached)* | **`125.0 us`** | **`86.7 us`** | **`981.9 us`** *(cached ctx, incl. 2x fault self-verify)* |
| `schnorr448.zig v0.1.0` *(Decaf448 baseline)* | `532.3` / `552.8` / `22.2` / `59.4 us` | `1,086.7 us` | `1,087.7 us` | `1,133.8 us` | `10,585.0 us` |
| C `libdecaf` (`clang -O3`, `uint64_t` + `__uint128_t`, *Ed448 only*) | `23.1` / `78.5` / `6.4` / `~6.4 us` *(wire)* | `~55–70 us` *(Ed448)* | `~98–115 us` *(Ed448)* | — *(no MuSig2/FROST)* | — |
| Rust `ed448-goldilocks 0.9` (`--release`, `fiat_u64`) | `232.4` / `241.4` / `8.2` / `~8.2 us` *(wire)* | `~475 us` | `~490 us` | — | — |
| Rust `ed448-goldilocks-plus 0.18` / `frost-ed448 3.0` | `538.9` / `608.9` / `29.3` / `~29 us` *(wire)* | `~1,090 us` | `~1,180 us` | `~1,080 us` *(FROST R1)* | `~4,500+ us` *(FROST 2-of-2, after DKG)* |
| Rust `cx448 0.1.1` (`--release`, *Ed448 EdDSA only*) | `512.5` / `536.1` / `24.0` / `~24 us` *(wire)* | `~1,035 us` | `~1,075 us` | — *(no MuSig2/FROST)* | — |

Key takeaways:
- Using portable 32-bit `u32 * u32 -> u64` limbs (`zero` inline assembly, `zero` `u128`), `schnorr448.zig v0.2.0` achieves **`70.3 us` single-signer `sign` (`14.2k sig/s`)**, **`125.0 us` `verify` (`8.0k verifications/s`)**, **`526.3 us` stateless `deterministicSign`**, and **`981.9 us` (`1,089.1 us` uncached) full 2-of-2 MuSig2\* sessions** (including mandatory BIP-0327 footnote-13 fault-detection self-verification on every partial signature).
- Across the Curve448 Rust ecosystem, `schnorr448.zig` is **~4x–15x faster** on group and signing operations while remaining completely `libc`-free, heap-free, and constant-time verified across 32-bit and 64-bit targets.
