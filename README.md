# Schnorr448.zig and libdecaf448_schnorr_bip32

*__NB: The library has not undergone a full audit yet; use it at your own risks.
It is strictly advised against using the library in any production system.__*

A minimal, human-auditable, native Zig implementation of **hedged deterministic SHA-256 Schnorr signatures** and **HMAC-SHA256 BIP-32-like hierarchical key derivation** over the **Decaf448** prime-order elliptic curve group ([RFC 9496](https://www.rfc-editor.org/rfc/rfc9496)), built strictly on top of [`decaf448.zig`](https://github.com/cyphernet-labs/decaf448.zig). Exports a pure Zig module (`decaf448_schnorr_bip32`), a freestanding static C library (`libdecaf448_schnorr_bip32.a` + `include/decaf448_schnorr_bip32.h`), and zero-dependency `#[no_std]` Rust crates (`schnorr448-ffi` + `schnorr448`).

Designed for security-critical systems, hardware wallets, and bare-metal embedded targets:

- **Small & auditable**: 453 non-comment lines of production Zig across 5 focused files (plus 66 non-comment lines in `include/decaf448_schnorr_bip32.h`) — readable end-to-end by a single human reviewer in under an hour, with all field, scalar, curve, group encoding, key validation, and homomorphic tweak math delegated to `decaf448.zig`.
- **Zero `libc`, zero allocator**: Pure freestanding Zig (`Zig 0.17.1`), bounded stack footprint, no OS syscalls, no heap allocation, no OS RNG, and a single pinned git-submodule dependency (`deps/decaf448.zig`).
- **Unbiased 446-bit scalar expansion**: Every Schnorr nonce $k$, Schnorr challenge $e$, BIP-32 master key, and BIP-32 child tweak is expanded via 4 counter-mode SHA-256 or HMAC-SHA256 blocks (128 bytes truncated to 112 bytes) and reduced modulo $\ell$ via `decaf448.Scalar.fromBytesWide` (RFC 9496 §5.4, statistical bias $< 2^{-448}$), eliminating biased-nonce lattice key-recovery attacks.
- **Hedged deterministic signing & strict non-malleability**: Identical branchless `aux_rand` masking (`null` behaves identically to 32 zero bytes) hedges against both absent/broken RNGs and fault/power side channels; verification enforces canonical non-identity `pk`, canonical `R`, and canonical $s < \ell$ over Decaf448's prime-order group (no cofactor or $y$-parity edge cases).
- **Explicit secret zeroization & composable C ABI**: Implements RFC 2104 HMAC-SHA256 directly over `Sha256` so every hash state, key block, `i_key_pad`, `o_key_pad`, `PRK`, nonce, masked key, tweak, and staged C buffer is wiped via `defer std.crypto.secureZero` / `Scalar.zeroize`; `libdecaf448_schnorr_bip32.a` exports only the 6 protocol symbols and links cleanly alongside `libdecaf448.a`.

### Scope

| In Scope | Out of Scope |
| --- | --- |
| Domain-separated BIP-340-style tagged SHA-256 & zeroizing HMAC-SHA256 | Re-implementing Goldilocks $\mathbb{F}_p$, $\mathbb{Z}_\ell$, Edwards448, or Decaf448 math (delegated to `decaf448.zig`) |
| 112-byte counter-mode uniform scalar expansion mod $\ell$ | EdDSA / Ed448 (RFC 8032) signing or 57-byte Edwards448 point encodings |
| Hedged deterministic Schnorr sign & strict non-malleable verify (32-byte digests) | Arbitrary-length streaming message signing (callers pre-hash to 32 bytes) |
| HMAC-SHA256 BIP-32-like `xprv`/`xpub` master, hardened, and non-hardened derivation | X448 Diffie-Hellman, ECIES, or encryption schemes |
| Homomorphic public/private derivation (`xpub(derive(xprv, i)) == derive(xpub, i)`) | Batch verification, multi-signatures (MuSig2), threshold schemes |
| Freestanding typed C99/C11/C++ static library & header composing `"decaf448.h"` | BIP-39 mnemonics, Base58/Bech32 serialization, OS RNG, or heap allocation |

---

## Protocol Specification

All protocol hashes use six pairwise-distinct domain-separation tags centralized in `src/hash.zig`:

| Constant | Tag String | Primitive | Counter | Purpose |
| --- | --- | --- | --- | --- |
| `schnorr_aux` | `"decaf448/schnorr/aux"` | Tagged SHA-256 | `0..1` (56 B) | Auxiliary randomness mask XORed with `sk` |
| `schnorr_nonce` | `"decaf448/schnorr/nonce"` | Tagged SHA-256 | `0..3` (112 B → mod $\ell$) | Uniform 446-bit Schnorr nonce $k$ |
| `schnorr_challenge` | `"decaf448/schnorr/challenge"` | Tagged SHA-256 | `0..3` (112 B → mod $\ell$) | Uniform 446-bit Schnorr challenge $e$ |
| `bip32_master` | `"decaf448/bip32/master"` | HMAC-SHA256 key | — | Master `PRK` extraction from seed ($\ge 16$ B) |
| `bip32_tweak` | `"decaf448/bip32/tweak"` | HMAC-SHA256 | `1..4` (112 B → mod $\ell$) | Master secret key and child additive tweak |
| `bip32_chain` | `"decaf448/bip32/chain"` | HMAC-SHA256 | `0x01` (32 B) | Master and child 32-byte chain code |

- **Tagged SHA-256 (`taggedSha256`)**: $\text{SHA-256}(\text{SHA-256}(\text{tag}) \parallel \text{SHA-256}(\text{tag}) \parallel \text{chunks}\dots)$, with the 64-byte prefix precomputed at `comptime`.
- **Uniform scalar expansion**:
  - `expandTaggedToScalar(tag, chunks)`: concatenates `taggedSha256(tag, chunks || counter)` for `counter = 0..3`, truncates to the first 112 bytes, and reduces via `decaf448.Scalar.fromBytesWide` (little-endian mod $\ell$).
  - `expandHmacToScalar(prk, domain)`: concatenates `HMAC-SHA256(prk, domain || counter)` for `counter = 1..4`, truncates to the first 112 bytes, and reduces via `decaf448.Scalar.fromBytesWide`.
- **Schnorr signatures (`112` bytes: `R || s`) over 32-byte `digest`**:
  - `sign(sk, digest, aux_rand)`: validates canonical $x \in [1, \ell - 1]$, computes canonical `pk = (x * G).encode()`, masks `masked_x = sk XOR expandTagged56(schnorr_aux, aux_rand orelse zero32)`, derives $k = \text{expandTaggedToScalar}(\text{schnorr\_nonce}, \text{masked\_x} \parallel \text{pk} \parallel \text{digest})$ (rejecting $k = 0$), computes `R = (k * G).encode()`, derives $e = \text{expandTaggedToScalar}(\text{schnorr\_challenge}, R \parallel \text{pk} \parallel \text{digest})$, computes $s = (k + e \cdot x) \bmod \ell$, and outputs `R || s.toBytes()`.
  - `verify(pk, digest, sig)`: decodes canonical non-identity $P$, canonical $R = \text{sig}[0..56]$, and canonical $s = \text{sig}[56..112] < \ell$, recomputes $e$, and checks $s \cdot G = R + e \cdot P$ via `decaf448.Element.eql`.
- **BIP-32-like extended keys (`88` bytes: 56-byte key + 32-byte `chain_code`)**:
  - `masterFromSeed(seed)` (`seed.len >= 16`): `PRK = HMAC-SHA256(bip32_master, seed)`, `seckey = expandHmacToScalar(PRK, bip32_tweak)` (rejecting $0$), `chain_code = HMAC-SHA256(PRK, bip32_chain || 0x01)`.
  - `deriveChildSecret(parent, index)`: hardened (`index >= 0x8000_0000`) hashes `0x00 || parent.seckey || be32(index)`; non-hardened (`index < 0x8000_0000`) hashes `0x01 || derivePublicKey(parent.seckey) || be32(index)` under `HMAC-SHA256(parent.chain_code, ...)`, expands `tweak` and `child_cc`, and adds `tweak` via `decaf448.tweakAddSecret` (mapping zero cancellation to `DerivationFailed`).
  - `deriveChildPublic(parent, index)`: rejects hardened indices (`HardenedPublicDerivation`), validates canonical non-identity `parent.pubkey`, evaluates the identical non-hardened `PRK`/`tweak`/`child_cc`, and adds `tweak * G` via `decaf448.tweakAddPublic` (mapping identity cancellation to `DerivationFailed`).

---

## Architecture & Code Layout

All protocol logic sits strictly above the public `decaf448` Zig module, with all hashing and secret-state wiping centralized in `src/hash.zig`:

```text
deps/decaf448.zig (decaf448 module) ──┬──▶ src/hash.zig ──┬──▶ src/schnorr.zig ──┐
                                      │                   └──▶ src/bip32.zig   ──┼──▶ src/root.zig ──▶ src/c_api.zig ──▶ include/decaf448_schnorr_bip32.h
                                      └───────────────────────(direct imports)───┘                                                    ▲
deps/decaf448.zig/include/decaf448.h ─────────────────────────────────────────────────────────────────────────────────────────────────┘
```

| File | Prod Lines | Prod SLOC* | Purpose |
| --- | ---: | ---: | --- |
| `src/hash.zig` | 147 | 104 | 6 domain tags, comptime-prehashed tagged SHA-256, 112-byte expansion, zeroizing RFC 2104 HMAC-SHA256 |
| `src/schnorr.zig` | 129 | 53 | Hedged deterministic 112-byte `(R \|\| s)` `sign` and strict non-malleable `verify` |
| `src/bip32.zig` | 188 | 93 | `masterFromSeed`, `toExtendedPublic`, hardened/non-hardened `deriveChildSecret`, homomorphic `deriveChildPublic` |
| `src/root.zig` | 67 | 28 | Pure-Zig public module re-exports (zero C `export fn` symbols) |
| `src/c_api.zig` | 289 | 175 | 6 `callconv(.c)` exports, ABI layout assertions, null & aliasing guards, secret wiping |
| `include/decaf448_schnorr_bip32.h` | 273 | 66 | Freestanding C99/C11/C++ header (`<stddef.h>`, `<stdint.h>`, `"decaf448.h"` only) |
| **Total (`src/*.zig`)** | **820** | **453** | *(Plus 2,152 lines of inline unit, RFC 4231, C ABI parity, and taint tests)* |

*\*Non-comment, non-blank production source lines (excluding inline `test` sections).*

---

## Building & Testing

Requires **Zig `0.17.1`** (`minimum_zig_version` in `build.zig.zon`) and the `deps/decaf448.zig` git submodule:

```sh
# Clone with submodule (or initialize in an existing checkout)
git submodule update --init --recursive

# Build static library and install C header into zig-out/
zig build -Doptimize=ReleaseFast
# Produces:
#   zig-out/lib/libdecaf448_schnorr_bip32.a
#   zig-out/include/decaf448_schnorr_bip32.h

# Run all 60 test runs across 3 test suites (Zig unit/integration, C ABI & header parity,
# and dual-library static linking of libdecaf448.a + libdecaf448_schnorr_bip32.a)
zig build test --summary all
zig build test -Doptimize=ReleaseSafe --summary all
zig build test -Doptimize=ReleaseFast --summary all

# Verify freestanding 32-bit MCU cross-compilation (ARM Cortex-M4, zero libc)
zig build check-embedded -Doptimize=ReleaseFast
zig build check-embedded -Doptimize=ReleaseSmall

# Build and test Rust crates (`schnorr448-ffi` and `schnorr448`, including `no_std`)
cargo test --workspace
cargo test --workspace --no-default-features
```

---

## Usage

### Native Zig Module

`src/root.zig` exports zero C symbols, so downstream Zig packages can safely import `"decaf448_schnorr_bip32"` even when `libdecaf448.a` and `libdecaf448_schnorr_bip32.a` are also linked in the same binary.

Add the package to your `build.zig.zon` and import the `"decaf448_schnorr_bip32"` module in `build.zig`:

```zig
const proto = @import("decaf448_schnorr_bip32");

pub fn example(seed: []const u8, digest: proto.Digest, aux_rand: ?proto.AuxRand) !void {
    // Derive master extended secret key (seed must be >= 16 bytes)
    var master = try proto.masterFromSeed(seed);
    defer {
        proto.decaf448.zeroize(&master.seckey);
        proto.decaf448.zeroize(&master.chain_code);
    }

    // Hardened account derivation: m / 44'
    var account = try proto.deriveChildSecret(master, proto.HARDENED_BIT | 44);
    defer {
        proto.decaf448.zeroize(&account.seckey);
        proto.decaf448.zeroize(&account.chain_code);
    }
    const account_xpub = try proto.toExtendedPublic(account);

    // Non-hardened homomorphic derivation: m / 44' / 7
    var child = try proto.deriveChildSecret(account, 7);
    defer {
        proto.decaf448.zeroize(&child.seckey);
        proto.decaf448.zeroize(&child.chain_code);
    }
    const child_xpub = try proto.deriveChildPublic(account_xpub, 7);

    // Sign with private key (hedged if aux_rand != null, deterministic if null)
    // and verify against the publicly derived extended public key
    const sig = try proto.sign(child.seckey, digest, aux_rand);
    try proto.verify(child_xpub.pubkey, digest, sig);
}
```

### C / C++ Static Library

`include/decaf448_schnorr_bip32.h` includes `"decaf448.h"` directly and reuses `decaf448_seckey_t`, `decaf448_pubkey_t`, `DECAF448_OK`, `DECAF448_ERR_NULL_PTR`, and `DECAF448_ERR_INVALID_KEY`. Compile with include paths for both headers and link `libdecaf448_schnorr_bip32.a` alongside `libdecaf448.a` (if you also call core functions such as `decaf448_zeroize` or `decaf448_pubkey_validate`; zero symbol collisions, no `-lm`, no libc runtime dependency):

```c
#include "decaf448_schnorr_bip32.h"

int derive_and_sign(
    decaf448_sig_t *out_sig,
    decaf448_xpub_t *out_child_xpub,
    const uint8_t *seed,
    size_t seed_len,
    const decaf448_digest_t *digest,
    const decaf448_aux_rand_t *aux_rand /* may be NULL for pure determinism */
) {
    decaf448_xprv_t xprv;
    int rc = decaf448_bip32_master_from_seed(&xprv, seed, seed_len);
    if (rc != DECAF448_OK) {
        return rc;
    }

    /* In-place aliasing (out_child == parent) is safe on all derive functions */
    rc = decaf448_bip32_derive_xprv(&xprv, &xprv, DECAF448_HARDENED_BIT | 44u);
    if (rc == DECAF448_OK) {
        rc = decaf448_bip32_derive_xprv(&xprv, &xprv, 7u);
    }
    if (rc == DECAF448_OK) {
        rc = decaf448_bip32_xpub_from_xprv(out_child_xpub, &xprv);
    }
    if (rc == DECAF448_OK) {
        rc = decaf448_schnorr_sign(out_sig, &xprv.seckey, digest, aux_rand);
    }

    decaf448_zeroize(&xprv, sizeof(xprv));
    return rc;
}
```

#### C API Summary

All 6 exported symbols use typed wrapper structs (`decaf448_sig_t` 112 B, `decaf448_digest_t` 32 B, `decaf448_aux_rand_t` 32 B, `decaf448_chaincode_t` 32 B, `decaf448_xprv_t` 88 B, `decaf448_xpub_t` 88 B), check all required pointers for `NULL` (`aux_rand` is nullable; `seed == NULL` always fails even when `seed_len == 0`), stage results on the stack so in-place pointer aliasing (`out == in`) is always safe and error paths leave outputs untouched, and return `0` (`DECAF448_OK`) or a negative status code:

- **Schnorr signatures (2)**: `decaf448_schnorr_sign`, `decaf448_schnorr_verify`
- **BIP-32-like derivation (4)**: `decaf448_bip32_master_from_seed`, `decaf448_bip32_xpub_from_xprv`, `decaf448_bip32_derive_xprv`, `decaf448_bip32_derive_xpub`

Status codes:
- Shared (`decaf448_status_t`, from `decaf448.h`): `DECAF448_OK (0)`, `DECAF448_ERR_NULL_PTR (-1)`, `DECAF448_ERR_INVALID_KEY (-4)`
- Protocol (`decaf448_proto_status_t`): `DECAF448_ERR_INVALID_SIG (-100)`, `DECAF448_ERR_VERIFY_FAILED (-101)`, `DECAF448_ERR_INVALID_SEED (-102)`, `DECAF448_ERR_HARDENED_PUB (-103)`, `DECAF448_ERR_DERIVATION (-104)`

### Rust Crates (`schnorr448` & `schnorr448-ffi`)

The workspace under `crates/` provides two `#![no_std]`-compatible crates with zero external Rust dependencies:

- `crates/schnorr448-ffi`: Raw `#[repr(C)]` FFI bindings for `include/decaf448_schnorr_bip32.h` and `include/decaf448.h`. Compiles `libdecaf448_schnorr_bip32.a` and `libdecaf448.a` automatically into Cargo's `OUT_DIR` via `zig build-lib` (or links prebuilt archives when `SCHNORR448_LIB_DIR` is set).
- `crates/schnorr448`: Safe, zero-allocation native Rust API (`SecretKey`, `PublicKey`, `Keypair`, `Tweak`, `Signature`, `ExtendedSecretKey` / `Xprv`, `ExtendedPublicKey` / `Xpub`, `ChildIndex`, and `decaf448::{Scalar, Element}`) with automatic `Drop` zeroization (`decaf448_zeroize`), constant-time secret comparisons, and redacted `Debug` formatting.

```rust
use schnorr448::{AuxRand, ChildIndex, Digest, Error, Xprv};

pub fn example(seed: &[u8], digest: &Digest, aux_rand: Option<&AuxRand>) -> Result<(), Error> {
    let master = Xprv::master_from_seed(seed)?;

    // Hardened account derivation: m / 44'
    let account = master.derive_child(ChildIndex::hardened(44)?)?;
    let account_xpub = account.to_extended_public();

    // Non-hardened homomorphic derivation: m / 44' / 7
    let child = account.derive_child(ChildIndex::normal(7)?)?;
    let child_xpub = account_xpub.derive_child(ChildIndex::normal(7)?)?;

    let sig = child.sign(digest, aux_rand)?;
    child_xpub.verify(digest, &sig)
}
```

---

## Human Audit Guide

This repository was intentionally structured so that **one experienced cryptographer or systems engineer can audit every line of protocol code by eye** without wading through finite-field limbs, curve formulas, code generators, or deep dependency trees.

A complete manual audit of `schnorr448.zig` — including line-by-line transcript review, zeroization inspection, independent Python cross-verification, side-channel checks, and disassembly inspection — should take **~1–2 hours**.

> **Important dependency boundary**: This library delegates all Goldilocks $\mathbb{F}_p$, scalar $\mathbb{Z}_\ell$, Edwards448, RFC 9496 Decaf448 encoding/decoding, key validation, and homomorphic tweak arithmetic to `deps/decaf448.zig`. A production-grade security review **must also complete the separate audit of `deps/decaf448.zig`** following its own [Human Audit Guide](deps/decaf448.zig/README.md#human-audit-guide) (~2–4 hours).

Follow the bottom-up methodology below rather than reading files in random order.

### 1. Preparation: Pin Commits, Submodule, Compiler & Trust Boundary

1. **Pin exact revisions & compiler**: Record both the top-level commit (`git rev-parse HEAD`), the pinned `deps/decaf448.zig` submodule commit (`git submodule status`), and the exact Zig compiler version (`zig version`, expected `0.17.1`), because compiler codegen directly affects constant-time lowering and dead-store elimination of zeroization calls.
2. **Verify the dependency & import surface**:
   - Inspect `build.zig.zon`: confirm `.dependencies` contains **only** `.decaf448` (`deps/decaf448.zig`).
   - Scan all `@import(...)` statements across `src/*.zig`: confirm production code imports only `"std"`, `"decaf448"`, and sibling files (`hash.zig`, `schnorr.zig`, `bip32.zig`, `root.zig`), and that `@import("c_header")` appears **strictly inside `test` blocks** of `src/c_api.zig`.
   - Confirm RFC 9496 §6 encapsulation: `schnorr448.zig` only uses public `decaf448` abstractions (`Scalar`, `Element`, `SecretKey`, `PublicKey`, `Tweak`, `validateSecretKey`, `validatePublicKey`, `derivePublicKey`, `tweakAddSecret`, `tweakAddPublic`) and never inspects internal projective coordinates or field limbs.
3. **Inspect Zig's `Sha256` primitive**: Locate `<lib_dir>` from `zig env` and open `<lib_dir>/std/crypto/sha2.zig` for your pinned `Zig 0.17.1` toolchain to verify that `std.crypto.hash.sha2.Sha256` uses purely constant-time ARX operations (or constant-time SHA-NI/ARMv8-Crypto instructions) with no secret-indexed lookup tables. Note why `src/hash.zig` implements RFC 2104 `HMAC-SHA256` directly over `Sha256` rather than calling `std.crypto.auth.hmac.sha2.HmacSha256`: Zig's standard `Hmac` does not zeroize its `o_key_pad` or internal hash states on `final()`.

### 2. Recommended Bottom-Up Code Audit Order

Audit strictly from the bottom of the dependency graph upward, checking every concrete invariant below.

#### Phase 1 — Transcripts, Tagged Hashing & HMAC: `src/hash.zig` (lines 1–147, 104 SLOC)

Check these five high-risk areas line-by-line:

1. **Domain-separation table (`tags`, lines 18–25)**:
   - Confirm all 6 tag strings are pairwise distinct, human-readable, and used in non-overlapping cryptographic roles:
     - Tagged SHA-256 prefix: `schnorr_aux`, `schnorr_nonce`, `schnorr_challenge`
     - HMAC key: `bip32_master`
     - HMAC data + counter: `bip32_tweak` (counters `1..4`), `bip32_chain` (counter `0x01`)
   - Confirm no call site passes raw untagged SHA-256 or reuses a tag across different transcript shapes.
2. **BIP-340-style tagged SHA-256 (`tagHash`, `taggedInit`, `taggedSha256`, lines 28–59)**:
   - Confirm `taggedInit` hashes `SHA256(tag) || SHA256(tag)` (exact 64-byte SHA-256 block) at `comptime` and matches a runtime evaluation.
   - Confirm `taggedSha256` wipes its `Sha256` state via `defer std.crypto.secureZero(u8, std.mem.asBytes(&h))`.
3. **Uniform 446-bit scalar expansion (`expandTaggedBlocks`, `expandTaggedToScalar`, `expandTagged56`, lines 63–92)**:
   - Confirm `expandTaggedToScalar` evaluates **4** counter blocks (`counter = 0, 1, 2, 3`, 128 bytes total), takes the first **112 bytes** (896 bits), and reduces via `decaf448.Scalar.fromBytesWide` (matching RFC 9496 §5.4). Independently verify the statistical bias bound: for $2^{896} = q\ell + r$ ($0 \le r < \ell < 2^{446}$), total variation distance from uniform on $\mathbb{Z}_\ell$ is $\frac{r(\ell - r)}{\ell \cdot 2^{896}} \le \frac{\ell}{4 \cdot 2^{896}} < 2^{-452} \ll 2^{-128}$, completely eliminating biased-nonce Hidden Number Problem (HNP) / lattice key recovery.
   - Confirm `expandTagged56` evaluates **2** counter blocks (`0, 1`, 64 bytes) and slices `buf[0..56]`.
   - Confirm `base`, every per-iteration `h`, and `buf` all have immediate `defer std.crypto.secureZero(...)`.
4. **RFC 2104 HMAC-SHA256 (`hmacSha256`, lines 98–134)**:
   - Verify exact RFC 2104 compliance: if `key.len > 64`, hash `key` into `key_block[0..32]` with trailing zeros; otherwise copy into `key_block[0..key.len]` with trailing zeros; XOR with `0x36` (`i_key_pad`) and `0x5c` (`o_key_pad`); compute `SHA256(o_key_pad || SHA256(i_key_pad || chunks...))`.
   - Verify constant-time behavior: the sole branch is `key.len > 64` on the **public** key length (in this library, `key` is either the 21-byte constant `tags.bip32_master` or a fixed 32-byte `chain_code` / `PRK` — never secret-dependent length or bytes).
   - Verify **all 7** secret stack buffers have immediate `defer std.crypto.secureZero`: `key_block`, `key_hash`, `i_key_pad`, `o_key_pad`, `inner_hash`, `inner_digest`, and `outer_hash`.
5. **HMAC scalar expansion (`expandHmacToScalar`, lines 139–147)**:
   - Confirm 1-based counters `1..4` (`@intCast(i + 1)`) over `HMAC-SHA256(prk, domain || counter)`, taking `buf[0..112]` into `Scalar.fromBytesWide`, and `defer std.crypto.secureZero(u8, &buf)`.

#### Phase 2 — Hedged Deterministic Schnorr Signatures: `src/schnorr.zig` (lines 1–129, 53 SLOC)

Check these six cryptographic invariants line-by-line:

1. **Key parsing & mandatory public-key binding (`sign`, lines 71–76)**:
   - Confirm `sk` is parsed strictly with `Scalar.fromBytesCanonical` and `x.isZero()` is rejected (`error.InvalidSecretKey`).
   - Confirm `pk` is **always recomputed** as `(x * G).encode()` (never accepted from the caller) and hashed into **both** the nonce derivation and the challenge derivation — preventing key-substitution attacks and catastrophic nonce reuse if a caller ever passed a mismatched public key.
2. **Branchless `aux_rand` hedging (`sign`, lines 78–88)**:
   - Confirm `effective_aux = aux_rand orelse @splat(0)` flows through the exact same `expandTagged56(tags.schnorr_aux, &.{&effective_aux})` and 56-byte `sk[i] ^ mask[i]` loop whether `aux_rand` is `null` or non-null (zero conditional skipping of hashing/XOR).
   - Verify security under both extremes: if `aux_rand` is fixed, zero, or attacker-controlled, `masked_x` is a bijection on `sk` and retains full secret key entropy; if `aux_rand` has fresh entropy, repeated signing of the same `(sk, digest)` produces independent nonces, defending against differential fault and power attacks.
3. **Nonce derivation, ambiguity freedom & zero rejection (lines 90–94)**:
   - Confirm `k = expandTaggedToScalar(tags.schnorr_nonce, &.{ &masked_x, &pk, &digest })` hashes fixed-length fields (`56 || 56 || 32 = 144` bytes — zero length/boundary ambiguity).
   - Confirm `if (k.isZero()) return error.DerivationFailed;` prevents outputting $R = \mathcal{I}$ and $s = e \cdot x$ (which would trivially leak $x = s \cdot e^{-1} \bmod \ell$!).
4. **Challenge & signature equation consistency (lines 95–106)**:
   - Confirm `e = expandTaggedToScalar(tags.schnorr_challenge, &.{ &r_bytes, &pk, &digest })` hashes fixed-length `56 || 56 || 32 = 144` bytes in the **exact same order** in both `sign` and `verify`.
   - Confirm additive sign convention matches: `sign` computes $s = (k + e \cdot x) \bmod \ell$, and `verify` checks $s \cdot G = R + e \cdot P$ (since $(k + ex)G = kG + e(xG) = R + eP$).
5. **Strict non-malleable verification (`verify`, lines 117–129)**:
   - Confirm canonical non-identity `pk` (`Element.decode(pk)` + `!p.isIdentity()` -> `InvalidPublicKey`).
   - Confirm canonical `R` (`Element.decode(sig[0..56])` -> `InvalidSignature`) and canonical $s < \ell$ (`Scalar.fromBytesCanonical(sig[56..112])` -> `InvalidSignature`, blocking $s \mapsto s + \ell$ malleability).
   - Confirm group equality uses `lhs.eql(rhs)` (RFC 9496 canonical group equality, not raw coordinate comparison).
   - *Protocol note for auditors*: `verify` allows $R = \mathcal{I}$ as a valid canonical Decaf448 element if and only if $s \cdot G = e \cdot P$ holds (i.e., the prover knows $x = s \cdot e^{-1} \bmod \ell$, which is unforgeable under DL and matches standard Schnorr/BIP-340 security proofs). If an enclosing protocol requires forbidding $R = \mathcal{I}$ explicitly, enforce it at the application boundary.
6. **Complete secret zeroization**: Confirm all 7 secret stack variables in `sign` (`x`, `effective_aux`, `mask`, `masked_x`, `k`, `ex`, `s`) have immediate `defer` wiping on both success and error paths.

#### Phase 3 — HMAC-SHA256 BIP-32 Derivation: `src/bip32.zig` (lines 1–188, 93 SLOC)

Check these five invariants line-by-line:

1. **Master key derivation (`masterFromSeed`, lines 81–96)**:
   - Confirm `seed.len < MIN_SEED_LEN` (`16`) returns `error.InvalidSeed`.
   - Confirm `PRK = hmacSha256(tags.bip32_master, &.{seed})`, `sk_scalar = expandHmacToScalar(prk, tags.bip32_tweak)`, zero scalar is rejected with `error.DerivationFailed`, and `cc = hmacSha256(&prk, &.{ tags.bip32_chain, &.{0x01} })`.
   - Confirm domain independence between `seckey` (`"decaf448/bip32/tweak" || 1..4`) and `chain_code` (`"decaf448/bip32/chain" || 0x01`).
2. **Hardened vs. non-hardened transcript separation (`deriveChildSecret`, `deriveChildPublic`, lines 117–170)**:
   - Confirm hardened indices (`index >= 0x8000_0000`) use prefix `0x00 || parent.seckey || be32(index)` (61 bytes), while non-hardened indices (`index < 0x8000_0000`) use prefix `0x01 || pk || be32(index)` (61 bytes). Fixed lengths plus distinct leading bytes (`0x00` vs. `0x01`) guarantee collision-free domain separation.
   - Confirm big-endian 4-byte index encoding (`std.mem.writeInt(u32, &idx_be, index, .big)`) matches across both functions.
3. **Exact public/private homomorphism & error mapping (`applyTweakSecret`, `applyTweakPublic`, lines 175–188)**:
   - Confirm non-hardened `deriveChildSecret` and `deriveChildPublic` compute byte-for-byte identical `prk`, `tweak`, and `child_cc`.
   - Confirm `parent.seckey` / `parent.pubkey` is validated **before** calling `applyTweak*`, and `tweak` comes directly from canonical `Scalar.toBytes()`. Because both inputs to `decaf448.tweakAddSecret` / `tweakAddPublic` are guaranteed canonical and non-zero/non-identity, any error returned by `tweakAdd*` is strictly zero/identity cancellation ($(sk + t) \equiv 0 \pmod \ell$), so mapping `catch return error.DerivationFailed` cannot mask an `InvalidSecretKey` or `InvalidPublicKey`.
4. **Hardened public rejection**: Confirm `deriveChildPublic` checks `if (index >= HARDENED_BIT) return error.HardenedPublicDerivation;` and validates `parent.pubkey` (rejecting non-canonical encodings and identity).
5. **Constant-time & secret wiping**: Confirm the hardened/non-hardened branch depends strictly on the public `index`, and confirm `prk`, `sk_scalar`, `tweak`, and `tweak_bytes` are wiped via `defer` on all paths.

#### Phase 4 — Pure-Zig Module Boundary: `src/root.zig` (lines 1–67, 28 SLOC)

1. Confirm **zero** `export fn` or `extern` declarations so importing the Zig module never injects C ABI symbols into downstream binaries.
2. Confirm every re-exported type, `Error` variant, `HARDENED_BIT`, and function matches `src/schnorr.zig` and `src/bip32.zig` identically.

#### Phase 5 — C ABI, Header Parity & Aliasing Safety: `include/decaf448_schnorr_bip32.h` (lines 1–273, 66 SLOC) & `src/c_api.zig` (lines 1–289, 175 SLOC)

1. **Freestanding header hygiene (`include/decaf448_schnorr_bip32.h`)**:
   - Confirm only `<stddef.h>`, `<stdint.h>`, and `"decaf448.h"` are included, wrapped in `#ifndef DECAF448_SCHNORR_BIP32_H` and `extern "C"`.
   - Confirm `decaf448_proto_status_t` (`-100 .. -104`) does not collide with `decaf448_status_t` (`0 .. -6`) in `decaf448.h`.
   - Confirm all macros, struct fields/sizes, and the 6 function prototypes match `src/c_api.zig` verbatim.
2. **Exact 6-symbol export surface & layout assertions (`src/c_api.zig`, lines 57–122)**:
   - Confirm only the 6 protocol functions have `pub export fn ... callconv(.c)` (no duplicated core `decaf448_*` symbols).
   - Confirm `comptime` checks verify `@sizeOf` and `@offsetOf` for all 8 `extern struct`s (`56`, `56`, `112`, `32`, `32`, `32`, `88` with `seckey@0`/`chain_code@56`, `88` with `pubkey@0`/`chain_code@56`).
   - Confirm `statusFromError` exhaustively maps every `root.Error` variant.
3. **Null-pointer discipline**:
   - Confirm every required pointer parameter is nullable (`?*`) and returns `DECAF448_ERR_NULL_PTR` before mutating outputs.
   - Confirm `aux_rand` in `decaf448_schnorr_sign` is the **only** optional pointer.
   - Confirm `decaf448_bip32_master_from_seed` checks `seed orelse return DECAF448_ERR_NULL_PTR` **before** slicing `seed_ptr[0..seed_len]`, so `seed == NULL` fails cleanly even when `seed_len == 0`.
4. **In-place aliasing, error atomicity & wiping (lines 134–289)**:
   - Confirm every output-writing function copies inputs (`aux_copy`, `in_xprv`, `in_parent`) and stages results (`staged`) on the stack before writing `out_ptr.*`, so `out_child == parent`, `out_xpub == xprv`, and overlapping memory regions are always safe and untouched on error.
   - Confirm every staged secret (`aux_copy`, `in_xprv`, `in_parent`, `staged.seckey`, `staged.chain_code`) is wiped via `defer std.crypto.secureZero`.

#### Phase 6 — Build Graph Verification: `build.zig` & `build.zig.zon`

1. Confirm `libdecaf448_schnorr_bip32.a` and `check-embedded` use `.link_libc = false` and are rooted at `src/c_api.zig` (while the public Zig module `decaf448_schnorr_bip32` is rooted at `src/root.zig`).
2. Confirm `dual_lib_tests` in `build.zig` genuinely links **both** `libdecaf448.a` and `libdecaf448_schnorr_bip32.a` through the translated C headers.

---

### 3. Independent Protocol & Cross-Implementation Verification

Never rely solely on tests written alongside the implementation.

#### A. Independent Pure-Python 3 End-to-End Oracle

The self-contained Python 3 script below (zero third-party packages — only `hashlib`, `hmac`, `struct`, `ctypes`) re-implements RFC 9496 Decaf448, BIP-340 tagged SHA-256, 112-byte counter-mode scalar expansion, HMAC-SHA256 BIP-32 (`m / 44' / 7`), and hedged Schnorr signing from scratch, then compares every output byte-for-byte against the compiled Zig library:

```sh
python3 - <<'EOF'
import ctypes, hashlib, hmac, os, struct, subprocess, sys, tempfile

p = 2**448 - 2**224 - 1
l = 2**446 - 13818066809895115352007386748515426880336692474882178609894547503885
d = -39081 % p
sqrt_md = pow(39081, (p + 1) // 4, p)
if sqrt_md & 1:
    sqrt_md = p - sqrt_md
invsqrt_md = pow(sqrt_md, -1, p)

def ct_abs(x):
    x %= p
    return (p - x) if (x & 1) else x

def sqrt_ratio_m1(u, v):
    r = (u * pow((u * v) % p, (p - 3) // 4, p)) % p
    return ((v * r * r) % p == u % p), ct_abs(r)

def ed_add(P, Q):
    x1, y1 = P; x2, y2 = Q
    dxxyy = (d * x1 * x2 * y1 * y2) % p
    x3 = ((x1 * y2 + y1 * x2) * pow((1 + dxxyy) % p, -1, p)) % p
    y3 = ((y1 * y2 - x1 * x2) * pow((1 - dxxyy) % p, -1, p)) % p
    return (x3, y3)

def ed_mul(P, k):
    R, Q = (0, 1), P
    while k:
        if k & 1: R = ed_add(R, Q)
        Q = ed_add(Q, Q)
        k >>= 1
    return R

def decaf_decode(b: bytes):
    s = int.from_bytes(b, "little")
    assert s < p and (s & 1) == 0
    ss = (s * s) % p
    u1 = (1 + ss) % p
    u2 = (u1 * u1 - 4 * d * ss) % p
    ok, invsqrt = sqrt_ratio_m1(1, (u2 * u1 * u1) % p)
    assert ok
    u3 = ct_abs(2 * s * invsqrt * u1 * sqrt_md)
    x = (u3 * invsqrt * u2 * invsqrt_md) % p
    y = ((1 - ss) * invsqrt * u1) % p
    return (x, y)

def decaf_encode(P) -> bytes:
    x, y = P
    t = (x * y) % p
    u1 = ((x + t) * (x - t)) % p
    _, invsqrt = sqrt_ratio_m1(1, u1 * (1 - d) * x * x)
    ratio = ct_abs(invsqrt * u1 * sqrt_md)
    u2 = (invsqrt_md * ratio - t) % p
    s = ct_abs(invsqrt * (1 - d) * x * u2)
    return s.to_bytes(56, "little")

G = decaf_decode(bytes([0x66] * 28 + [0x33] * 28))

def tagged_sha256(tag: str, *chunks: bytes) -> bytes:
    th = hashlib.sha256(tag.encode()).digest()
    h = hashlib.sha256(th + th)
    for c in chunks:
        h.update(c)
    return h.digest()

def expand_tagged_scalar(tag: str, *chunks: bytes) -> int:
    raw = b"".join(tagged_sha256(tag, *chunks, bytes([i])) for i in range(4))[:112]
    return int.from_bytes(raw, "little") % l

def expand_tagged_56(tag: str, *chunks: bytes) -> bytes:
    return b"".join(tagged_sha256(tag, *chunks, bytes([i])) for i in range(2))[:56]

def hmac_sha256(key: bytes, *chunks: bytes) -> bytes:
    return hmac.new(key, b"".join(chunks), hashlib.sha256).digest()

def expand_hmac_scalar(prk: bytes, domain: str) -> int:
    raw = b"".join(hmac_sha256(prk, domain.encode(), bytes([i])) for i in range(1, 5))[:112]
    return int.from_bytes(raw, "little") % l

# 1. Independently compute BIP-32 path m / 44' / 7 and hedged Schnorr signature
seed = bytes(range(32))
prk = hmac_sha256(b"decaf448/bip32/master", seed)
sk = expand_hmac_scalar(prk, "decaf448/bip32/tweak")
cc = hmac_sha256(prk, b"decaf448/bip32/chain\x01")

prk = hmac_sha256(cc, b"\x00" + sk.to_bytes(56, "little") + struct.pack(">I", 0x80000000 | 44))
sk = (sk + expand_hmac_scalar(prk, "decaf448/bip32/tweak")) % l
cc = hmac_sha256(prk, b"decaf448/bip32/chain\x01")
pk = decaf_encode(ed_mul(G, sk))

prk = hmac_sha256(cc, b"\x01" + pk + struct.pack(">I", 7))
sk = (sk + expand_hmac_scalar(prk, "decaf448/bip32/tweak")) % l
cc = hmac_sha256(prk, b"decaf448/bip32/chain\x01")
pk = decaf_encode(ed_mul(G, sk))

digest = hashlib.sha256(b"decaf448-audit-vector").digest()
aux = bytes([0xA5] * 32)
mask = expand_tagged_56("decaf448/schnorr/aux", aux)
masked_x = bytes(a ^ b for a, b in zip(sk.to_bytes(56, "little"), mask))
k = expand_tagged_scalar("decaf448/schnorr/nonce", masked_x, pk, digest)
R_bytes = decaf_encode(ed_mul(G, k))
e = expand_tagged_scalar("decaf448/schnorr/challenge", R_bytes, pk, digest)
s = (k + e * sk) % l
sig = R_bytes + s.to_bytes(56, "little")

# 2. Cross-check byte-for-byte against compiled src/c_api.zig
ext = ".dylib" if sys.platform == "darwin" else ".so"
with tempfile.TemporaryDirectory() as td:
    so_path = os.path.join(td, "libaudit" + ext)
    subprocess.check_call([
        "zig", "build-lib", "-dynamic", "-OReleaseFast",
        f"-femit-bin={so_path}",
        "--dep", "decaf448",
        "-Mroot=src/c_api.zig",
        "-Mdecaf448=deps/decaf448.zig/src/root.zig",
    ])
    lib = ctypes.CDLL(so_path)
    xprv = ctypes.create_string_buffer(88)
    assert lib.decaf448_bip32_master_from_seed(xprv, seed, len(seed)) == 0
    assert lib.decaf448_bip32_derive_xprv(xprv, xprv, 0x80000000 | 44) == 0
    assert lib.decaf448_bip32_derive_xprv(xprv, xprv, 7) == 0
    xpub = ctypes.create_string_buffer(88)
    assert lib.decaf448_bip32_xpub_from_xprv(xpub, xprv) == 0
    assert xprv.raw[:56] == sk.to_bytes(56, "little")
    assert xprv.raw[56:] == cc
    assert xpub.raw[:56] == pk
    assert xpub.raw[56:] == cc

    c_sig = ctypes.create_string_buffer(112)
    assert lib.decaf448_schnorr_sign(c_sig, xprv, digest, aux) == 0
    assert c_sig.raw == sig
    assert lib.decaf448_schnorr_verify(xpub, digest, c_sig) == 0
    print("OK: independent Python oracle matches libdecaf448_schnorr_bip32 byte-for-byte")
EOF
```

#### B. Differential Fuzzing & Strict Header Compliance

1. **Differential fuzzing**: Extend the oracle above to fuzz hundreds of random seeds (lengths 16..128), hardened and non-hardened derivation paths (including boundary indices `0`, `0x7FFF_FFFF`, `0x8000_0000`, `0xFFFF_FFFF`), null and random `aux_rand`, and adversarial malformed signatures (`R` non-canonical, `s >= l`, bit flips).
2. **Verify published standard test vectors**: Confirm the RFC 4231 HMAC-SHA256 test cases (TC 1, TC 2, TC 6 with 131-byte key) and BIP-340 `"BIP0340/challenge"` tag digest in `src/hash.zig` against the published RFC 4231 and BIP-340 specifications.
3. **Strict freestanding C99/C11/C++11 header check**:
   ```sh
   zig cc  -std=c99   -ffreestanding -Iinclude -Ideps/decaf448.zig/include -Wall -Wextra -Wpedantic -Werror -c -x c   include/decaf448_schnorr_bip32.h -o /tmp/schnorr448_hdr.o
   zig cc  -std=c11   -ffreestanding -Iinclude -Ideps/decaf448.zig/include -Wall -Wextra -Wpedantic -Werror -c -x c   include/decaf448_schnorr_bip32.h -o /tmp/schnorr448_hdr.o
   zig c++ -std=c++11 -ffreestanding -Iinclude -Ideps/decaf448.zig/include -Wall -Wextra -Wpedantic -Werror -c -x c++ include/decaf448_schnorr_bip32.h -o /tmp/schnorr448_hdr.o
   rm -f /tmp/schnorr448_hdr.o
   ```

---

### 4. Side-Channel, Symbol & Compiled-Binary Verification

Source-level constant-time code and `secureZero` calls are **necessary but not sufficient** — an optimizing compiler can still introduce secret-dependent branches or elide cleanup stores during lowering. Always audit the compiled archive built with your exact production flags and target CPU.

#### A. Symbol & Dual-Library Link Audit

```sh
# Native release archive
zig build -Doptimize=ReleaseFast
nm -g --defined-only zig-out/lib/libdecaf448_schnorr_bip32.a
nm -u zig-out/lib/libdecaf448_schnorr_bip32.a

# Freestanding ARM Cortex-M4 archive
zig build -Dtarget=thumb-freestanding-none -Dcpu=cortex_m4 -Doptimize=ReleaseSmall
nm -g --defined-only zig-out/lib/libdecaf448_schnorr_bip32.a
nm -u zig-out/lib/libdecaf448_schnorr_bip32.a
```

Verify:
- **Exactly the 6** global text (`T`) symbols are exported (`decaf448_schnorr_sign`, `decaf448_schnorr_verify`, `decaf448_bip32_master_from_seed`, `decaf448_bip32_xpub_from_xprv`, `decaf448_bip32_derive_xprv`, `decaf448_bip32_derive_xpub`).
- **Zero** duplicated core `decaf448_*` symbols (ensuring clean linking alongside `libdecaf448.a`).
- **Zero** `u128` compiler-rt symbols (`__multi3`, `__udivti3`), zero allocator/OS symbols, and zero `libc` runtime dependencies beyond standard compiler intrinsics (`memcpy`/`memset`/`bzero`) if emitted.

#### B. Disassembly, Zeroization & Stack-Budget Audit

Disassemble the release archive for your target architecture (`llvm-objdump -d` or `arm-none-eabi-objdump -d`):

```sh
llvm-objdump -d zig-out/lib/libdecaf448_schnorr_bip32.a > /tmp/schnorr448.asm
```

Inspect `decaf448_schnorr_sign`, `decaf448_bip32_master_from_seed`, and `decaf448_bip32_derive_xprv`:
- **Constant-time lowering**: Confirm no secret-dependent conditional branches inside SHA-256 compression, HMAC padding, `aux_rand` masking, 112-byte scalar reduction, or Decaf448 scalar multiplication (only public loop counters, pointer/key validation, `key.len > 64`, and `index >= HARDENED_BIT`).
- **Verify zeroization survived optimization**: Confirm that volatile zero-fill loops / `secureZero` stores are actually present in the lowered epilogues (both normal return and error return paths) for `Sha256` states, `key_block`, `i_key_pad`, `o_key_pad`, `prk`, `masked_x`, `k`, `x`, `tweak`, and C ABI staging buffers — not eliminated by dead-store optimization under `-OReleaseFast` / `-OReleaseSmall`.
- **Stack footprint on embedded MCUs**: Sum the stack-frame allocations (`sub sp, #...`) along the deepest call path (`decaf448_schnorr_sign` and `decaf448_bip32_derive_xprv`) in the Cortex-M4 disassembly to confirm peak stack usage fits comfortably within your firmware's stack budget (target $< 4\text{ KiB}$).

#### C. Dynamic Constant-Time Taint & Timing Tests

- **Valgrind / `ctgrind` taint check**: `src/schnorr.zig`, `src/bip32.zig`, `src/root.zig`, and `src/c_api.zig` include dedicated tests wrapping secret inputs (`sk`, `aux_rand`, `seed`, `parent.seckey`, `parent.chain_code`) with `std.crypto.timing_safe.classify` and `declassify` (which emit Valgrind memcheck client requests). On a Valgrind-supported Linux host (`x86_64-linux-gnu` / `aarch64-linux-gnu`), build the release test binary with `-fvalgrind` and run under Valgrind to confirm zero `"Conditional jump or move depends on uninitialised value(s)"` diagnostics on secret paths:
  ```sh
  zig test -fvalgrind -OReleaseFast --test-no-exec -femit-bin=/tmp/schnorr448-test \
      --dep decaf448 -Mroot=src/root.zig -Mdecaf448=deps/decaf448.zig/src/root.zig
  valgrind --error-exitcode=1 --track-origins=yes /tmp/schnorr448-test
  rm -f /tmp/schnorr448-test
  ```
- **Statistical timing test (`dudect`)**: On real target hardware, run a Welch's *t*-test harness comparing:
  1. `decaf448_schnorr_sign`: fixed vs. random `sk`, boundary keys (`1`, `l - 1`), and `aux_rand == NULL` vs. random `aux_rand` (confirming identical branchless hedging timing).
  2. `decaf448_bip32_derive_xprv`: fixed vs. random `(parent.seckey, parent.chain_code)` at both a fixed hardened index and a fixed non-hardened index.

---

### 5. Secret Memory Wiping, Protocol Pitfalls, Threat Model & Known Limitations

Auditors and integrators should evaluate these exact security boundaries:

- **In-scope protections**:
  - Software timing and cache/SRAM-bank side channels across SHA-256 transcripts, HMAC-SHA256 derivation, branchless `aux_rand` hedging, and (via `decaf448.zig`) table-free scalar and group arithmetic.
  - Unbiased 112-byte counter-mode scalar expansion (bias $< 2^{-448}$) preventing biased-nonce lattice key-recovery attacks.
  - Strict canonical validation and non-malleability (rejecting non-canonical/identity `pk`, non-canonical `R`, $s \ge \ell$, zero `sk`, zero nonce $k$, short seeds $< 16$ B, hardened public derivation, and tweak cancellations).
  - Explicit `defer` zeroization (`std.crypto.secureZero` / `Scalar.zeroize`) of all internal `Sha256` states, RFC 2104 HMAC key pads, `PRK`s, nonces, masked keys, tweaks, and C ABI staging buffers on both success and error paths.
- **Caller responsibilities & inherent protocol/ABI limits**:
  - **Pre-hashed 32-byte digests**: `sign` and `verify` accept fixed 32-byte digests, not arbitrary messages. Callers must hash raw messages with a collision-resistant 256-bit hash (e.g., SHA-256 with application-level domain separation) before signing.
  - **BIP-32 non-hardened parent recovery (inherent to BIP-32)**: Knowing a parent `xpub` (`pubkey` + `chain_code`) together with **any single** non-hardened child private key (`child_xprv.seckey`) recovers `parent.seckey = (child_seckey - tweak) mod l` and therefore compromises all sibling keys. Always place hardened derivation (`index >= HARDENED_BIT`) across trust or isolation boundaries (e.g., `m / 44' / coin' / account'`).
  - **Public metadata branches**: Validation error returns (`InvalidSeed`, `InvalidSecretKey`, `HardenedPublicDerivation`), `key.len > 64` in `hmacSha256`, `seed.len` in `masterFromSeed`, and hardened vs. non-hardened `index >= HARDENED_BIT` branch on public metadata/validity outcomes, not secret bytes. Callers should pass a fixed seed length (e.g., 32 or 64 bytes).
  - **Caller buffers**: Callers must wipe their own `seed`, `ExtendedSecretKey` (`seckey` and `chain_code`), `SecretKey`, and `AuxRand` buffers using `decaf448.zeroize` / `decaf448_zeroize`.
  - **Compiler register spills & by-value returns**: In Zig and C, passing or returning structs by value (`ExtendedSecretKey`, `Scalar`, `[56]u8`) can leave secret copies in CPU registers or caller stack spill slots outside the scope of `secureZero`. High-assurance enclaves and firmware requiring zero post-call remanence should scrub caller stack frames and volatile registers at the enclave/interrupt boundary.
- **Out-of-scope threats**:
  - Physical side-channel attacks (SPA/DPA power analysis, electromagnetic emanations) — while fresh `aux_rand` hedges nonce derivation, `decaf448.zig` does not include randomized projective coordinates or scalar blinding.
  - Fault-injection / glitching attacks (voltage, clock, laser) — though passing fresh `aux_rand` mitigates deterministic-nonce fault attacks where two executions on the same `(sk, digest)` yield a faulty and valid signature sharing the same nonce $k$.
  - Entropy generation / RNG quality for `seed` and `aux_rand`.

---

## References

- [decaf448.zig](https://github.com/cyphernet-labs/decaf448.zig) — Underlying RFC 9496 Decaf448 core math library & [Human Audit Guide](deps/decaf448.zig/README.md#human-audit-guide)
- [RFC 9496: The ristretto255 and decaf448 Groups](https://www.rfc-editor.org/rfc/rfc9496)
- [RFC 2104: HMAC: Keyed-Hashing for Message Authentication](https://www.rfc-editor.org/rfc/rfc2104) & [RFC 4231 Test Vectors](https://www.rfc-editor.org/rfc/rfc4231)
- [BIP-340: Schnorr Signatures for secp256k1](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki) (tagged hashing & hedged deterministic nonce design)
- [BIP-32: Hierarchical Deterministic Wallets](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki)
- [Architecture & Implementation Plan](docs/plan.md)
