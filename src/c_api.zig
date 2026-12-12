//! Freestanding C ABI layer for Decaf448 hedged deterministic SHA-256 Schnorr
//! signatures and HMAC-SHA256 BIP-32-like hierarchical key derivation.
//!
//! Exports ONLY the 6 protocol functions declared in
//! `include/decaf448_schnorr_bip32.h` for `libdecaf448_schnorr_bip32.a` (no
//! core `decaf448_*` symbols) so it links cleanly alongside `libdecaf448.a`
//! with zero duplicate symbols, zero libc dependency, and zero heap allocation.
//!
//! Safety & side-channel invariants:
//! - Every required pointer parameter is nullable and checked; passing `null`
//!   returns `DECAF448_ERR_NULL_PTR` without mutating any output buffer
//!   (`aux_rand` in `decaf448_schnorr_sign` is nullable; `seed == null` always
//!   fails with `DECAF448_ERR_NULL_PTR`, even when `seed_len == 0`).
//! - All outputs are staged in local stack variables before writing `out.*`, so
//!   in-place pointer aliasing (`out_child == parent`, overlapping buffers) is
//!   always safe and outputs remain untouched on error.
//! - Every staged secret temporary (`seckey`, `chain_code`, `aux_copy`) is
//!   securely wiped via `defer std.crypto.secureZero` on both success and error
//!   paths.

const std = @import("std");
const decaf448 = @import("decaf448");
const root = @import("root.zig");

// ============================================================================
// Status Codes (`decaf448.h` shared codes + `decaf448_proto_status_t`)
// ============================================================================

/// Operation succeeded.
pub const DECAF448_OK: c_int = 0;

/// A required pointer argument was NULL.
pub const DECAF448_ERR_NULL_PTR: c_int = -1;

/// Secret/public key is invalid, zero, or the group identity element.
pub const DECAF448_ERR_INVALID_KEY: c_int = -4;

/// Signature has a non-canonical `R` encoding or scalar `s >= l`.
pub const DECAF448_ERR_INVALID_SIG: c_int = -100;

/// Signature verification equation `s * G == R + e * P` did not hold.
pub const DECAF448_ERR_VERIFY_FAILED: c_int = -101;

/// Master seed length is shorter than 16 bytes.
pub const DECAF448_ERR_INVALID_SEED: c_int = -102;

/// Hardened index (`>= 0x80000000`) rejected for public child derivation.
pub const DECAF448_ERR_HARDENED_PUB: c_int = -103;

/// Derived master key, child key, or nonce cancelled to zero/identity.
pub const DECAF448_ERR_DERIVATION: c_int = -104;

// ============================================================================
// C ABI Wrapper Structs (matching `decaf448.h` and `decaf448_schnorr_bip32.h`)
// ============================================================================

/// Canonical 56-byte non-zero secret key scalar in `[1, l - 1]` (`decaf448_seckey_t`).
pub const Decaf448Seckey = extern struct { bytes: [56]u8 };

/// Canonical 56-byte non-identity public key encoding (`decaf448_pubkey_t`).
pub const Decaf448Pubkey = extern struct { bytes: [56]u8 };

/// Canonical 112-byte Schnorr signature encoding `R || s` (`decaf448_sig_t`).
pub const Decaf448Sig = extern struct { bytes: [112]u8 };

/// Fixed 32-byte pre-hashed message digest (`decaf448_digest_t`).
pub const Decaf448Digest = extern struct { bytes: [32]u8 };

/// Optional 32-byte auxiliary randomness for hedged signing (`decaf448_aux_rand_t`).
pub const Decaf448AuxRand = extern struct { bytes: [32]u8 };

/// 32-byte BIP-32 chain code (`decaf448_chaincode_t`).
pub const Decaf448Chaincode = extern struct { bytes: [32]u8 };

/// Extended private key: 56-byte secret key + 32-byte chain code (`decaf448_xprv_t`).
pub const Decaf448Xprv = extern struct {
    seckey: Decaf448Seckey,
    chain_code: Decaf448Chaincode,
};

/// Extended public key: 56-byte public key + 32-byte chain code (`decaf448_xpub_t`).
pub const Decaf448Xpub = extern struct {
    pubkey: Decaf448Pubkey,
    chain_code: Decaf448Chaincode,
};

comptime {
    if (@sizeOf(Decaf448Seckey) != 56 or @offsetOf(Decaf448Seckey, "bytes") != 0 or
        @sizeOf(Decaf448Seckey) != @sizeOf(decaf448.SecretKey))
        @compileError("Decaf448Seckey ABI layout mismatch");
    if (@sizeOf(Decaf448Pubkey) != 56 or @offsetOf(Decaf448Pubkey, "bytes") != 0 or
        @sizeOf(Decaf448Pubkey) != @sizeOf(decaf448.PublicKey))
        @compileError("Decaf448Pubkey ABI layout mismatch");
    if (@sizeOf(Decaf448Sig) != 112 or @offsetOf(Decaf448Sig, "bytes") != 0)
        @compileError("Decaf448Sig ABI layout mismatch");
    if (@sizeOf(Decaf448Digest) != 32 or @offsetOf(Decaf448Digest, "bytes") != 0)
        @compileError("Decaf448Digest ABI layout mismatch");
    if (@sizeOf(Decaf448AuxRand) != 32 or @offsetOf(Decaf448AuxRand, "bytes") != 0)
        @compileError("Decaf448AuxRand ABI layout mismatch");
    if (@sizeOf(Decaf448Chaincode) != 32 or @offsetOf(Decaf448Chaincode, "bytes") != 0)
        @compileError("Decaf448Chaincode ABI layout mismatch");
    if (@sizeOf(Decaf448Xprv) != 88 or
        @offsetOf(Decaf448Xprv, "seckey") != 0 or
        @offsetOf(Decaf448Xprv, "chain_code") != 56)
        @compileError("Decaf448Xprv ABI layout mismatch");
    if (@sizeOf(Decaf448Xpub) != 88 or
        @offsetOf(Decaf448Xpub, "pubkey") != 0 or
        @offsetOf(Decaf448Xpub, "chain_code") != 56)
        @compileError("Decaf448Xpub ABI layout mismatch");
}

/// Maps a native Zig `root.Error` onto its C ABI status code.
fn statusFromError(err: root.Error) c_int {
    return switch (err) {
        error.InvalidSecretKey, error.InvalidPublicKey => DECAF448_ERR_INVALID_KEY,
        error.InvalidSignature => DECAF448_ERR_INVALID_SIG,
        error.VerificationFailed => DECAF448_ERR_VERIFY_FAILED,
        error.InvalidSeed => DECAF448_ERR_INVALID_SEED,
        error.HardenedPublicDerivation => DECAF448_ERR_HARDENED_PUB,
        error.DerivationFailed => DECAF448_ERR_DERIVATION,
    };
}

// ============================================================================
// Hedged Deterministic SHA-256 Schnorr Signatures (32-Byte Digests)
// ============================================================================

/// Signs a 32-byte `digest` under secret key `sk` with optional 32-byte
/// `aux_rand`, writing the canonical 112-byte `(R || s)` signature to `out_sig`.
///
/// Passing `aux_rand == null` behaves identically to 32 zero bytes for pure
/// determinism. Safe if `out_sig` overlaps any input buffer; wipes staged
/// auxiliary randomness on both success and error paths.
pub export fn decaf448_schnorr_sign(
    out_sig: ?*Decaf448Sig,
    sk: ?*const Decaf448Seckey,
    digest: ?*const Decaf448Digest,
    aux_rand: ?*const Decaf448AuxRand,
) callconv(.c) c_int {
    const out_ptr = out_sig orelse return DECAF448_ERR_NULL_PTR;
    const sk_ptr = sk orelse return DECAF448_ERR_NULL_PTR;
    const digest_ptr = digest orelse return DECAF448_ERR_NULL_PTR;

    var aux_copy: ?root.AuxRand = if (aux_rand) |ptr| ptr.bytes else null;
    defer if (aux_copy) |*buf| std.crypto.secureZero(u8, buf);

    const staged: root.Signature = root.sign(sk_ptr.bytes, digest_ptr.bytes, aux_copy) catch |err| {
        return statusFromError(err);
    };
    out_ptr.bytes = staged;
    return DECAF448_OK;
}

/// Strictly verifies a 112-byte `(R || s)` Schnorr signature `sig` over a
/// 32-byte `digest` against canonical non-identity public key `pk`.
pub export fn decaf448_schnorr_verify(
    pk: ?*const Decaf448Pubkey,
    digest: ?*const Decaf448Digest,
    sig: ?*const Decaf448Sig,
) callconv(.c) c_int {
    const pk_ptr = pk orelse return DECAF448_ERR_NULL_PTR;
    const digest_ptr = digest orelse return DECAF448_ERR_NULL_PTR;
    const sig_ptr = sig orelse return DECAF448_ERR_NULL_PTR;

    root.verify(pk_ptr.bytes, digest_ptr.bytes, sig_ptr.bytes) catch |err| {
        return statusFromError(err);
    };
    return DECAF448_OK;
}

// ============================================================================
// HMAC-SHA256 BIP-32-Like Hierarchical Key Derivation
// ============================================================================

/// Derives a master extended private key `out_xprv` from `seed[0..seed_len]`
/// (`seed_len >= 16`). `seed == null` always returns `DECAF448_ERR_NULL_PTR`,
/// even when `seed_len == 0`. Safe if `out_xprv` overlaps `seed`; wipes staged
/// secret key and chain code on both success and error paths.
pub export fn decaf448_bip32_master_from_seed(
    out_xprv: ?*Decaf448Xprv,
    seed: ?[*]const u8,
    seed_len: usize,
) callconv(.c) c_int {
    const out_ptr = out_xprv orelse return DECAF448_ERR_NULL_PTR;
    const seed_ptr = seed orelse return DECAF448_ERR_NULL_PTR;

    var staged: root.ExtendedSecretKey = root.masterFromSeed(seed_ptr[0..seed_len]) catch |err| {
        return statusFromError(err);
    };
    defer {
        std.crypto.secureZero(u8, &staged.seckey);
        std.crypto.secureZero(u8, &staged.chain_code);
    }

    out_ptr.seckey.bytes = staged.seckey;
    out_ptr.chain_code.bytes = staged.chain_code;
    return DECAF448_OK;
}

/// Derives the extended public key `out_xpub` (`pubkey = xprv.seckey * G`,
/// preserving `chain_code`) from `xprv`. Safe if `out_xpub` overlaps `xprv`;
/// wipes staged secret inputs and chain code on both success and error paths.
pub export fn decaf448_bip32_xpub_from_xprv(
    out_xpub: ?*Decaf448Xpub,
    xprv: ?*const Decaf448Xprv,
) callconv(.c) c_int {
    const out_ptr = out_xpub orelse return DECAF448_ERR_NULL_PTR;
    const xprv_ptr = xprv orelse return DECAF448_ERR_NULL_PTR;

    var in_xprv: root.ExtendedSecretKey = .{
        .seckey = xprv_ptr.seckey.bytes,
        .chain_code = xprv_ptr.chain_code.bytes,
    };
    defer {
        std.crypto.secureZero(u8, &in_xprv.seckey);
        std.crypto.secureZero(u8, &in_xprv.chain_code);
    }

    var staged: root.ExtendedPublicKey = root.toExtendedPublic(in_xprv) catch |err| {
        return statusFromError(err);
    };
    defer std.crypto.secureZero(u8, &staged.chain_code);

    out_ptr.pubkey.bytes = staged.pubkey;
    out_ptr.chain_code.bytes = staged.chain_code;
    return DECAF448_OK;
}

/// Derives child extended private key `out_child` from `parent` at `index`
/// (hardened if `index >= 0x80000000`, non-hardened otherwise). Safe for
/// in-place aliasing (`out_child == parent`); wipes all staged parent and child
/// secret keys and chain codes on both success and error paths.
pub export fn decaf448_bip32_derive_xprv(
    out_child: ?*Decaf448Xprv,
    parent: ?*const Decaf448Xprv,
    index: u32,
) callconv(.c) c_int {
    const out_ptr = out_child orelse return DECAF448_ERR_NULL_PTR;
    const parent_ptr = parent orelse return DECAF448_ERR_NULL_PTR;

    var in_parent: root.ExtendedSecretKey = .{
        .seckey = parent_ptr.seckey.bytes,
        .chain_code = parent_ptr.chain_code.bytes,
    };
    defer {
        std.crypto.secureZero(u8, &in_parent.seckey);
        std.crypto.secureZero(u8, &in_parent.chain_code);
    }

    var staged: root.ExtendedSecretKey = root.deriveChildSecret(in_parent, index) catch |err| {
        return statusFromError(err);
    };
    defer {
        std.crypto.secureZero(u8, &staged.seckey);
        std.crypto.secureZero(u8, &staged.chain_code);
    }

    out_ptr.seckey.bytes = staged.seckey;
    out_ptr.chain_code.bytes = staged.chain_code;
    return DECAF448_OK;
}

/// Derives child extended public key `out_child` from `parent` at a non-hardened
/// `index` (`index < 0x80000000`). Safe for in-place aliasing
/// (`out_child == parent`); wipes staged chain codes on both success and error
/// paths.
pub export fn decaf448_bip32_derive_xpub(
    out_child: ?*Decaf448Xpub,
    parent: ?*const Decaf448Xpub,
    index: u32,
) callconv(.c) c_int {
    const out_ptr = out_child orelse return DECAF448_ERR_NULL_PTR;
    const parent_ptr = parent orelse return DECAF448_ERR_NULL_PTR;

    var in_parent: root.ExtendedPublicKey = .{
        .pubkey = parent_ptr.pubkey.bytes,
        .chain_code = parent_ptr.chain_code.bytes,
    };
    defer std.crypto.secureZero(u8, &in_parent.chain_code);

    var staged: root.ExtendedPublicKey = root.deriveChildPublic(in_parent, index) catch |err| {
        return statusFromError(err);
    };
    defer std.crypto.secureZero(u8, &staged.chain_code);

    out_ptr.pubkey.bytes = staged.pubkey;
    out_ptr.chain_code.bytes = staged.chain_code;
    return DECAF448_OK;
}

// ============================================================================
// C ABI Parity & Integration Tests
// ============================================================================
// NOTE: `@import("c_header")` is supplied exclusively to the `c_api_tests`
// module in `build.zig` and MUST only appear inside `test` blocks so that
// production builds (`libdecaf448_schnorr_bip32.a` and `check-embedded`)
// remain pure Zig.

const testing = std.testing;

fn hex56(comptime hex: []const u8) [56]u8 {
    comptime {
        @setEvalBranchQuota(10_000);
        var out: [56]u8 = undefined;
        var out_idx: usize = 0;
        var hi_nibble: ?u4 = null;
        for (hex) |ch| {
            if (ch == ' ' or ch == '\n' or ch == '\r' or ch == '\t') continue;
            const nibble: u4 = switch (ch) {
                '0'...'9' => @intCast(ch - '0'),
                'a'...'f' => @intCast(ch - 'a' + 10),
                'A'...'F' => @intCast(ch - 'A' + 10),
                else => @compileError("invalid hex character"),
            };
            if (hi_nibble) |hi| {
                if (out_idx >= 56) @compileError("hex string exceeds 56 bytes");
                out[out_idx] = (@as(u8, hi) << 4) | @as(u8, nibble);
                out_idx += 1;
                hi_nibble = null;
            } else {
                hi_nibble = nibble;
            }
        }
        if (hi_nibble != null or out_idx != 56) {
            @compileError("hex string must decode to exactly 56 bytes");
        }
        return out;
    }
}

fn fillPattern(comptime len: usize, mul: u8, bias: u8) [len]u8 {
    var out: [len]u8 = undefined;
    for (0..len) |i| {
        out[i] = @as(u8, @truncate(i)) *% mul +% bias;
    }
    return out;
}

fn deterministicSecretKey(mul_step: usize, add_bias: usize, msb: u8) [56]u8 {
    var out: [56]u8 = undefined;
    for (0..55) |i| {
        out[i] = @truncate(i * mul_step + add_bias);
    }
    out[55] = msb;
    return out;
}

fn addBytes56(a: [56]u8, b: [56]u8) [56]u8 {
    var out: [56]u8 = undefined;
    var carry: u1 = 0;
    for (0..56) |i| {
        const s1 = @addWithOverflow(a[i], b[i]);
        const s2 = @addWithOverflow(s1[0], @as(u8, carry));
        out[i] = s2[0];
        carry = s1[1] | s2[1];
    }
    std.debug.assert(carry == 0);
    return out;
}

// Boundary scalar constants (little-endian 56 bytes).
const scalar_zero: [56]u8 = @splat(0);
const scalar_l = hex56(
    "f34458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c" ++
        "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f",
);
const scalar_l_plus_1 = hex56(
    "f44458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c" ++
        "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f",
);
const all_ff: [56]u8 = @splat(0xFF);

// Goldilocks prime p = 2^448 - 2^224 - 1 and RFC 9496 B.2 invalid encodings.
const field_p = hex56(
    "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff" ++
        "feffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
);
const invalid_elem_non_canonical = hex56(
    "8e24f838 059ee9fe f1e20912 6defe53d cd74ef9b 6304601c 6966099e" ++
        "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
);
const invalid_elem_negative_lsb = hex56(
    "15141bd2 121837ef 71a0016b d11be757 507221c2 6542244f 23806f3f" ++
        "d3496b7d 4c368262 76f3bf5d eea2c60c 4fa4cec6 9946876d a497e795",
);
const invalid_elem_non_square = hex56(
    "58ad4871 5c9a1025 69b68b88 362a4b06 45781f5a 19eb7e59 c6a4686f" ++
        "d0f0750f f42e3d7a f1ab38c2 9d69b670 f3125891 9c9fdbf6 093d06c0",
);

test "C header parity: macros, status codes, and struct layouts" {
    const c = @import("c_header");

    // Comptime checks verifying exact ABI parity between headers and `c_api.zig`.
    comptime {
        std.debug.assert(c.DECAF448_SIG_LEN == 112);
        std.debug.assert(c.DECAF448_DIGEST_LEN == 32);
        std.debug.assert(c.DECAF448_AUX_RAND_LEN == 32);
        std.debug.assert(c.DECAF448_CHAINCODE_LEN == 32);
        std.debug.assert(c.DECAF448_HARDENED_BIT == root.HARDENED_BIT);

        std.debug.assert(@as(c_int, c.DECAF448_OK) == DECAF448_OK);
        std.debug.assert(@as(c_int, c.DECAF448_ERR_NULL_PTR) == DECAF448_ERR_NULL_PTR);
        std.debug.assert(@as(c_int, c.DECAF448_ERR_INVALID_KEY) == DECAF448_ERR_INVALID_KEY);
        std.debug.assert(@as(c_int, c.DECAF448_ERR_INVALID_SIG) == DECAF448_ERR_INVALID_SIG);
        std.debug.assert(@as(c_int, c.DECAF448_ERR_VERIFY_FAILED) == DECAF448_ERR_VERIFY_FAILED);
        std.debug.assert(@as(c_int, c.DECAF448_ERR_INVALID_SEED) == DECAF448_ERR_INVALID_SEED);
        std.debug.assert(@as(c_int, c.DECAF448_ERR_HARDENED_PUB) == DECAF448_ERR_HARDENED_PUB);
        std.debug.assert(@as(c_int, c.DECAF448_ERR_DERIVATION) == DECAF448_ERR_DERIVATION);

        std.debug.assert(@sizeOf(c.decaf448_seckey_t) == @sizeOf(Decaf448Seckey));
        std.debug.assert(@offsetOf(c.decaf448_seckey_t, "bytes") == @offsetOf(Decaf448Seckey, "bytes"));
        std.debug.assert(@sizeOf(c.decaf448_pubkey_t) == @sizeOf(Decaf448Pubkey));
        std.debug.assert(@offsetOf(c.decaf448_pubkey_t, "bytes") == @offsetOf(Decaf448Pubkey, "bytes"));
        std.debug.assert(@sizeOf(c.decaf448_sig_t) == @sizeOf(Decaf448Sig));
        std.debug.assert(@offsetOf(c.decaf448_sig_t, "bytes") == @offsetOf(Decaf448Sig, "bytes"));
        std.debug.assert(@sizeOf(c.decaf448_digest_t) == @sizeOf(Decaf448Digest));
        std.debug.assert(@offsetOf(c.decaf448_digest_t, "bytes") == @offsetOf(Decaf448Digest, "bytes"));
        std.debug.assert(@sizeOf(c.decaf448_aux_rand_t) == @sizeOf(Decaf448AuxRand));
        std.debug.assert(@offsetOf(c.decaf448_aux_rand_t, "bytes") == @offsetOf(Decaf448AuxRand, "bytes"));
        std.debug.assert(@sizeOf(c.decaf448_chaincode_t) == @sizeOf(Decaf448Chaincode));
        std.debug.assert(@offsetOf(c.decaf448_chaincode_t, "bytes") == @offsetOf(Decaf448Chaincode, "bytes"));
        std.debug.assert(@sizeOf(c.decaf448_xprv_t) == @sizeOf(Decaf448Xprv));
        std.debug.assert(@offsetOf(c.decaf448_xprv_t, "seckey") == @offsetOf(Decaf448Xprv, "seckey"));
        std.debug.assert(@offsetOf(c.decaf448_xprv_t, "chain_code") == @offsetOf(Decaf448Xprv, "chain_code"));
        std.debug.assert(@sizeOf(c.decaf448_xpub_t) == @sizeOf(Decaf448Xpub));
        std.debug.assert(@offsetOf(c.decaf448_xpub_t, "pubkey") == @offsetOf(Decaf448Xpub, "pubkey"));
        std.debug.assert(@offsetOf(c.decaf448_xpub_t, "chain_code") == @offsetOf(Decaf448Xpub, "chain_code"));
    }

    // Runtime assertions mirroring all comptime parity checks.
    try testing.expectEqual(@as(usize, 112), c.DECAF448_SIG_LEN);
    try testing.expectEqual(@as(usize, 32), c.DECAF448_DIGEST_LEN);
    try testing.expectEqual(@as(usize, 32), c.DECAF448_AUX_RAND_LEN);
    try testing.expectEqual(@as(usize, 32), c.DECAF448_CHAINCODE_LEN);
    try testing.expectEqual(root.HARDENED_BIT, @as(u32, c.DECAF448_HARDENED_BIT));

    try testing.expectEqual(DECAF448_OK, @as(c_int, c.DECAF448_OK));
    try testing.expectEqual(DECAF448_ERR_NULL_PTR, @as(c_int, c.DECAF448_ERR_NULL_PTR));
    try testing.expectEqual(DECAF448_ERR_INVALID_KEY, @as(c_int, c.DECAF448_ERR_INVALID_KEY));
    try testing.expectEqual(DECAF448_ERR_INVALID_SIG, @as(c_int, c.DECAF448_ERR_INVALID_SIG));
    try testing.expectEqual(DECAF448_ERR_VERIFY_FAILED, @as(c_int, c.DECAF448_ERR_VERIFY_FAILED));
    try testing.expectEqual(DECAF448_ERR_INVALID_SEED, @as(c_int, c.DECAF448_ERR_INVALID_SEED));
    try testing.expectEqual(DECAF448_ERR_HARDENED_PUB, @as(c_int, c.DECAF448_ERR_HARDENED_PUB));
    try testing.expectEqual(DECAF448_ERR_DERIVATION, @as(c_int, c.DECAF448_ERR_DERIVATION));

    try testing.expectEqual(@as(usize, 56), @sizeOf(c.decaf448_seckey_t));
    try testing.expectEqual(@as(usize, 0), @offsetOf(c.decaf448_seckey_t, "bytes"));
    try testing.expectEqual(@as(usize, 56), @sizeOf(c.decaf448_pubkey_t));
    try testing.expectEqual(@as(usize, 0), @offsetOf(c.decaf448_pubkey_t, "bytes"));
    try testing.expectEqual(@as(usize, 112), @sizeOf(c.decaf448_sig_t));
    try testing.expectEqual(@as(usize, 0), @offsetOf(c.decaf448_sig_t, "bytes"));
    try testing.expectEqual(@as(usize, 32), @sizeOf(c.decaf448_digest_t));
    try testing.expectEqual(@as(usize, 0), @offsetOf(c.decaf448_digest_t, "bytes"));
    try testing.expectEqual(@as(usize, 32), @sizeOf(c.decaf448_aux_rand_t));
    try testing.expectEqual(@as(usize, 0), @offsetOf(c.decaf448_aux_rand_t, "bytes"));
    try testing.expectEqual(@as(usize, 32), @sizeOf(c.decaf448_chaincode_t));
    try testing.expectEqual(@as(usize, 0), @offsetOf(c.decaf448_chaincode_t, "bytes"));
    try testing.expectEqual(@as(usize, 88), @sizeOf(c.decaf448_xprv_t));
    try testing.expectEqual(@as(usize, 0), @offsetOf(c.decaf448_xprv_t, "seckey"));
    try testing.expectEqual(@as(usize, 56), @offsetOf(c.decaf448_xprv_t, "chain_code"));
    try testing.expectEqual(@as(usize, 88), @sizeOf(c.decaf448_xpub_t));
    try testing.expectEqual(@as(usize, 0), @offsetOf(c.decaf448_xpub_t, "pubkey"));
    try testing.expectEqual(@as(usize, 56), @offsetOf(c.decaf448_xpub_t, "chain_code"));
}

test "C API null-pointer guards across all 6 functions and nullable aux_rand" {
    const c = @import("c_header");

    const seed = fillPattern(32, 19, 7);
    const sk: c.decaf448_seckey_t = .{ .bytes = deterministicSecretKey(37, 13, 0x2a) };
    const pk: c.decaf448_pubkey_t = .{ .bytes = try decaf448.derivePublicKey(sk.bytes) };
    const digest: c.decaf448_digest_t = .{ .bytes = fillPattern(32, 23, 5) };
    const aux: c.decaf448_aux_rand_t = .{ .bytes = fillPattern(32, 31, 11) };
    const zero_aux: c.decaf448_aux_rand_t = .{ .bytes = @splat(0) };

    var xprv: c.decaf448_xprv_t = undefined;
    try testing.expectEqual(
        @as(c_int, c.DECAF448_OK),
        c.decaf448_bip32_master_from_seed(&xprv, &seed, seed.len),
    );
    var xpub: c.decaf448_xpub_t = undefined;
    try testing.expectEqual(
        @as(c_int, c.DECAF448_OK),
        c.decaf448_bip32_xpub_from_xprv(&xpub, &xprv),
    );

    const sentinel_sig: [112]u8 = @splat(0xA5);
    const sentinel_key: [56]u8 = @splat(0x5A);
    const sentinel_cc: [32]u8 = @splat(0xC3);

    var sig_out: c.decaf448_sig_t = .{ .bytes = sentinel_sig };
    var xprv_out: c.decaf448_xprv_t = .{
        .seckey = .{ .bytes = sentinel_key },
        .chain_code = .{ .bytes = sentinel_cc },
    };
    var xpub_out: c.decaf448_xpub_t = .{
        .pubkey = .{ .bytes = sentinel_key },
        .chain_code = .{ .bytes = sentinel_cc },
    };

    // 1. decaf448_schnorr_sign: required pointers reject null without mutating output.
    try testing.expectEqual(
        @as(c_int, c.DECAF448_ERR_NULL_PTR),
        c.decaf448_schnorr_sign(null, &sk, &digest, &aux),
    );
    try testing.expectEqual(
        @as(c_int, c.DECAF448_ERR_NULL_PTR),
        c.decaf448_schnorr_sign(null, &sk, &digest, null),
    );
    try testing.expectEqual(
        @as(c_int, c.DECAF448_ERR_NULL_PTR),
        c.decaf448_schnorr_sign(&sig_out, null, &digest, &aux),
    );
    try testing.expectEqual(sentinel_sig, sig_out.bytes);
    try testing.expectEqual(
        @as(c_int, c.DECAF448_ERR_NULL_PTR),
        c.decaf448_schnorr_sign(&sig_out, &sk, null, &aux),
    );
    try testing.expectEqual(sentinel_sig, sig_out.bytes);

    // Nullable aux_rand == null succeeds and matches zero-filled aux_rand byte-for-byte.
    var sig_null_aux: c.decaf448_sig_t = undefined;
    var sig_zero_aux: c.decaf448_sig_t = undefined;
    try testing.expectEqual(
        @as(c_int, c.DECAF448_OK),
        c.decaf448_schnorr_sign(&sig_null_aux, &sk, &digest, null),
    );
    try testing.expectEqual(
        @as(c_int, c.DECAF448_OK),
        c.decaf448_schnorr_sign(&sig_zero_aux, &sk, &digest, &zero_aux),
    );
    try testing.expectEqual(sig_zero_aux.bytes, sig_null_aux.bytes);
    try testing.expectEqual(
        @as(c_int, c.DECAF448_OK),
        c.decaf448_schnorr_verify(&pk, &digest, &sig_null_aux),
    );

    // 2. decaf448_schnorr_verify
    try testing.expectEqual(
        @as(c_int, c.DECAF448_ERR_NULL_PTR),
        c.decaf448_schnorr_verify(null, &digest, &sig_null_aux),
    );
    try testing.expectEqual(
        @as(c_int, c.DECAF448_ERR_NULL_PTR),
        c.decaf448_schnorr_verify(&pk, null, &sig_null_aux),
    );
    try testing.expectEqual(
        @as(c_int, c.DECAF448_ERR_NULL_PTR),
        c.decaf448_schnorr_verify(&pk, &digest, null),
    );

    // 3. decaf448_bip32_master_from_seed (seed == null always fails, even if seed_len == 0).
    try testing.expectEqual(
        @as(c_int, c.DECAF448_ERR_NULL_PTR),
        c.decaf448_bip32_master_from_seed(null, &seed, seed.len),
    );
    try testing.expectEqual(
        @as(c_int, c.DECAF448_ERR_NULL_PTR),
        c.decaf448_bip32_master_from_seed(&xprv_out, null, seed.len),
    );
    try testing.expectEqual(sentinel_key, xprv_out.seckey.bytes);
    try testing.expectEqual(sentinel_cc, xprv_out.chain_code.bytes);
    try testing.expectEqual(
        @as(c_int, c.DECAF448_ERR_NULL_PTR),
        c.decaf448_bip32_master_from_seed(&xprv_out, null, 0),
    );
    try testing.expectEqual(sentinel_key, xprv_out.seckey.bytes);
    try testing.expectEqual(sentinel_cc, xprv_out.chain_code.bytes);

    // 4. decaf448_bip32_xpub_from_xprv
    try testing.expectEqual(
        @as(c_int, c.DECAF448_ERR_NULL_PTR),
        c.decaf448_bip32_xpub_from_xprv(null, &xprv),
    );
    try testing.expectEqual(
        @as(c_int, c.DECAF448_ERR_NULL_PTR),
        c.decaf448_bip32_xpub_from_xprv(&xpub_out, null),
    );
    try testing.expectEqual(sentinel_key, xpub_out.pubkey.bytes);
    try testing.expectEqual(sentinel_cc, xpub_out.chain_code.bytes);

    // 5. decaf448_bip32_derive_xprv
    try testing.expectEqual(
        @as(c_int, c.DECAF448_ERR_NULL_PTR),
        c.decaf448_bip32_derive_xprv(null, &xprv, 0),
    );
    try testing.expectEqual(
        @as(c_int, c.DECAF448_ERR_NULL_PTR),
        c.decaf448_bip32_derive_xprv(null, &xprv, c.DECAF448_HARDENED_BIT),
    );
    try testing.expectEqual(
        @as(c_int, c.DECAF448_ERR_NULL_PTR),
        c.decaf448_bip32_derive_xprv(&xprv_out, null, 0),
    );
    try testing.expectEqual(sentinel_key, xprv_out.seckey.bytes);
    try testing.expectEqual(sentinel_cc, xprv_out.chain_code.bytes);
    try testing.expectEqual(
        @as(c_int, c.DECAF448_ERR_NULL_PTR),
        c.decaf448_bip32_derive_xprv(&xprv_out, null, c.DECAF448_HARDENED_BIT),
    );
    try testing.expectEqual(sentinel_key, xprv_out.seckey.bytes);
    try testing.expectEqual(sentinel_cc, xprv_out.chain_code.bytes);

    // 6. decaf448_bip32_derive_xpub (null checks precede hardened index check).
    try testing.expectEqual(
        @as(c_int, c.DECAF448_ERR_NULL_PTR),
        c.decaf448_bip32_derive_xpub(null, &xpub, 0),
    );
    try testing.expectEqual(
        @as(c_int, c.DECAF448_ERR_NULL_PTR),
        c.decaf448_bip32_derive_xpub(&xpub_out, null, 0),
    );
    try testing.expectEqual(sentinel_key, xpub_out.pubkey.bytes);
    try testing.expectEqual(sentinel_cc, xpub_out.chain_code.bytes);
    try testing.expectEqual(
        @as(c_int, c.DECAF448_ERR_NULL_PTR),
        c.decaf448_bip32_derive_xpub(&xpub_out, null, c.DECAF448_HARDENED_BIT),
    );
    try testing.expectEqual(sentinel_key, xpub_out.pubkey.bytes);
    try testing.expectEqual(sentinel_cc, xpub_out.chain_code.bytes);
}

test "C API cross-compatibility with native Zig root API (Schnorr & BIP-32)" {
    const c = @import("c_header");

    const sk_z: root.SecretKey = deterministicSecretKey(43, 17, 0x2d);
    const pk_z: root.PublicKey = try decaf448.derivePublicKey(sk_z);
    const digest_z: root.Digest = fillPattern(32, 41, 9);
    const aux_z: root.AuxRand = fillPattern(32, 59, 3);

    const sk_c: c.decaf448_seckey_t = .{ .bytes = sk_z };
    const pk_c: c.decaf448_pubkey_t = .{ .bytes = pk_z };
    const digest_c: c.decaf448_digest_t = .{ .bytes = digest_z };
    const aux_c: c.decaf448_aux_rand_t = .{ .bytes = aux_z };

    // Sign via Zig `root.sign` (deterministic + hedged), verify via C `c.decaf448_schnorr_verify`.
    const sig_zig_det = try root.sign(sk_z, digest_z, null);
    const sig_zig_hedged = try root.sign(sk_z, digest_z, aux_z);
    const sig_zig_det_c: c.decaf448_sig_t = .{ .bytes = sig_zig_det };
    const sig_zig_hedged_c: c.decaf448_sig_t = .{ .bytes = sig_zig_hedged };

    try testing.expectEqual(
        @as(c_int, c.DECAF448_OK),
        c.decaf448_schnorr_verify(&pk_c, &digest_c, &sig_zig_det_c),
    );
    try testing.expectEqual(
        @as(c_int, c.DECAF448_OK),
        c.decaf448_schnorr_verify(&pk_c, &digest_c, &sig_zig_hedged_c),
    );

    // Sign via C `c.decaf448_schnorr_sign`, verify via Zig `root.verify` and compare byte-for-byte.
    var sig_c_det: c.decaf448_sig_t = undefined;
    var sig_c_hedged: c.decaf448_sig_t = undefined;
    try testing.expectEqual(
        @as(c_int, c.DECAF448_OK),
        c.decaf448_schnorr_sign(&sig_c_det, &sk_c, &digest_c, null),
    );
    try testing.expectEqual(
        @as(c_int, c.DECAF448_OK),
        c.decaf448_schnorr_sign(&sig_c_hedged, &sk_c, &digest_c, &aux_c),
    );
    try testing.expectEqual(sig_zig_det, sig_c_det.bytes);
    try testing.expectEqual(sig_zig_hedged, sig_c_hedged.bytes);
    try testing.expect(!std.mem.eql(u8, &sig_c_det.bytes, &sig_c_hedged.bytes));
    try root.verify(pk_z, digest_z, sig_c_det.bytes);
    try root.verify(pk_z, digest_z, sig_c_hedged.bytes);

    // BIP-32 byte-for-byte parity between C API and native Zig API over m / 44' / 0' / 0 / 7.
    const seed = fillPattern(48, 67, 13);
    const master_z = try root.masterFromSeed(&seed);
    var master_c: c.decaf448_xprv_t = undefined;
    try testing.expectEqual(
        @as(c_int, c.DECAF448_OK),
        c.decaf448_bip32_master_from_seed(&master_c, &seed, seed.len),
    );
    try testing.expectEqual(master_z.seckey, master_c.seckey.bytes);
    try testing.expectEqual(master_z.chain_code, master_c.chain_code.bytes);

    const h1_idx: u32 = root.HARDENED_BIT | 44;
    const h2_idx: u32 = root.HARDENED_BIT | 0;
    const h1_z = try root.deriveChildSecret(master_z, h1_idx);
    const h2_z = try root.deriveChildSecret(h1_z, h2_idx);
    const acct_xpub_z = try root.toExtendedPublic(h2_z);

    var h1_c: c.decaf448_xprv_t = undefined;
    var h2_c: c.decaf448_xprv_t = undefined;
    var acct_xpub_c: c.decaf448_xpub_t = undefined;
    try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_bip32_derive_xprv(&h1_c, &master_c, h1_idx));
    try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_bip32_derive_xprv(&h2_c, &h1_c, h2_idx));
    try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_bip32_xpub_from_xprv(&acct_xpub_c, &h2_c));

    try testing.expectEqual(h1_z.seckey, h1_c.seckey.bytes);
    try testing.expectEqual(h1_z.chain_code, h1_c.chain_code.bytes);
    try testing.expectEqual(h2_z.seckey, h2_c.seckey.bytes);
    try testing.expectEqual(h2_z.chain_code, h2_c.chain_code.bytes);
    try testing.expectEqual(acct_xpub_z.pubkey, acct_xpub_c.pubkey.bytes);
    try testing.expectEqual(acct_xpub_z.chain_code, acct_xpub_c.chain_code.bytes);

    var cur_xprv_z = h2_z;
    var cur_xpub_z = acct_xpub_z;
    var cur_xprv_c = h2_c;
    var cur_xpub_c = acct_xpub_c;
    for ([_]u32{ 0, 7 }) |idx| {
        const next_xprv_z = try root.deriveChildSecret(cur_xprv_z, idx);
        const next_xpub_z = try root.deriveChildPublic(cur_xpub_z, idx);

        var next_xprv_c: c.decaf448_xprv_t = undefined;
        var next_xpub_c: c.decaf448_xpub_t = undefined;
        var next_xpub_from_prv_c: c.decaf448_xpub_t = undefined;
        try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_bip32_derive_xprv(&next_xprv_c, &cur_xprv_c, idx));
        try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_bip32_derive_xpub(&next_xpub_c, &cur_xpub_c, idx));
        try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_bip32_xpub_from_xprv(&next_xpub_from_prv_c, &next_xprv_c));

        try testing.expectEqual(next_xprv_z.seckey, next_xprv_c.seckey.bytes);
        try testing.expectEqual(next_xprv_z.chain_code, next_xprv_c.chain_code.bytes);
        try testing.expectEqual(next_xpub_z.pubkey, next_xpub_c.pubkey.bytes);
        try testing.expectEqual(next_xpub_z.chain_code, next_xpub_c.chain_code.bytes);
        try testing.expectEqual(next_xpub_from_prv_c.pubkey.bytes, next_xpub_c.pubkey.bytes);
        try testing.expectEqual(next_xpub_from_prv_c.chain_code.bytes, next_xpub_c.chain_code.bytes);

        cur_xprv_z = next_xprv_z;
        cur_xpub_z = next_xpub_z;
        cur_xprv_c = next_xprv_c;
        cur_xpub_c = next_xpub_c;
    }
}

test "C API in-place pointer aliasing matches non-aliased outputs byte-for-byte" {
    const c = @import("c_header");

    const seed = fillPattern(32, 73, 21);
    var master: c.decaf448_xprv_t = undefined;
    try testing.expectEqual(
        @as(c_int, c.DECAF448_OK),
        c.decaf448_bip32_master_from_seed(&master, &seed, seed.len),
    );

    const hardened_idx: u32 = c.DECAF448_HARDENED_BIT | 44;
    const normal_idx: u32 = 19;

    // Non-aliased reference derivations.
    var ref_xprv_hard: c.decaf448_xprv_t = undefined;
    var ref_xprv_norm: c.decaf448_xprv_t = undefined;
    var parent_xpub: c.decaf448_xpub_t = undefined;
    var ref_xpub_norm: c.decaf448_xpub_t = undefined;

    try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_bip32_derive_xprv(&ref_xprv_hard, &master, hardened_idx));
    try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_bip32_derive_xprv(&ref_xprv_norm, &master, normal_idx));
    try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_bip32_xpub_from_xprv(&parent_xpub, &master));
    try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_bip32_derive_xpub(&ref_xpub_norm, &parent_xpub, normal_idx));

    // In-place hardened derive_xprv(&xprv, &xprv, idx).
    var xprv_alias = master;
    try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_bip32_derive_xprv(&xprv_alias, &xprv_alias, hardened_idx));
    try testing.expectEqual(ref_xprv_hard.seckey.bytes, xprv_alias.seckey.bytes);
    try testing.expectEqual(ref_xprv_hard.chain_code.bytes, xprv_alias.chain_code.bytes);

    // In-place non-hardened derive_xprv(&xprv, &xprv, idx).
    xprv_alias = master;
    try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_bip32_derive_xprv(&xprv_alias, &xprv_alias, normal_idx));
    try testing.expectEqual(ref_xprv_norm.seckey.bytes, xprv_alias.seckey.bytes);
    try testing.expectEqual(ref_xprv_norm.chain_code.bytes, xprv_alias.chain_code.bytes);

    // In-place non-hardened derive_xpub(&xpub, &xpub, idx).
    var xpub_alias = parent_xpub;
    try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_bip32_derive_xpub(&xpub_alias, &xpub_alias, normal_idx));
    try testing.expectEqual(ref_xpub_norm.pubkey.bytes, xpub_alias.pubkey.bytes);
    try testing.expectEqual(ref_xpub_norm.chain_code.bytes, xpub_alias.chain_code.bytes);

    // Overlapping xpub_from_xprv in a shared 88-byte buffer.
    var shared_xkey: c.decaf448_xprv_t = master;
    const shared_xpub: *c.decaf448_xpub_t = @ptrCast(&shared_xkey);
    try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_bip32_xpub_from_xprv(shared_xpub, &shared_xkey));
    try testing.expectEqual(parent_xpub.pubkey.bytes, shared_xpub.pubkey.bytes);
    try testing.expectEqual(parent_xpub.chain_code.bytes, shared_xpub.chain_code.bytes);

    // Overlapping master_from_seed where out_xprv overlaps the seed buffer.
    var seed_overlap_buf: [88]u8 = @splat(0);
    seed_overlap_buf[0..32].* = seed;
    const aliased_master: *c.decaf448_xprv_t = @ptrCast(&seed_overlap_buf);
    try testing.expectEqual(
        @as(c_int, c.DECAF448_OK),
        c.decaf448_bip32_master_from_seed(aliased_master, &seed_overlap_buf, 32),
    );
    try testing.expectEqual(master.seckey.bytes, aliased_master.seckey.bytes);
    try testing.expectEqual(master.chain_code.bytes, aliased_master.chain_code.bytes);

    // Overlapping schnorr_sign where out_sig overlaps sk, digest, and aux_rand.
    const digest: c.decaf448_digest_t = .{ .bytes = fillPattern(32, 37, 15) };
    const aux: c.decaf448_aux_rand_t = .{ .bytes = fillPattern(32, 83, 4) };
    var ref_sig: c.decaf448_sig_t = undefined;
    try testing.expectEqual(
        @as(c_int, c.DECAF448_OK),
        c.decaf448_schnorr_sign(&ref_sig, &master.seckey, &digest, &aux),
    );

    var sig_overlap_sk_digest: [112]u8 = @splat(0);
    sig_overlap_sk_digest[0..56].* = master.seckey.bytes;
    sig_overlap_sk_digest[56..88].* = digest.bytes;
    const aliased_sig: *c.decaf448_sig_t = @ptrCast(&sig_overlap_sk_digest);
    const aliased_sk: *const c.decaf448_seckey_t = @ptrCast(&sig_overlap_sk_digest[0]);
    const aliased_digest: *const c.decaf448_digest_t = @ptrCast(&sig_overlap_sk_digest[56]);
    try testing.expectEqual(
        @as(c_int, c.DECAF448_OK),
        c.decaf448_schnorr_sign(aliased_sig, aliased_sk, aliased_digest, &aux),
    );
    try testing.expectEqual(ref_sig.bytes, aliased_sig.bytes);

    var sig_overlap_sk_aux: [112]u8 = @splat(0);
    sig_overlap_sk_aux[0..56].* = master.seckey.bytes;
    sig_overlap_sk_aux[80..112].* = aux.bytes;
    const aliased_sig_aux: *c.decaf448_sig_t = @ptrCast(&sig_overlap_sk_aux);
    const aliased_sk_2: *const c.decaf448_seckey_t = @ptrCast(&sig_overlap_sk_aux[0]);
    const aliased_aux: *const c.decaf448_aux_rand_t = @ptrCast(&sig_overlap_sk_aux[80]);
    try testing.expectEqual(
        @as(c_int, c.DECAF448_OK),
        c.decaf448_schnorr_sign(aliased_sig_aux, aliased_sk_2, &digest, aliased_aux),
    );
    try testing.expectEqual(ref_sig.bytes, aliased_sig_aux.bytes);
}

test "C API error status mappings across all invalid key, sig, seed, and derivation cases" {
    const c = @import("c_header");

    // Direct exhaustive verification of `statusFromError`, including `DerivationFailed`.
    try testing.expectEqual(DECAF448_ERR_INVALID_KEY, statusFromError(error.InvalidSecretKey));
    try testing.expectEqual(DECAF448_ERR_INVALID_KEY, statusFromError(error.InvalidPublicKey));
    try testing.expectEqual(DECAF448_ERR_INVALID_SIG, statusFromError(error.InvalidSignature));
    try testing.expectEqual(DECAF448_ERR_VERIFY_FAILED, statusFromError(error.VerificationFailed));
    try testing.expectEqual(DECAF448_ERR_INVALID_SEED, statusFromError(error.InvalidSeed));
    try testing.expectEqual(DECAF448_ERR_HARDENED_PUB, statusFromError(error.HardenedPublicDerivation));
    try testing.expectEqual(DECAF448_ERR_DERIVATION, statusFromError(error.DerivationFailed));

    const valid_sk: c.decaf448_seckey_t = .{ .bytes = deterministicSecretKey(53, 29, 0x28) };
    const valid_pk: c.decaf448_pubkey_t = .{ .bytes = try decaf448.derivePublicKey(valid_sk.bytes) };
    const other_sk: c.decaf448_seckey_t = .{ .bytes = deterministicSecretKey(61, 7, 0x1e) };
    const other_pk: c.decaf448_pubkey_t = .{ .bytes = try decaf448.derivePublicKey(other_sk.bytes) };
    const digest: c.decaf448_digest_t = .{ .bytes = fillPattern(32, 17, 3) };
    const cc: c.decaf448_chaincode_t = .{ .bytes = fillPattern(32, 47, 11) };

    var valid_sig: c.decaf448_sig_t = undefined;
    try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_schnorr_sign(&valid_sig, &valid_sk, &digest, null));
    try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_schnorr_verify(&valid_pk, &digest, &valid_sig));

    const sentinel_sig: [112]u8 = @splat(0x7E);
    const sentinel_key: [56]u8 = @splat(0x6D);
    const sentinel_cc: [32]u8 = @splat(0x3B);

    var sig_out: c.decaf448_sig_t = .{ .bytes = sentinel_sig };
    var xprv_out: c.decaf448_xprv_t = .{
        .seckey = .{ .bytes = sentinel_key },
        .chain_code = .{ .bytes = sentinel_cc },
    };
    var xpub_out: c.decaf448_xpub_t = .{
        .pubkey = .{ .bytes = sentinel_key },
        .chain_code = .{ .bytes = sentinel_cc },
    };

    // 1. Invalid secret keys (0, l, l + 1, 0xFF..FF) -> DECAF448_ERR_INVALID_KEY.
    const invalid_sks = [_][56]u8{ scalar_zero, scalar_l, scalar_l_plus_1, all_ff };
    for (invalid_sks) |bad_sk_bytes| {
        const bad_sk: c.decaf448_seckey_t = .{ .bytes = bad_sk_bytes };
        const bad_xprv: c.decaf448_xprv_t = .{ .seckey = bad_sk, .chain_code = cc };

        try testing.expectEqual(
            @as(c_int, c.DECAF448_ERR_INVALID_KEY),
            c.decaf448_schnorr_sign(&sig_out, &bad_sk, &digest, null),
        );
        try testing.expectEqual(sentinel_sig, sig_out.bytes);

        try testing.expectEqual(
            @as(c_int, c.DECAF448_ERR_INVALID_KEY),
            c.decaf448_bip32_xpub_from_xprv(&xpub_out, &bad_xprv),
        );
        try testing.expectEqual(sentinel_key, xpub_out.pubkey.bytes);
        try testing.expectEqual(sentinel_cc, xpub_out.chain_code.bytes);

        try testing.expectEqual(
            @as(c_int, c.DECAF448_ERR_INVALID_KEY),
            c.decaf448_bip32_derive_xprv(&xprv_out, &bad_xprv, 0),
        );
        try testing.expectEqual(sentinel_key, xprv_out.seckey.bytes);
        try testing.expectEqual(sentinel_cc, xprv_out.chain_code.bytes);

        try testing.expectEqual(
            @as(c_int, c.DECAF448_ERR_INVALID_KEY),
            c.decaf448_bip32_derive_xprv(&xprv_out, &bad_xprv, c.DECAF448_HARDENED_BIT),
        );
        try testing.expectEqual(sentinel_key, xprv_out.seckey.bytes);
        try testing.expectEqual(sentinel_cc, xprv_out.chain_code.bytes);
    }

    // 2. Invalid/identity public keys -> DECAF448_ERR_INVALID_KEY.
    var gen_neg_lsb = decaf448.Element.generator.encode();
    gen_neg_lsb[0] |= 0x01;
    const invalid_pks = [_][56]u8{
        scalar_zero,
        field_p,
        all_ff,
        invalid_elem_non_canonical,
        invalid_elem_negative_lsb,
        gen_neg_lsb,
        invalid_elem_non_square,
    };
    for (invalid_pks) |bad_pk_bytes| {
        const bad_pk: c.decaf448_pubkey_t = .{ .bytes = bad_pk_bytes };
        const bad_xpub: c.decaf448_xpub_t = .{ .pubkey = bad_pk, .chain_code = cc };

        try testing.expectEqual(
            @as(c_int, c.DECAF448_ERR_INVALID_KEY),
            c.decaf448_schnorr_verify(&bad_pk, &digest, &valid_sig),
        );
        try testing.expectEqual(
            @as(c_int, c.DECAF448_ERR_INVALID_KEY),
            c.decaf448_bip32_derive_xpub(&xpub_out, &bad_xpub, 0),
        );
        try testing.expectEqual(sentinel_key, xpub_out.pubkey.bytes);
        try testing.expectEqual(sentinel_cc, xpub_out.chain_code.bytes);
    }

    // 3. Non-canonical R or non-canonical s -> DECAF448_ERR_INVALID_SIG.
    const invalid_rs = [_][56]u8{
        field_p,
        all_ff,
        invalid_elem_non_canonical,
        invalid_elem_negative_lsb,
        invalid_elem_non_square,
    };
    for (invalid_rs) |bad_r| {
        var bad_sig = valid_sig;
        bad_sig.bytes[0..56].* = bad_r;
        try testing.expectEqual(
            @as(c_int, c.DECAF448_ERR_INVALID_SIG),
            c.decaf448_schnorr_verify(&valid_pk, &digest, &bad_sig),
        );
    }

    const s_plus_l = addBytes56(valid_sig.bytes[56..112].*, scalar_l);
    const invalid_ss = [_][56]u8{ scalar_l, scalar_l_plus_1, s_plus_l, all_ff };
    for (invalid_ss) |bad_s| {
        var bad_sig = valid_sig;
        bad_sig.bytes[56..112].* = bad_s;
        try testing.expectEqual(
            @as(c_int, c.DECAF448_ERR_INVALID_SIG),
            c.decaf448_schnorr_verify(&valid_pk, &digest, &bad_sig),
        );
    }

    // 4. Tampered digest, wrong valid pk, and tampered canonical s -> DECAF448_ERR_VERIFY_FAILED.
    var bad_digest = digest;
    bad_digest.bytes[0] ^= 0x01;
    try testing.expectEqual(
        @as(c_int, c.DECAF448_ERR_VERIFY_FAILED),
        c.decaf448_schnorr_verify(&valid_pk, &bad_digest, &valid_sig),
    );
    try testing.expectEqual(
        @as(c_int, c.DECAF448_ERR_VERIFY_FAILED),
        c.decaf448_schnorr_verify(&other_pk, &digest, &valid_sig),
    );

    const r_elem = try decaf448.Element.decode(valid_sig.bytes[0..56].*);
    var bad_r_sig = valid_sig;
    bad_r_sig.bytes[0..56].* = r_elem.add(decaf448.Element.generator).encode();
    try testing.expectEqual(
        @as(c_int, c.DECAF448_ERR_VERIFY_FAILED),
        c.decaf448_schnorr_verify(&valid_pk, &digest, &bad_r_sig),
    );

    const s_scalar = try decaf448.Scalar.fromBytesCanonical(valid_sig.bytes[56..112].*);
    var neg_s_sig = valid_sig;
    neg_s_sig.bytes[56..112].* = s_scalar.neg().toBytes();
    try testing.expectEqual(
        @as(c_int, c.DECAF448_ERR_VERIFY_FAILED),
        c.decaf448_schnorr_verify(&valid_pk, &digest, &neg_s_sig),
    );

    // 5. Short seeds (< 16 bytes) -> DECAF448_ERR_INVALID_SEED; 16-byte seed succeeds.
    const seed_buf = fillPattern(16, 29, 7);
    for ([_]usize{ 0, 1, 15 }) |short_len| {
        try testing.expectEqual(
            @as(c_int, c.DECAF448_ERR_INVALID_SEED),
            c.decaf448_bip32_master_from_seed(&xprv_out, &seed_buf, short_len),
        );
        try testing.expectEqual(sentinel_key, xprv_out.seckey.bytes);
        try testing.expectEqual(sentinel_cc, xprv_out.chain_code.bytes);
    }
    var min_master: c.decaf448_xprv_t = undefined;
    try testing.expectEqual(
        @as(c_int, c.DECAF448_OK),
        c.decaf448_bip32_master_from_seed(&min_master, &seed_buf, 16),
    );

    // 6. Hardened index in derive_xpub -> DECAF448_ERR_HARDENED_PUB.
    const valid_xpub: c.decaf448_xpub_t = .{ .pubkey = valid_pk, .chain_code = cc };
    for ([_]u32{ c.DECAF448_HARDENED_BIT, c.DECAF448_HARDENED_BIT | 1, 0xFFFF_FFFF }) |h_idx| {
        try testing.expectEqual(
            @as(c_int, c.DECAF448_ERR_HARDENED_PUB),
            c.decaf448_bip32_derive_xpub(&xpub_out, &valid_xpub, h_idx),
        );
        try testing.expectEqual(sentinel_key, xpub_out.pubkey.bytes);
        try testing.expectEqual(sentinel_cc, xpub_out.chain_code.bytes);
    }
}

test "C API full dual-library workflow: libdecaf448.a + Schnorr + BIP-32 + zeroize" {
    const c = @import("c_header");

    const seed = "decaf448-c-api-dual-library-workflow-seed-2026";
    var master: c.decaf448_xprv_t = undefined;
    try testing.expectEqual(
        @as(c_int, c.DECAF448_OK),
        c.decaf448_bip32_master_from_seed(&master, seed.ptr, seed.len),
    );
    try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_seckey_validate(&master.seckey));

    // Hardened account derivation: m / 44' / 0'.
    var acct: c.decaf448_xprv_t = undefined;
    try testing.expectEqual(
        @as(c_int, c.DECAF448_OK),
        c.decaf448_bip32_derive_xprv(&acct, &master, c.DECAF448_HARDENED_BIT | 44),
    );
    try testing.expectEqual(
        @as(c_int, c.DECAF448_OK),
        c.decaf448_bip32_derive_xprv(&acct, &acct, c.DECAF448_HARDENED_BIT | 0),
    );
    try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_seckey_validate(&acct.seckey));

    // Extract watch-only xpub and cross-check pubkey with core `decaf448_pubkey_from_seckey`.
    var acct_xpub: c.decaf448_xpub_t = undefined;
    var acct_pk_direct: c.decaf448_pubkey_t = undefined;
    try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_bip32_xpub_from_xprv(&acct_xpub, &acct));
    try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_pubkey_validate(&acct_xpub.pubkey));
    try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_pubkey_from_seckey(&acct_pk_direct, &acct.seckey));
    try testing.expectEqual(acct_pk_direct.bytes, acct_xpub.pubkey.bytes);

    // Derive non-hardened leaf path / 0 / 5 on both private and watch-only public branches.
    var child_xprv = acct;
    var child_xpub = acct_xpub;
    for ([_]u32{ 0, 5 }) |idx| {
        try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_bip32_derive_xprv(&child_xprv, &child_xprv, idx));
        try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_bip32_derive_xpub(&child_xpub, &child_xpub, idx));
        try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_seckey_validate(&child_xprv.seckey));
        try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_pubkey_validate(&child_xpub.pubkey));

        var direct_pk: c.decaf448_pubkey_t = undefined;
        try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_pubkey_from_seckey(&direct_pk, &child_xprv.seckey));
        try testing.expectEqual(direct_pk.bytes, child_xpub.pubkey.bytes);
        try testing.expectEqual(child_xprv.chain_code.bytes, child_xpub.chain_code.bytes);
    }

    // Sign with leaf secret key (deterministic and hedged) and verify under watch-only xpub.
    const digest: c.decaf448_digest_t = .{ .bytes = fillPattern(32, 91, 13) };
    var aux: c.decaf448_aux_rand_t = .{ .bytes = fillPattern(32, 107, 19) };
    var sig_det: c.decaf448_sig_t = undefined;
    var sig_hedged: c.decaf448_sig_t = undefined;

    try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_schnorr_sign(&sig_det, &child_xprv.seckey, &digest, null));
    try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_schnorr_sign(&sig_hedged, &child_xprv.seckey, &digest, &aux));
    try testing.expect(!std.mem.eql(u8, &sig_det.bytes, &sig_hedged.bytes));
    try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_schnorr_verify(&child_xpub.pubkey, &digest, &sig_det));
    try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_schnorr_verify(&child_xpub.pubkey, &digest, &sig_hedged));

    // Zeroize all secret buffers via core `decaf448_zeroize` and verify wiped state.
    c.decaf448_zeroize(&master, @sizeOf(c.decaf448_xprv_t));
    c.decaf448_zeroize(&acct, @sizeOf(c.decaf448_xprv_t));
    c.decaf448_zeroize(&child_xprv, @sizeOf(c.decaf448_xprv_t));
    c.decaf448_zeroize(&aux, @sizeOf(c.decaf448_aux_rand_t));

    try testing.expectEqual(@as([56]u8, @splat(0)), master.seckey.bytes);
    try testing.expectEqual(@as([32]u8, @splat(0)), master.chain_code.bytes);
    try testing.expectEqual(@as([56]u8, @splat(0)), child_xprv.seckey.bytes);
    try testing.expectEqual(@as([32]u8, @splat(0)), child_xprv.chain_code.bytes);
    try testing.expectEqual(@as([32]u8, @splat(0)), aux.bytes);
    try testing.expectEqual(@as(c_int, c.DECAF448_ERR_INVALID_KEY), c.decaf448_seckey_validate(&master.seckey));
}

test "C API constant-time taint check with timing_safe classify/declassify" {
    const c = @import("c_header");
    const ts = std.crypto.timing_safe;

    var seed = fillPattern(32, 79, 17);
    const digest: c.decaf448_digest_t = .{ .bytes = fillPattern(32, 31, 7) };
    var aux: c.decaf448_aux_rand_t = .{ .bytes = fillPattern(32, 53, 23) };

    // Reference public outputs prior to classifying secrets.
    var ref_master: c.decaf448_xprv_t = undefined;
    var ref_child: c.decaf448_xprv_t = undefined;
    var ref_xpub: c.decaf448_xpub_t = undefined;
    var ref_sig: c.decaf448_sig_t = undefined;
    try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_bip32_master_from_seed(&ref_master, &seed, seed.len));
    try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_bip32_derive_xprv(&ref_child, &ref_master, c.DECAF448_HARDENED_BIT | 1));
    try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_bip32_xpub_from_xprv(&ref_xpub, &ref_child));
    try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_schnorr_sign(&ref_sig, &ref_child.seckey, &digest, &aux));

    // Classify secret seed and auxiliary randomness.
    ts.classify(&seed);
    ts.classify(&aux.bytes);

    var master: c.decaf448_xprv_t = undefined;
    defer c.decaf448_zeroize(&master, @sizeOf(c.decaf448_xprv_t));
    const rc_master = c.decaf448_bip32_master_from_seed(&master, &seed, seed.len);

    var child: c.decaf448_xprv_t = undefined;
    defer c.decaf448_zeroize(&child, @sizeOf(c.decaf448_xprv_t));
    const rc_child = c.decaf448_bip32_derive_xprv(&child, &master, c.DECAF448_HARDENED_BIT | 1);

    var xpub: c.decaf448_xpub_t = undefined;
    const rc_xpub = c.decaf448_bip32_xpub_from_xprv(&xpub, &child);

    var sig: c.decaf448_sig_t = undefined;
    const rc_sig = c.decaf448_schnorr_sign(&sig, &child.seckey, &digest, &aux);

    // Declassify inputs and outputs before public assertions.
    ts.declassify(&seed);
    ts.declassify(&aux.bytes);
    ts.declassify(&master.seckey.bytes);
    ts.declassify(&master.chain_code.bytes);
    ts.declassify(&child.seckey.bytes);
    ts.declassify(&child.chain_code.bytes);
    ts.declassify(&xpub.pubkey.bytes);
    ts.declassify(&xpub.chain_code.bytes);
    ts.declassify(&sig.bytes);

    try testing.expectEqual(@as(c_int, c.DECAF448_OK), rc_master);
    try testing.expectEqual(@as(c_int, c.DECAF448_OK), rc_child);
    try testing.expectEqual(@as(c_int, c.DECAF448_OK), rc_xpub);
    try testing.expectEqual(@as(c_int, c.DECAF448_OK), rc_sig);
    try testing.expectEqual(ref_xpub.pubkey.bytes, xpub.pubkey.bytes);
    try testing.expectEqual(ref_sig.bytes, sig.bytes);
    try testing.expectEqual(@as(c_int, c.DECAF448_OK), c.decaf448_schnorr_verify(&xpub.pubkey, &digest, &sig));
}
