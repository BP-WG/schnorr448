//! Native Zig implementation of **hedged deterministic SHA-256 Schnorr
//! signatures** and **HMAC-SHA256 BIP-32 hierarchical key derivation** over
//! the RFC 9496 **Decaf448** prime-order elliptic curve group (`decaf448.zig`).
//!
//! Design properties:
//! - Pure freestanding Zig (no libc, no heap allocator, bounded stack usage,
//!   and mandatory stack zeroization of all secret intermediates).
//! - Delegates all finite-field, scalar, Edwards448, RFC 9496 encoding, key
//!   validation, and homomorphic additive-tweak math to `decaf448.zig`,
//!   isolating SHA-256 transcripts and protocol logic in `hash.zig`,
//!   `schnorr.zig`, and `bip32.zig`.
//! - Pure Zig module entry point with zero C `export fn` symbols so downstream
//!   Zig packages can import this module without symbol collisions against
//!   `libdecaf448.a` or `libdecaf448_schnorr_bip32.a`.

const std = @import("std");
const schnorr = @import("schnorr.zig");
const bip32 = @import("bip32.zig");

/// Underlying RFC 9496 Decaf448 core math module (`decaf448.zig`).
pub const decaf448 = @import("decaf448");

/// Canonical 56-byte little-endian private key encoding a scalar in `[1, l - 1]`.
pub const SecretKey = decaf448.SecretKey;
/// Canonical 56-byte RFC 9496 Decaf448 public key encoding a non-identity element.
pub const PublicKey = decaf448.PublicKey;

/// Error set returned by Schnorr signature and BIP-32 key derivation operations.
pub const Error = error{
    InvalidSecretKey,
    InvalidPublicKey,
    InvalidSignature,
    VerificationFailed,
    InvalidSeed,
    HardenedPublicDerivation,
    DerivationFailed,
};

/// Canonical 112-byte Schnorr signature encoding `R || s`.
pub const Signature = schnorr.Signature;
/// Fixed 32-byte pre-hashed message digest signed and verified by Schnorr.
pub const Digest = schnorr.Digest;
/// Optional 32-byte auxiliary randomness hedging deterministic Schnorr nonces.
pub const AuxRand = schnorr.AuxRand;
/// 32-byte HMAC-SHA256 chain code bound to a BIP-32 extended key.
pub const ChainCode = bip32.ChainCode;

/// Extended private key pairing a canonical Decaf448 secret key with a chain code.
pub const ExtendedSecretKey = bip32.ExtendedSecretKey;
/// Extended public key pairing a canonical Decaf448 public key with a chain code.
pub const ExtendedPublicKey = bip32.ExtendedPublicKey;
/// Bit 31 mask distinguishing hardened (`>= 0x8000_0000`) from non-hardened indices.
pub const HARDENED_BIT: u32 = bip32.HARDENED_BIT;

/// Produces a 112-byte hedged deterministic Schnorr signature over a 32-byte digest.
pub const sign = schnorr.sign;
/// Strictly verifies a 112-byte Schnorr signature over a 32-byte digest.
pub const verify = schnorr.verify;

/// Derives a master extended secret key from a caller-provided seed (`>= 16` bytes).
pub const masterFromSeed = bip32.masterFromSeed;
/// Extracts the extended public key corresponding to an extended secret key.
pub const toExtendedPublic = bip32.toExtendedPublic;
/// Derives a hardened or non-hardened child extended secret key at `index`.
pub const deriveChildSecret = bip32.deriveChildSecret;
/// Derives a non-hardened child extended public key at `index`.
pub const deriveChildPublic = bip32.deriveChildPublic;

// ============================================================================
// Module Test Wiring & End-to-End Integration Tests
// ============================================================================

test {
    std.testing.refAllDecls(@This());
    std.testing.refAllDecls(@import("hash.zig"));
    std.testing.refAllDecls(@import("schnorr.zig"));
    std.testing.refAllDecls(@import("bip32.zig"));
}

const testing = std.testing;

fn fillPattern(comptime len: usize, mul: u8, bias: u8) [len]u8 {
    var out: [len]u8 = undefined;
    for (0..len) |i| {
        out[i] = @as(u8, @truncate(i)) *% mul +% bias;
    }
    return out;
}

fn zeroizeXprv(xprv: *ExtendedSecretKey) void {
    decaf448.zeroize(&xprv.seckey);
    decaf448.zeroize(&xprv.chain_code);
}

test "end-to-end BIP-32 derivation and Schnorr sign/verify pipeline" {
    var seed = fillPattern(64, 37, 13);
    defer decaf448.zeroize(&seed);

    var master = try masterFromSeed(&seed);
    defer zeroizeXprv(&master);
    try decaf448.validateSecretKey(master.seckey);

    // Multi-level hardened derivation: m / 44' / 0' / 0'.
    var xprv_44 = try deriveChildSecret(master, HARDENED_BIT | 44);
    defer zeroizeXprv(&xprv_44);
    var xprv_44_0 = try deriveChildSecret(xprv_44, HARDENED_BIT | 0);
    defer zeroizeXprv(&xprv_44_0);
    var account_xprv = try deriveChildSecret(xprv_44_0, HARDENED_BIT | 0);
    defer zeroizeXprv(&account_xprv);
    try decaf448.validateSecretKey(account_xprv.seckey);

    const account_xpub = try toExtendedPublic(account_xprv);
    try decaf448.validatePublicKey(account_xpub.pubkey);
    try testing.expectError(
        error.HardenedPublicDerivation,
        deriveChildPublic(account_xpub, HARDENED_BIT | 0),
    );

    // Multi-level non-hardened derivation: / 0 / 1 / 2 with private/public homomorphism.
    var xprv_0 = try deriveChildSecret(account_xprv, 0);
    defer zeroizeXprv(&xprv_0);
    const xpub_0 = try deriveChildPublic(account_xpub, 0);
    try testing.expectEqual(try toExtendedPublic(xprv_0), xpub_0);

    var xprv_1 = try deriveChildSecret(xprv_0, 1);
    defer zeroizeXprv(&xprv_1);
    const xpub_1 = try deriveChildPublic(xpub_0, 1);
    try testing.expectEqual(try toExtendedPublic(xprv_1), xpub_1);

    var child_xprv = try deriveChildSecret(xprv_1, 2);
    defer zeroizeXprv(&child_xprv);
    const child_xpub = try deriveChildPublic(xpub_1, 2);
    try testing.expectEqual(try toExtendedPublic(child_xprv), child_xpub);
    try testing.expectEqual(try decaf448.derivePublicKey(child_xprv.seckey), child_xpub.pubkey);

    // Sign a 32-byte digest with child_xprv.seckey (both deterministic and hedged).
    const digest: Digest = fillPattern(32, 29, 7);
    var aux_rand: AuxRand = fillPattern(32, 61, 19);
    defer decaf448.zeroize(&aux_rand);

    const sig_det = try sign(child_xprv.seckey, digest, null);
    const sig_hedged = try sign(child_xprv.seckey, digest, aux_rand);
    try testing.expect(!std.mem.eql(u8, &sig_det, &sig_hedged));

    // Verify both signatures under publicly derived child_xpub.pubkey.
    try verify(child_xpub.pubkey, digest, sig_det);
    try verify(child_xpub.pubkey, digest, sig_hedged);

    // Cross-key verification against ancestor, intermediate, and sibling keys must fail.
    const sibling_xpub = try deriveChildPublic(xpub_1, 3);
    try testing.expectError(error.VerificationFailed, verify(account_xpub.pubkey, digest, sig_det));
    try testing.expectError(error.VerificationFailed, verify(xpub_0.pubkey, digest, sig_det));
    try testing.expectError(error.VerificationFailed, verify(xpub_1.pubkey, digest, sig_hedged));
    try testing.expectError(error.VerificationFailed, verify(sibling_xpub.pubkey, digest, sig_det));
    try testing.expectError(error.VerificationFailed, verify(sibling_xpub.pubkey, digest, sig_hedged));
}

test "end-to-end determinism vs hedging and forgery/malleability smoke check" {
    // Public API contract sanity checks.
    try testing.expectEqual(@as(u32, 0x8000_0000), HARDENED_BIT);
    try testing.expectEqual(@as(usize, 112), @sizeOf(Signature));
    try testing.expectEqual(@as(usize, 32), @sizeOf(Digest));
    try testing.expectEqual(@as(usize, 32), @sizeOf(AuxRand));
    try testing.expectEqual(@as(usize, 32), @sizeOf(ChainCode));

    var seed = fillPattern(32, 53, 11);
    defer decaf448.zeroize(&seed);

    var master = try masterFromSeed(&seed);
    defer zeroizeXprv(&master);
    var derived = try deriveChildSecret(master, HARDENED_BIT | 7);
    defer zeroizeXprv(&derived);
    const xpub = try toExtendedPublic(derived);

    const digest: Digest = fillPattern(32, 71, 3);
    var aux_a: AuxRand = fillPattern(32, 17, 5);
    defer decaf448.zeroize(&aux_a);
    var aux_b: AuxRand = fillPattern(32, 89, 23);
    defer decaf448.zeroize(&aux_b);

    // Determinism: null == 32 zero bytes, and repeated calls match byte-for-byte.
    const sig_det_1 = try sign(derived.seckey, digest, null);
    const sig_det_2 = try sign(derived.seckey, digest, null);
    const zero_aux: AuxRand = @splat(0);
    const sig_zero_aux = try sign(derived.seckey, digest, zero_aux);
    try testing.expectEqual(sig_det_1, sig_det_2);
    try testing.expectEqual(sig_det_1, sig_zero_aux);

    // Hedging: distinct aux_rand values yield distinct valid signatures and nonces.
    const sig_a1 = try sign(derived.seckey, digest, aux_a);
    const sig_a2 = try sign(derived.seckey, digest, aux_a);
    const sig_b = try sign(derived.seckey, digest, aux_b);
    try testing.expectEqual(sig_a1, sig_a2);
    try testing.expect(!std.mem.eql(u8, &sig_det_1, &sig_a1));
    try testing.expect(!std.mem.eql(u8, &sig_det_1, &sig_b));
    try testing.expect(!std.mem.eql(u8, &sig_a1, &sig_b));
    try testing.expect(!std.mem.eql(u8, sig_a1[0..56], sig_b[0..56]));

    try verify(xpub.pubkey, digest, sig_det_1);
    try verify(xpub.pubkey, digest, sig_a1);
    try verify(xpub.pubkey, digest, sig_b);

    // Forgery: single-bit flip in digest fails verification.
    var bad_digest = digest;
    bad_digest[15] ^= 0x04;
    try testing.expectError(error.VerificationFailed, verify(xpub.pubkey, bad_digest, sig_det_1));

    // Forgery: identity public key rejected as InvalidPublicKey.
    const identity_pk: PublicKey = @splat(0);
    try testing.expectError(error.InvalidPublicKey, verify(identity_pk, digest, sig_det_1));

    // Malleability: non-canonical R (LSB forced to 1) rejected as InvalidSignature.
    var bad_r_sig = sig_det_1;
    bad_r_sig[0] |= 0x01;
    try testing.expectError(error.InvalidSignature, verify(xpub.pubkey, digest, bad_r_sig));

    // Forgery: substituting a different valid canonical R fails verification.
    var swapped_r_sig = sig_det_1;
    swapped_r_sig[0..56].* = sig_a1[0..56].*;
    try testing.expectError(error.VerificationFailed, verify(xpub.pubkey, digest, swapped_r_sig));

    // Malleability: non-canonical s (>= 2^447 > l) rejected as InvalidSignature.
    var high_s_sig = sig_det_1;
    high_s_sig[111] |= 0x80;
    try testing.expectError(error.InvalidSignature, verify(xpub.pubkey, digest, high_s_sig));

    // Malleability: s == l (first non-canonical scalar) rejected as InvalidSignature.
    var scalar_l = decaf448.Scalar.zero.sub(decaf448.Scalar.one).toBytes();
    scalar_l[0] += 1; // l - 1 ends in 0xf2, so +1 has no carry
    var l_s_sig = sig_det_1;
    l_s_sig[56..112].* = scalar_l;
    try testing.expectError(error.InvalidSignature, verify(xpub.pubkey, digest, l_s_sig));

    // Malleability: negated s (-s mod l) is canonical but fails verification.
    const s_scalar = try decaf448.Scalar.fromBytesCanonical(sig_det_1[56..112].*);
    var neg_s_sig = sig_det_1;
    neg_s_sig[56..112].* = s_scalar.neg().toBytes();
    try testing.expectError(error.VerificationFailed, verify(xpub.pubkey, digest, neg_s_sig));

    // Root API input boundary error smoke checks.
    try testing.expectError(error.InvalidSeed, masterFromSeed(seed[0..15]));
    const zero_sk: SecretKey = @splat(0);
    try testing.expectError(error.InvalidSecretKey, sign(zero_sk, digest, null));
    try testing.expectError(error.HardenedPublicDerivation, deriveChildPublic(xpub, HARDENED_BIT));
}

test "end-to-end constant-time taint check across BIP-32 and Schnorr" {
    const ts = std.crypto.timing_safe;

    var seed = fillPattern(64, 83, 29);
    defer decaf448.zeroize(&seed);
    var aux: AuxRand = fillPattern(32, 47, 17);
    defer decaf448.zeroize(&aux);
    const digest: Digest = fillPattern(32, 97, 31);

    // Reference public outputs computed before classifying secret inputs.
    var ref_child_xpub: ExtendedPublicKey = undefined;
    var ref_sig_det: Signature = undefined;
    var ref_sig_hedged: Signature = undefined;
    {
        var ref_master = try masterFromSeed(&seed);
        defer decaf448.zeroize(&ref_master.seckey);
        defer decaf448.zeroize(&ref_master.chain_code);

        var ref_hardened = try deriveChildSecret(ref_master, HARDENED_BIT | 44);
        defer decaf448.zeroize(&ref_hardened.seckey);
        defer decaf448.zeroize(&ref_hardened.chain_code);

        var ref_child = try deriveChildSecret(ref_hardened, 7);
        defer decaf448.zeroize(&ref_child.seckey);
        defer decaf448.zeroize(&ref_child.chain_code);

        ref_child_xpub = try toExtendedPublic(ref_child);
        ref_sig_det = try sign(ref_child.seckey, digest, null);
        ref_sig_hedged = try sign(ref_child.seckey, digest, aux);
    }

    // Classify secret seed and auxiliary randomness for Valgrind/ctgrind taint analysis.
    ts.classify(&seed);
    ts.classify(&aux);

    var master = try masterFromSeed(&seed);
    defer decaf448.zeroize(&master.seckey);
    defer decaf448.zeroize(&master.chain_code);

    var hardened = try deriveChildSecret(master, HARDENED_BIT | 44);
    defer decaf448.zeroize(&hardened.seckey);
    defer decaf448.zeroize(&hardened.chain_code);

    var child = try deriveChildSecret(hardened, 7);
    defer decaf448.zeroize(&child.seckey);
    defer decaf448.zeroize(&child.chain_code);

    var hardened_xpub = try toExtendedPublic(hardened);
    var child_xpub = try toExtendedPublic(child);
    var sig_det = try sign(child.seckey, digest, null);
    var sig_hedged = try sign(child.seckey, digest, aux);

    // Declassify outputs and secret buffers before public verification and assertions.
    ts.declassify(&hardened_xpub.pubkey);
    ts.declassify(&hardened_xpub.chain_code);
    ts.declassify(&child_xpub.pubkey);
    ts.declassify(&child_xpub.chain_code);
    ts.declassify(&sig_det);
    ts.declassify(&sig_hedged);
    ts.declassify(&child.seckey);
    ts.declassify(&child.chain_code);
    ts.declassify(&hardened.seckey);
    ts.declassify(&hardened.chain_code);
    ts.declassify(&master.seckey);
    ts.declassify(&master.chain_code);
    ts.declassify(&seed);
    ts.declassify(&aux);

    const pub_child_xpub = try deriveChildPublic(hardened_xpub, 7);
    try testing.expectEqual(ref_child_xpub, child_xpub);
    try testing.expectEqual(child_xpub, pub_child_xpub);
    try testing.expectEqual(ref_sig_det, sig_det);
    try testing.expectEqual(ref_sig_hedged, sig_hedged);

    try verify(pub_child_xpub.pubkey, digest, sig_det);
    try verify(pub_child_xpub.pubkey, digest, sig_hedged);
}
