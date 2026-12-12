//! Raw `#[no_std]` Rust FFI bindings for `include/decaf448_schnorr_bip32.h` and
//! `include/decaf448.h` (`libdecaf448_schnorr_bip32.a` + `libdecaf448.a`).
//!
//! This crate intentionally mirrors the C headers verbatim with C-shaped names,
//! `#[repr(C)]` byte-wrapper structs, status code constants, and raw pointers.
//! Use the `schnorr448` crate for safe, zeroizing, idiomatic Rust types.

#![no_std]
#![allow(non_camel_case_types)]

#[cfg(test)]
extern crate std;

use core::{
    ffi::{c_int, c_void},
    mem::{align_of, offset_of, size_of},
};

// ============================================================================
// Encoded Byte Lengths & Protocol Constants (`decaf448.h` + `decaf448_schnorr_bip32.h`)
// ============================================================================

/// Canonical encoded scalar length in bytes (`DECAF448_SCALAR_LEN`).
pub const DECAF448_SCALAR_LEN: usize = 56;
/// Wide unreduced scalar length in bytes (`DECAF448_WIDE_SCALAR_LEN`, RFC 9496 §5.4).
pub const DECAF448_WIDE_SCALAR_LEN: usize = 112;
/// Canonical encoded Decaf448 group element length in bytes (`DECAF448_ELEMENT_LEN`).
pub const DECAF448_ELEMENT_LEN: usize = 56;
/// Canonical encoded Decaf448 public key length in bytes (`DECAF448_PUBKEY_LEN`).
pub const DECAF448_PUBKEY_LEN: usize = 56;

/// Canonical `(R || s)` Schnorr signature length in bytes (`DECAF448_SIG_LEN`).
pub const DECAF448_SIG_LEN: usize = 112;
/// Fixed pre-hashed Schnorr message digest length in bytes (`DECAF448_DIGEST_LEN`).
pub const DECAF448_DIGEST_LEN: usize = 32;
/// Auxiliary randomness length in bytes (`DECAF448_AUX_RAND_LEN`).
pub const DECAF448_AUX_RAND_LEN: usize = 32;
/// BIP-32 chain code length in bytes (`DECAF448_CHAINCODE_LEN`).
pub const DECAF448_CHAINCODE_LEN: usize = 32;
/// Bit 31 flag distinguishing hardened (`>= 0x8000_0000`) BIP-32 child indices.
pub const DECAF448_HARDENED_BIT: u32 = 0x8000_0000;

// ============================================================================
// Status & Error Codes (`decaf448_status_t` + `decaf448_proto_status_t`)
// ============================================================================

/// Core C status code type (`decaf448_status_t`).
pub type decaf448_status_t = c_int;
/// Protocol C status code type (`decaf448_proto_status_t`).
pub type decaf448_proto_status_t = c_int;

/// Operation succeeded (or compared group elements are equal).
pub const DECAF448_OK: c_int = 0;
/// A required pointer argument was `NULL`.
pub const DECAF448_ERR_NULL_PTR: c_int = -1;
/// Scalar is not canonical (`>= l`).
pub const DECAF448_ERR_INVALID_SCALAR: c_int = -2;
/// Element is not a valid canonical RFC 9496 Section 5.3.1 encoding.
pub const DECAF448_ERR_INVALID_ELEMENT: c_int = -3;
/// Secret/public key is invalid, zero, or the group identity element.
pub const DECAF448_ERR_INVALID_KEY: c_int = -4;
/// Tweak is not a canonical scalar (`>= l`).
pub const DECAF448_ERR_INVALID_TWEAK: c_int = -5;
/// Both Decaf448 elements are valid canonical encodings, but unequal.
pub const DECAF448_ERR_NOT_EQUAL: c_int = -6;

/// Signature has non-canonical `R` or scalar `s >= l`.
pub const DECAF448_ERR_INVALID_SIG: c_int = -100;
/// Schnorr verification equation `s * G == R + e * P` did not hold.
pub const DECAF448_ERR_VERIFY_FAILED: c_int = -101;
/// BIP-32 master seed length is shorter than 16 bytes.
pub const DECAF448_ERR_INVALID_SEED: c_int = -102;
/// Hardened index rejected for public child key derivation.
pub const DECAF448_ERR_HARDENED_PUB: c_int = -103;
/// Derived master key, child key, or Schnorr nonce cancelled to zero/identity.
pub const DECAF448_ERR_DERIVATION: c_int = -104;

// ============================================================================
// C ABI Fixed-Length Byte Wrappers (`#[repr(C)]`)
// ============================================================================

/// Canonical 56-byte little-endian scalar in `[0, l - 1]` (`decaf448_scalar_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct decaf448_scalar_t {
    /// Little-endian encoded scalar bytes.
    pub bytes: [u8; DECAF448_SCALAR_LEN],
}

/// Unreduced 112-byte little-endian wide scalar (`decaf448_wide_scalar_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct decaf448_wide_scalar_t {
    /// Little-endian wide scalar bytes.
    pub bytes: [u8; DECAF448_WIDE_SCALAR_LEN],
}

/// Canonical 56-byte RFC 9496 Decaf448 group element (`decaf448_element_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct decaf448_element_t {
    /// Canonical RFC 9496 encoded element bytes.
    pub bytes: [u8; DECAF448_ELEMENT_LEN],
}

/// Canonical 56-byte non-zero secret key scalar in `[1, l - 1]` (`decaf448_seckey_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct decaf448_seckey_t {
    /// Little-endian secret key bytes.
    pub bytes: [u8; DECAF448_SCALAR_LEN],
}

/// Canonical 56-byte non-identity Decaf448 public key (`decaf448_pubkey_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct decaf448_pubkey_t {
    /// Canonical RFC 9496 public key bytes.
    pub bytes: [u8; DECAF448_PUBKEY_LEN],
}

/// Canonical 56-byte additive tweak scalar in `[0, l - 1]` (`decaf448_tweak_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct decaf448_tweak_t {
    /// Little-endian tweak scalar bytes.
    pub bytes: [u8; DECAF448_SCALAR_LEN],
}

/// Canonical 112-byte `(R || s)` Schnorr signature (`decaf448_sig_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct decaf448_sig_t {
    /// Canonical 56-byte `R` followed by canonical 56-byte `s`.
    pub bytes: [u8; DECAF448_SIG_LEN],
}

/// Fixed 32-byte pre-hashed message digest (`decaf448_digest_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct decaf448_digest_t {
    /// Pre-hashed 32-byte message digest.
    pub bytes: [u8; DECAF448_DIGEST_LEN],
}

/// Optional 32-byte auxiliary randomness for hedged signing (`decaf448_aux_rand_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct decaf448_aux_rand_t {
    /// Auxiliary randomness bytes.
    pub bytes: [u8; DECAF448_AUX_RAND_LEN],
}

/// 32-byte BIP-32 chain code (`decaf448_chaincode_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct decaf448_chaincode_t {
    /// Chain code bytes.
    pub bytes: [u8; DECAF448_CHAINCODE_LEN],
}

/// Extended private key: 56-byte secret key + 32-byte chain code (`decaf448_xprv_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct decaf448_xprv_t {
    /// Canonical 56-byte secret key.
    pub seckey: decaf448_seckey_t,
    /// 32-byte BIP-32 chain code.
    pub chain_code: decaf448_chaincode_t,
}

/// Extended public key: 56-byte public key + 32-byte chain code (`decaf448_xpub_t`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct decaf448_xpub_t {
    /// Canonical 56-byte public key.
    pub pubkey: decaf448_pubkey_t,
    /// 32-byte BIP-32 chain code.
    pub chain_code: decaf448_chaincode_t,
}

// Compile-time ABI layout assertions mirroring `src/c_api.zig` and `deps/decaf448.zig/src/c_api.zig`.
const _: () = {
    assert!(size_of::<decaf448_scalar_t>() == 56 && align_of::<decaf448_scalar_t>() == 1);
    assert!(offset_of!(decaf448_scalar_t, bytes) == 0);
    assert!(
        size_of::<decaf448_wide_scalar_t>() == 112 && align_of::<decaf448_wide_scalar_t>() == 1
    );
    assert!(offset_of!(decaf448_wide_scalar_t, bytes) == 0);
    assert!(size_of::<decaf448_element_t>() == 56 && align_of::<decaf448_element_t>() == 1);
    assert!(offset_of!(decaf448_element_t, bytes) == 0);
    assert!(size_of::<decaf448_seckey_t>() == 56 && align_of::<decaf448_seckey_t>() == 1);
    assert!(offset_of!(decaf448_seckey_t, bytes) == 0);
    assert!(size_of::<decaf448_pubkey_t>() == 56 && align_of::<decaf448_pubkey_t>() == 1);
    assert!(offset_of!(decaf448_pubkey_t, bytes) == 0);
    assert!(size_of::<decaf448_tweak_t>() == 56 && align_of::<decaf448_tweak_t>() == 1);
    assert!(offset_of!(decaf448_tweak_t, bytes) == 0);

    assert!(size_of::<decaf448_sig_t>() == 112 && align_of::<decaf448_sig_t>() == 1);
    assert!(offset_of!(decaf448_sig_t, bytes) == 0);
    assert!(size_of::<decaf448_digest_t>() == 32 && align_of::<decaf448_digest_t>() == 1);
    assert!(offset_of!(decaf448_digest_t, bytes) == 0);
    assert!(size_of::<decaf448_aux_rand_t>() == 32 && align_of::<decaf448_aux_rand_t>() == 1);
    assert!(offset_of!(decaf448_aux_rand_t, bytes) == 0);
    assert!(size_of::<decaf448_chaincode_t>() == 32 && align_of::<decaf448_chaincode_t>() == 1);
    assert!(offset_of!(decaf448_chaincode_t, bytes) == 0);

    assert!(size_of::<decaf448_xprv_t>() == 88 && align_of::<decaf448_xprv_t>() == 1);
    assert!(offset_of!(decaf448_xprv_t, seckey) == 0);
    assert!(offset_of!(decaf448_xprv_t, chain_code) == 56);

    assert!(size_of::<decaf448_xpub_t>() == 88 && align_of::<decaf448_xpub_t>() == 1);
    assert!(offset_of!(decaf448_xpub_t, pubkey) == 0);
    assert!(offset_of!(decaf448_xpub_t, chain_code) == 56);
};

// ============================================================================
// External C Symbols (`libdecaf448.a` + `libdecaf448_schnorr_bip32.a`)
// ============================================================================

unsafe extern "C" {
    // ------------------------------------------------------------------------
    // Core Decaf448 Scalar Arithmetic mod l (`decaf448.h`)
    // ------------------------------------------------------------------------

    /// Validate that `s` is a canonical little-endian scalar in `[0, l - 1]`.
    pub fn decaf448_scalar_validate(s: *const decaf448_scalar_t) -> c_int;

    /// Reduce a 112-byte little-endian unsigned integer modulo `l` into `out`.
    pub fn decaf448_scalar_reduce_wide(
        out: *mut decaf448_scalar_t,
        wide: *const decaf448_wide_scalar_t,
    ) -> c_int;

    /// Compute `out = (a + b) mod l` for canonical scalars `a` and `b`.
    pub fn decaf448_scalar_add(
        out: *mut decaf448_scalar_t,
        a: *const decaf448_scalar_t,
        b: *const decaf448_scalar_t,
    ) -> c_int;

    /// Compute `out = (a - b) mod l` for canonical scalars `a` and `b`.
    pub fn decaf448_scalar_sub(
        out: *mut decaf448_scalar_t,
        a: *const decaf448_scalar_t,
        b: *const decaf448_scalar_t,
    ) -> c_int;

    /// Compute `out = (a * b) mod l` for canonical scalars `a` and `b`.
    pub fn decaf448_scalar_mul(
        out: *mut decaf448_scalar_t,
        a: *const decaf448_scalar_t,
        b: *const decaf448_scalar_t,
    ) -> c_int;

    /// Compute `out = (-a) mod l` for canonical scalar `a`.
    pub fn decaf448_scalar_neg(out: *mut decaf448_scalar_t, a: *const decaf448_scalar_t) -> c_int;

    // ------------------------------------------------------------------------
    // Core Decaf448 Prime-Order Group Operations (`decaf448.h`)
    // ------------------------------------------------------------------------

    /// Write the canonical 56-byte encoding of the group identity element (`00..00`) to `out`.
    pub fn decaf448_element_identity(out: *mut decaf448_element_t) -> c_int;

    /// Write the canonical 56-byte encoding of the RFC 9496 Decaf448 generator `G` to `out`.
    pub fn decaf448_element_generator(out: *mut decaf448_element_t) -> c_int;

    /// Validate that `elem` is a canonical RFC 9496 Decaf448 group element encoding.
    pub fn decaf448_element_validate(elem: *const decaf448_element_t) -> c_int;

    /// Validate and compare two canonical Decaf448 group elements in constant time.
    pub fn decaf448_element_equal(
        a: *const decaf448_element_t,
        b: *const decaf448_element_t,
    ) -> c_int;

    /// Compute `out = a + b` in the Decaf448 group.
    pub fn decaf448_element_add(
        out: *mut decaf448_element_t,
        a: *const decaf448_element_t,
        b: *const decaf448_element_t,
    ) -> c_int;

    /// Compute `out = a - b` in the Decaf448 group.
    pub fn decaf448_element_sub(
        out: *mut decaf448_element_t,
        a: *const decaf448_element_t,
        b: *const decaf448_element_t,
    ) -> c_int;

    /// Compute `out = -a` in the Decaf448 group.
    pub fn decaf448_element_neg(
        out: *mut decaf448_element_t,
        a: *const decaf448_element_t,
    ) -> c_int;

    /// Compute `out = scalar * point` in constant time with respect to `scalar`.
    pub fn decaf448_element_scalarmul(
        out: *mut decaf448_element_t,
        point: *const decaf448_element_t,
        scalar: *const decaf448_scalar_t,
    ) -> c_int;

    /// Compute `out = scalar * G` in constant time with respect to `scalar`.
    pub fn decaf448_element_scalarmul_base(
        out: *mut decaf448_element_t,
        scalar: *const decaf448_scalar_t,
    ) -> c_int;

    // ------------------------------------------------------------------------
    // Core Private / Public Keys, Tweaking & Zeroization (`decaf448.h`)
    // ------------------------------------------------------------------------

    /// Validate that `sk` is a canonical non-zero secret key scalar in `[1, l - 1]`.
    pub fn decaf448_seckey_validate(sk: *const decaf448_seckey_t) -> c_int;

    /// Validate that `pk` is a canonical non-identity Decaf448 public key.
    pub fn decaf448_pubkey_validate(pk: *const decaf448_pubkey_t) -> c_int;

    /// Derive the canonical public key `out_pk = sk * G` from secret key `sk`.
    pub fn decaf448_pubkey_from_seckey(
        out_pk: *mut decaf448_pubkey_t,
        sk: *const decaf448_seckey_t,
    ) -> c_int;

    /// Compute the additively tweaked secret key `out_sk = (sk + tweak) mod l`.
    pub fn decaf448_seckey_tweak_add(
        out_sk: *mut decaf448_seckey_t,
        sk: *const decaf448_seckey_t,
        tweak: *const decaf448_tweak_t,
    ) -> c_int;

    /// Compute the additively tweaked public key `out_pk = pk + tweak * G`.
    pub fn decaf448_pubkey_tweak_add(
        out_pk: *mut decaf448_pubkey_t,
        pk: *const decaf448_pubkey_t,
        tweak: *const decaf448_tweak_t,
    ) -> c_int;

    /// Overwrite `len` bytes starting at `ptr` with zeros without dead-store elimination.
    pub fn decaf448_zeroize(ptr: *mut c_void, len: usize);

    // ------------------------------------------------------------------------
    // Hedged Deterministic SHA-256 Schnorr Signatures (`decaf448_schnorr_bip32.h`)
    // ------------------------------------------------------------------------

    /// Sign a 32-byte `digest` under secret key `sk` with optional 32-byte `aux_rand`
    /// (`NULL` behaves identically to 32 zero bytes for pure determinism).
    pub fn decaf448_schnorr_sign(
        out_sig: *mut decaf448_sig_t,
        sk: *const decaf448_seckey_t,
        digest: *const decaf448_digest_t,
        aux_rand: *const decaf448_aux_rand_t,
    ) -> c_int;

    /// Verify a 112-byte `(R || s)` Schnorr signature `sig` over `digest` against `pk`.
    pub fn decaf448_schnorr_verify(
        pk: *const decaf448_pubkey_t,
        digest: *const decaf448_digest_t,
        sig: *const decaf448_sig_t,
    ) -> c_int;

    // ------------------------------------------------------------------------
    // HMAC-SHA256 BIP-32-Like Hierarchical Key Derivation (`decaf448_schnorr_bip32.h`)
    // ------------------------------------------------------------------------

    /// Derive a master extended private key `out_xprv` from `seed` (`seed_len >= 16`).
    pub fn decaf448_bip32_master_from_seed(
        out_xprv: *mut decaf448_xprv_t,
        seed: *const u8,
        seed_len: usize,
    ) -> c_int;

    /// Derive the extended public key `out_xpub` from extended private key `xprv`.
    pub fn decaf448_bip32_xpub_from_xprv(
        out_xpub: *mut decaf448_xpub_t,
        xprv: *const decaf448_xprv_t,
    ) -> c_int;

    /// Derive child extended private key `out_child` from `parent` at `index`.
    pub fn decaf448_bip32_derive_xprv(
        out_child: *mut decaf448_xprv_t,
        parent: *const decaf448_xprv_t,
        index: u32,
    ) -> c_int;

    /// Derive non-hardened child extended public key `out_child` from `parent` at `index`.
    pub fn decaf448_bip32_derive_xpub(
        out_child: *mut decaf448_xpub_t,
        parent: *const decaf448_xpub_t,
        index: u32,
    ) -> c_int;
}

#[cfg(test)]
mod tests {
    use core::ptr;

    use super::*;

    #[test]
    fn c_abi_layouts_and_constants_match_headers() {
        assert_eq!(DECAF448_SCALAR_LEN, 56);
        assert_eq!(DECAF448_WIDE_SCALAR_LEN, 112);
        assert_eq!(DECAF448_ELEMENT_LEN, 56);
        assert_eq!(DECAF448_PUBKEY_LEN, 56);
        assert_eq!(DECAF448_SIG_LEN, 112);
        assert_eq!(DECAF448_DIGEST_LEN, 32);
        assert_eq!(DECAF448_AUX_RAND_LEN, 32);
        assert_eq!(DECAF448_CHAINCODE_LEN, 32);
        assert_eq!(DECAF448_HARDENED_BIT, 0x8000_0000);

        assert_eq!(DECAF448_OK, 0);
        assert_eq!(DECAF448_ERR_NULL_PTR, -1);
        assert_eq!(DECAF448_ERR_INVALID_SCALAR, -2);
        assert_eq!(DECAF448_ERR_INVALID_ELEMENT, -3);
        assert_eq!(DECAF448_ERR_INVALID_KEY, -4);
        assert_eq!(DECAF448_ERR_INVALID_TWEAK, -5);
        assert_eq!(DECAF448_ERR_NOT_EQUAL, -6);
        assert_eq!(DECAF448_ERR_INVALID_SIG, -100);
        assert_eq!(DECAF448_ERR_VERIFY_FAILED, -101);
        assert_eq!(DECAF448_ERR_INVALID_SEED, -102);
        assert_eq!(DECAF448_ERR_HARDENED_PUB, -103);
        assert_eq!(DECAF448_ERR_DERIVATION, -104);

        assert_eq!(size_of::<decaf448_xprv_t>(), 88);
        assert_eq!(offset_of!(decaf448_xprv_t, seckey), 0);
        assert_eq!(offset_of!(decaf448_xprv_t, chain_code), 56);

        assert_eq!(size_of::<decaf448_xpub_t>(), 88);
        assert_eq!(offset_of!(decaf448_xpub_t, pubkey), 0);
        assert_eq!(offset_of!(decaf448_xpub_t, chain_code), 56);
    }

    #[test]
    fn ffi_null_guards_and_dual_library_end_to_end() {
        let seed = b"decaf448-rust-ffi-dual-library-seed-0123456789";
        let mut master = decaf448_xprv_t {
            seckey: decaf448_seckey_t { bytes: [0; 56] },
            chain_code: decaf448_chaincode_t { bytes: [0; 32] },
        };

        unsafe {
            assert_eq!(
                decaf448_bip32_master_from_seed(ptr::null_mut(), seed.as_ptr(), seed.len()),
                DECAF448_ERR_NULL_PTR
            );
            assert_eq!(
                decaf448_bip32_master_from_seed(&mut master, ptr::null(), 0),
                DECAF448_ERR_NULL_PTR
            );
            assert_eq!(
                decaf448_bip32_master_from_seed(&mut master, seed.as_ptr(), 15),
                DECAF448_ERR_INVALID_SEED
            );
            assert_eq!(
                decaf448_bip32_master_from_seed(&mut master, seed.as_ptr(), seed.len()),
                DECAF448_OK
            );
            assert_eq!(decaf448_seckey_validate(&master.seckey), DECAF448_OK);

            // In-place hardened derivation m / 44' followed by non-hardened / 7.
            let mut acct = master;
            assert_eq!(
                decaf448_bip32_derive_xprv(&mut acct, &acct, DECAF448_HARDENED_BIT | 44),
                DECAF448_OK
            );
            let mut acct_xpub = decaf448_xpub_t {
                pubkey: decaf448_pubkey_t { bytes: [0; 56] },
                chain_code: decaf448_chaincode_t { bytes: [0; 32] },
            };
            assert_eq!(
                decaf448_bip32_xpub_from_xprv(&mut acct_xpub, &acct),
                DECAF448_OK
            );
            assert_eq!(decaf448_pubkey_validate(&acct_xpub.pubkey), DECAF448_OK);
            assert_eq!(
                decaf448_bip32_derive_xpub(&mut acct_xpub, &acct_xpub, DECAF448_HARDENED_BIT),
                DECAF448_ERR_HARDENED_PUB
            );

            let mut child_xprv = acct;
            let mut child_xpub = acct_xpub;
            assert_eq!(
                decaf448_bip32_derive_xprv(&mut child_xprv, &child_xprv, 7),
                DECAF448_OK
            );
            assert_eq!(
                decaf448_bip32_derive_xpub(&mut child_xpub, &child_xpub, 7),
                DECAF448_OK
            );

            let mut direct_pk = decaf448_pubkey_t { bytes: [0; 56] };
            assert_eq!(
                decaf448_pubkey_from_seckey(&mut direct_pk, &child_xprv.seckey),
                DECAF448_OK
            );
            assert_eq!(direct_pk.bytes, child_xpub.pubkey.bytes);
            assert_eq!(child_xprv.chain_code.bytes, child_xpub.chain_code.bytes);

            let digest = decaf448_digest_t { bytes: [0x42; 32] };
            let zero_aux = decaf448_aux_rand_t { bytes: [0x00; 32] };
            let aux = decaf448_aux_rand_t { bytes: [0xA5; 32] };
            let mut sig_null = decaf448_sig_t { bytes: [0; 112] };
            let mut sig_zero = decaf448_sig_t { bytes: [0; 112] };
            let mut sig_hedged = decaf448_sig_t { bytes: [0; 112] };

            assert_eq!(
                decaf448_schnorr_sign(&mut sig_null, &child_xprv.seckey, &digest, ptr::null()),
                DECAF448_OK
            );
            assert_eq!(
                decaf448_schnorr_sign(&mut sig_zero, &child_xprv.seckey, &digest, &zero_aux),
                DECAF448_OK
            );
            assert_eq!(
                decaf448_schnorr_sign(&mut sig_hedged, &child_xprv.seckey, &digest, &aux),
                DECAF448_OK
            );
            assert_eq!(sig_null.bytes, sig_zero.bytes);
            assert_ne!(sig_null.bytes, sig_hedged.bytes);

            assert_eq!(
                decaf448_schnorr_verify(&child_xpub.pubkey, &digest, &sig_null),
                DECAF448_OK
            );
            assert_eq!(
                decaf448_schnorr_verify(&child_xpub.pubkey, &digest, &sig_hedged),
                DECAF448_OK
            );

            decaf448_zeroize((&raw mut master).cast(), size_of::<decaf448_xprv_t>());
            decaf448_zeroize((&raw mut acct).cast(), size_of::<decaf448_xprv_t>());
            decaf448_zeroize((&raw mut child_xprv).cast(), size_of::<decaf448_xprv_t>());
            decaf448_zeroize(ptr::null_mut(), 0);
            decaf448_zeroize(ptr::null_mut(), 56);
            assert_eq!(master.seckey.bytes, [0u8; 56]);
            assert_eq!(master.chain_code.bytes, [0u8; 32]);
        }
    }

    #[test]
    fn ffi_matches_independent_python_oracle_vector() {
        fn decode_hex<const N: usize>(hex: &str) -> [u8; N] {
            assert_eq!(hex.len(), N * 2);
            let mut out = [0u8; N];
            for (i, pair) in hex.as_bytes().chunks_exact(2).enumerate() {
                let hi = (pair[0] as char).to_digit(16).unwrap() as u8;
                let lo = (pair[1] as char).to_digit(16).unwrap() as u8;
                out[i] = (hi << 4) | lo;
            }
            out
        }

        let mut seed = [0u8; 32];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = i as u8;
        }
        let expected_sk = decode_hex::<56>(
            "690daa824dd6feec608b2c83bdadefc0999b06404e277dbe40779049b3f1e373\
             5f922bef6e4042d7971eaf875f6941afdd179151c6738925",
        );
        let expected_pk = decode_hex::<56>(
            "2cae703a07e5630f22ea37dfc7faf0198cdb88c6e780a088b47b173dbef35546\
             1ec210a275b7e4739a66c3ec41e7a89ee77879e7feca17c5",
        );
        let expected_cc =
            decode_hex::<32>("54f4dfd4ea5b8fb1af315694ed01a41ebb14760e1cc748a73197b385ab061c65");
        let digest = decaf448_digest_t {
            bytes: decode_hex::<32>(
                "6a946b351b37bd7b8ca6800318de5ae6a5a21372fc93c83814b38467590fbff8",
            ),
        };
        let expected_sig_hedged = decode_hex::<112>(
            "7eef5118ce5fabfbdb190620de236b4f5a4b8dc0119020ae929696caad127c6e\
             973062ffb1f7bdbf4e357ea40bf8b884603e5f071215eeb0669dd619ce8179a9\
             b638c7f7c5942be857348eb1e7a0bbdf28bf8823647763bf98a01ea7ecbe5580\
             6a8236791fbeee2defd0f8b44934111a",
        );

        unsafe {
            let mut xprv = decaf448_xprv_t {
                seckey: decaf448_seckey_t { bytes: [0; 56] },
                chain_code: decaf448_chaincode_t { bytes: [0; 32] },
            };
            assert_eq!(
                decaf448_bip32_master_from_seed(&mut xprv, seed.as_ptr(), seed.len()),
                DECAF448_OK
            );
            assert_eq!(
                decaf448_bip32_derive_xprv(&mut xprv, &xprv, DECAF448_HARDENED_BIT | 44),
                DECAF448_OK
            );
            assert_eq!(decaf448_bip32_derive_xprv(&mut xprv, &xprv, 7), DECAF448_OK);
            let mut xpub = decaf448_xpub_t {
                pubkey: decaf448_pubkey_t { bytes: [0; 56] },
                chain_code: decaf448_chaincode_t { bytes: [0; 32] },
            };
            assert_eq!(decaf448_bip32_xpub_from_xprv(&mut xpub, &xprv), DECAF448_OK);

            assert_eq!(xprv.seckey.bytes, expected_sk);
            assert_eq!(xprv.chain_code.bytes, expected_cc);
            assert_eq!(xpub.pubkey.bytes, expected_pk);
            assert_eq!(xpub.chain_code.bytes, expected_cc);

            let aux = decaf448_aux_rand_t { bytes: [0xA5; 32] };
            let mut sig = decaf448_sig_t { bytes: [0; 112] };
            assert_eq!(
                decaf448_schnorr_sign(&mut sig, &xprv.seckey, &digest, &aux),
                DECAF448_OK
            );
            assert_eq!(sig.bytes, expected_sig_hedged);
            assert_eq!(
                decaf448_schnorr_verify(&xpub.pubkey, &digest, &sig),
                DECAF448_OK
            );
        }
    }
}
