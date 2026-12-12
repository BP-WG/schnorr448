/*
 * Decaf448 hedged deterministic SHA-256 Schnorr signatures and HMAC-SHA256
 * BIP-32-like hierarchical key derivation C API.
 *
 * Freestanding C99/C11 header requiring only <stddef.h>, <stdint.h>, and
 * "decaf448.h". The library has no libc runtime dependency and performs no
 * dynamic memory allocation. It links cleanly alongside libdecaf448.a with
 * zero duplicate symbols and reuses decaf448_seckey_t, decaf448_pubkey_t,
 * and common status codes directly from decaf448.h.
 *
 * Protocol Specifications & Canonical Encodings:
 * - Underlying group: Decaf448 prime-order group (RFC 9496 Section 5) of
 *   order l = 2^446 - 13818066809895115352007386748515426880336692474882178609894547503885.
 * - Secret keys (decaf448_seckey_t): 56-byte canonical little-endian scalars
 *   in [1, l - 1] (zero and values >= l are rejected).
 * - Public keys (decaf448_pubkey_t): 56-byte canonical RFC 9496 encodings of
 *   non-identity group elements P = x * G (invalid encodings and identity are
 *   rejected).
 * - Uniform scalar expansion: All Schnorr nonces, challenges, BIP-32 master
 *   keys, and child tweaks are expanded via 4 counter-mode SHA-256 or
 *   HMAC-SHA256 blocks (112 bytes) and reduced modulo l (RFC 9496 Section 5.4
 *   wide reduction, statistical bias < 2^-448) under distinct domain tags.
 * - Schnorr signatures (decaf448_sig_t): 112-byte canonical (R || s) encoding
 *   over fixed 32-byte pre-hashed digests (decaf448_digest_t), where R is a
 *   56-byte canonical Decaf448 element encoding and s is a 56-byte canonical
 *   little-endian scalar in [0, l - 1]. Signing hedges deterministic nonces
 *   with an optional 32-byte auxiliary randomness input (decaf448_aux_rand_t);
 *   passing NULL behaves identically to 32 zero bytes for pure determinism.
 * - BIP-32-like extended keys: decaf448_xprv_t (56-byte secret key + 32-byte
 *   chain code = 88 bytes) and decaf448_xpub_t (56-byte public key + 32-byte
 *   chain code = 88 bytes). Seeds must be at least 16 bytes. Hardened child
 *   indices have index >= DECAF448_HARDENED_BIT (0x80000000u); non-hardened
 *   indices (< DECAF448_HARDENED_BIT) preserve exact public/private derivation
 *   homomorphism: xpub(derive_xprv(xprv, i)) == derive_xpub(xpub(xprv), i).
 *
 * General API Guarantees:
 * - Return values: All functions return DECAF448_OK (0) on success, or a
 *   negative error code from decaf448_status_t (decaf448.h) or
 *   decaf448_proto_status_t (-100 .. -104) on failure.
 * - Null safety: Passing NULL for any required pointer argument fails with
 *   DECAF448_ERR_NULL_PTR. The sole nullable pointer argument is aux_rand in
 *   decaf448_schnorr_sign (NULL is treated identically to 32 zero bytes). In
 *   decaf448_bip32_master_from_seed, a NULL seed pointer fails with
 *   DECAF448_ERR_NULL_PTR regardless of seed_len.
 * - In-place aliasing: All functions stage results in local stack buffers
 *   before writing to output structs, so aliasing an output pointer with any
 *   input pointer (e.g., out_child == parent, or overlapping buffers) is
 *   always safe and produces identical results to non-aliased buffers.
 * - Constant-time execution & secret zeroization: All operations touching
 *   secret keys, nonces, seeds, PRKs, or secret-derived tweaks execute in
 *   constant time with respect to secret inputs (no secret-dependent branches
 *   or secret-indexed table lookups; aux_rand masking follows an identical
 *   branchless path whether aux_rand is NULL or non-NULL). All internal secret
 *   temporaries (scalars, nonces, masked keys, PRKs, tweaks, and SHA-256 /
 *   HMAC-SHA256 states) are securely wiped before returning on both success
 *   and error paths. Callers may wipe key structs with decaf448_zeroize().
 */

#ifndef DECAF448_SCHNORR_BIP32_H
#define DECAF448_SCHNORR_BIP32_H

#include <stddef.h>
#include <stdint.h>
#include "decaf448.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Protocol byte lengths and BIP-32 hardened derivation flag. */
#define DECAF448_SIG_LEN        112u
#define DECAF448_DIGEST_LEN      32u
#define DECAF448_AUX_RAND_LEN    32u
#define DECAF448_CHAINCODE_LEN   32u
#define DECAF448_HARDENED_BIT    0x80000000u

/*
 * Protocol-specific status codes (non-overlapping with decaf448_status_t).
 * Functions also return DECAF448_OK, DECAF448_ERR_NULL_PTR, and
 * DECAF448_ERR_INVALID_KEY from decaf448.h.
 */
typedef enum {
    DECAF448_ERR_INVALID_SIG   = -100, /* Signature has non-canonical R or s >= l. */
    DECAF448_ERR_VERIFY_FAILED = -101, /* Signature verification equation did not hold. */
    DECAF448_ERR_INVALID_SEED  = -102, /* Seed length is shorter than 16 bytes. */
    DECAF448_ERR_HARDENED_PUB  = -103, /* Hardened index rejected for public derivation. */
    DECAF448_ERR_DERIVATION    = -104  /* Derived key or nonce cancelled to zero/identity. */
} decaf448_proto_status_t;

/* Typed fixed-length byte wrappers preventing accidental type confusion. */
typedef struct { uint8_t bytes[112]; } decaf448_sig_t;
typedef struct { uint8_t bytes[32];  } decaf448_digest_t;
typedef struct { uint8_t bytes[32];  } decaf448_aux_rand_t;
typedef struct { uint8_t bytes[32];  } decaf448_chaincode_t;

/* Extended private key (56-byte secret key + 32-byte chain code = 88 bytes). */
typedef struct {
    decaf448_seckey_t    seckey;
    decaf448_chaincode_t chain_code;
} decaf448_xprv_t;

/* Extended public key (56-byte public key + 32-byte chain code = 88 bytes). */
typedef struct {
    decaf448_pubkey_t    pubkey;
    decaf448_chaincode_t chain_code;
} decaf448_xpub_t;

/* ========================================================================= */
/* Hedged deterministic SHA-256 Schnorr signatures (32-byte digests)         */
/* ========================================================================= */

/*
 * Sign a 32-byte message digest using secret key sk and optional 32-byte
 * auxiliary randomness aux_rand, writing the canonical 112-byte (R || s)
 * signature to out_sig.
 *
 * Nonce derivation masks sk with a tagged SHA-256 expansion of aux_rand
 * ("decaf448/schnorr/aux") along an identical branchless path whether aux_rand
 * is NULL or non-NULL; passing aux_rand == NULL is equivalent to 32 zero bytes
 * and yields purely deterministic signatures. Both the nonce k
 * ("decaf448/schnorr/nonce") and challenge e ("decaf448/schnorr/challenge")
 * are uniformly expanded to 112 bytes and reduced modulo l, computing
 * R = k * G and s = (k + e * x) mod l.
 *
 * Constant-time with respect to sk, aux_rand, and the internal nonce k.
 * All internal secret temporaries (secret scalar, masked key, nonce, and
 * SHA-256 states) are securely wiped before returning on both success and
 * error paths. Safe if out_sig overlaps any input buffer in memory.
 *
 * Returns DECAF448_OK on success, DECAF448_ERR_NULL_PTR if out_sig, sk, or
 * digest is NULL (aux_rand may be NULL), DECAF448_ERR_INVALID_KEY if sk is
 * zero or >= l, or DECAF448_ERR_DERIVATION if the derived nonce k equals 0.
 */
int decaf448_schnorr_sign(
    decaf448_sig_t *out_sig,
    const decaf448_seckey_t *sk,
    const decaf448_digest_t *digest,
    const decaf448_aux_rand_t *aux_rand /* nullable */
);

/*
 * Verify a 112-byte (R || s) Schnorr signature sig over a 32-byte message
 * digest against public key pk.
 *
 * Enforces strict non-malleability by validating that pk is a canonical
 * non-identity RFC 9496 Decaf448 encoding, R (sig->bytes[0..55]) is a
 * canonical Decaf448 encoding, and s (sig->bytes[56..111]) is a canonical
 * little-endian scalar in [0, l - 1]. Computes the 112-byte wide-reduced
 * challenge e ("decaf448/schnorr/challenge" over R || pk || digest) and checks
 * s * G == R + e * P via canonical Decaf448 group equality.
 *
 * Operates strictly on public inputs using constant-time group and scalar
 * primitives; internal hash states are wiped before returning.
 *
 * Returns DECAF448_OK if the signature is valid, DECAF448_ERR_NULL_PTR if
 * pk, digest, or sig is NULL, DECAF448_ERR_INVALID_KEY if pk is not a valid
 * canonical RFC 9496 encoding or equals the identity element,
 * DECAF448_ERR_INVALID_SIG if R is non-canonical or s >= l, or
 * DECAF448_ERR_VERIFY_FAILED if the verification equation does not hold.
 */
int decaf448_schnorr_verify(
    const decaf448_pubkey_t *pk,
    const decaf448_digest_t *digest,
    const decaf448_sig_t *sig
);

/* ========================================================================= */
/* HMAC-SHA256 BIP-32-like hierarchical key derivation                       */
/* ========================================================================= */

/*
 * Derive a master extended private key out_xprv from a caller-provided seed
 * of length seed_len (must be at least 16 bytes).
 *
 * Extracts PRK = HMAC-SHA256("decaf448/bip32/master", seed), expands the
 * master secret key via 112-byte counter-mode HMAC-SHA256 under
 * "decaf448/bip32/tweak" reduced modulo l, and derives the 32-byte chain code
 * via HMAC-SHA256(PRK, "decaf448/bip32/chain" || 0x01).
 *
 * Constant-time with respect to seed and derived key material. All internal
 * secret temporaries (PRK, scalar expansion buffers, and HMAC-SHA256 states)
 * are securely wiped before returning on both success and error paths. Stages
 * results locally before writing to out_xprv (safe if out_xprv overlaps seed).
 *
 * Returns DECAF448_OK on success, DECAF448_ERR_NULL_PTR if out_xprv or seed
 * is NULL (seed is checked for NULL regardless of seed_len),
 * DECAF448_ERR_INVALID_SEED if seed_len < 16, or DECAF448_ERR_DERIVATION if
 * the derived master secret key scalar equals 0.
 */
int decaf448_bip32_master_from_seed(
    decaf448_xprv_t *out_xprv,
    const uint8_t *seed,
    size_t seed_len
);

/*
 * Derive the extended public key out_xpub (pubkey = xprv->seckey * G and
 * chain_code = xprv->chain_code) from extended private key xprv.
 *
 * Constant-time with respect to xprv->seckey. Internal secret temporaries are
 * securely wiped before returning on both success and error paths. Stages
 * results locally before writing to out_xpub (safe if out_xpub overlaps xprv).
 *
 * Returns DECAF448_OK on success, DECAF448_ERR_NULL_PTR if out_xpub or xprv
 * is NULL, or DECAF448_ERR_INVALID_KEY if xprv->seckey is zero or >= l.
 */
int decaf448_bip32_xpub_from_xprv(
    decaf448_xpub_t *out_xpub,
    const decaf448_xprv_t *xprv
);

/*
 * Derive child extended private key out_child from parent extended private key
 * parent at the given 32-bit child index.
 *
 * Supports both hardened (index >= DECAF448_HARDENED_BIT, hashing
 * 0x00 || parent->seckey || be32(index)) and non-hardened
 * (index < DECAF448_HARDENED_BIT, hashing 0x01 || parent_pk || be32(index))
 * derivation with HMAC-SHA256 keyed by parent->chain_code. Expands a uniform
 * 112-byte tweak ("decaf448/bip32/tweak") reduced modulo l, derives the child
 * chain code ("decaf448/bip32/chain" || 0x01), and computes
 * out_child->seckey = (parent->seckey + tweak) mod l.
 *
 * Constant-time with respect to parent->seckey, parent->chain_code, PRK, and
 * tweak (the hardened/non-hardened branch depends only on the public index).
 * All internal secret temporaries (PRK, tweak scalar/bytes, and HMAC-SHA256
 * states) are securely wiped before returning on both success and error paths.
 * Safe for in-place pointer aliasing (out_child == parent).
 *
 * Returns DECAF448_OK on success, DECAF448_ERR_NULL_PTR if out_child or parent
 * is NULL, DECAF448_ERR_INVALID_KEY if parent->seckey is zero or >= l, or
 * DECAF448_ERR_DERIVATION if the tweaked child secret key cancels to 0 mod l.
 */
int decaf448_bip32_derive_xprv(
    decaf448_xprv_t *out_child,
    const decaf448_xprv_t *parent,
    uint32_t index
);

/*
 * Derive child extended public key out_child from parent extended public key
 * parent at a non-hardened child index (index < DECAF448_HARDENED_BIT).
 *
 * Preserves exact byte-for-byte homomorphism with decaf448_bip32_derive_xprv:
 * for any non-hardened index, xpub(derive_xprv(xprv, index)) equals
 * derive_xpub(xpub(xprv), index) in both pubkey and chain_code. Computes
 * PRK = HMAC-SHA256(parent->chain_code, 0x01 || parent->pubkey || be32(index)),
 * expands the uniform 112-byte tweak ("decaf448/bip32/tweak") reduced modulo l,
 * derives the child chain code ("decaf448/bip32/chain" || 0x01), and computes
 * out_child->pubkey = parent->pubkey + tweak * G.
 *
 * Constant-time with respect to parent->chain_code, PRK, and tweak. Internal
 * intermediates (PRK, tweak scalar/bytes, and HMAC-SHA256 states) are securely
 * wiped before returning on both success and error paths. Safe for in-place
 * pointer aliasing (out_child == parent).
 *
 * Returns DECAF448_OK on success, DECAF448_ERR_NULL_PTR if out_child or parent
 * is NULL, DECAF448_ERR_HARDENED_PUB if index >= DECAF448_HARDENED_BIT,
 * DECAF448_ERR_INVALID_KEY if parent->pubkey is not a valid canonical RFC 9496
 * encoding or equals the identity element, or DECAF448_ERR_DERIVATION if the
 * tweaked child public key cancels to the identity element.
 */
int decaf448_bip32_derive_xpub(
    decaf448_xpub_t *out_child,
    const decaf448_xpub_t *parent,
    uint32_t index
);

#ifdef __cplusplus
}
#endif

#endif /* DECAF448_SCHNORR_BIP32_H */
