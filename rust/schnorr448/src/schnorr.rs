//! Hedged deterministic SHA-256 Schnorr signatures over Decaf448 (32-byte digests).

use core::{fmt, ptr, str::FromStr};

use ::decaf448::{
    Element, KeyPair, PublicKey, Scalar, SecretKey,
    hex::{decode_hex, fmt_hex_lower, fmt_hex_upper},
    zeroize,
};
use schnorr448_ffi as ffi;

use crate::{Error, Result};

/// Canonical `(R || s)` Schnorr signature length in bytes (`112`).
pub const SIGNATURE_LEN: usize = ffi::SCHNORR448_SIG_LEN;

/// Fixed pre-hashed message digest length in bytes (`32`).
pub const DIGEST_LEN: usize = ffi::SCHNORR448_DIGEST_LEN;

/// Auxiliary randomness length in bytes (`32`).
pub const AUX_RAND_LEN: usize = ffi::SCHNORR448_AUX_RAND_LEN;

/// Fixed 32-byte pre-hashed message digest signed and verified by Schnorr.
pub type Digest = [u8; DIGEST_LEN];

/// Optional 32-byte auxiliary randomness hedging deterministic Schnorr nonce derivation.
pub type AuxRand = [u8; AUX_RAND_LEN];

/// Canonical 112-byte Schnorr signature `(R || s)` over Decaf448.
///
/// Consists of a canonical 56-byte RFC 9496 Decaf448 nonce commitment `R`
/// (`bytes[0..56]`) followed by a canonical 56-byte little-endian scalar `s`
/// strictly in `[0, l - 1]` (`bytes[56..112]`).
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Signature(pub(crate) ffi::schnorr448_sig_t);

impl Signature {
    /// Validates and constructs a canonical 112-byte `(R || s)` Schnorr signature.
    ///
    /// Rejects non-canonical `R` encodings or `s >= l` with [`Error::InvalidSignature`].
    pub fn from_bytes(bytes: [u8; SIGNATURE_LEN]) -> Result<Self> {
        let r: &[u8; Element::LEN] = bytes[..Element::LEN]
            .try_into()
            .expect("signature R slice has exact length 56");
        let s: &[u8; Scalar::LEN] = bytes[Element::LEN..]
            .try_into()
            .expect("signature s slice has exact length 56");

        if Element::validate(r).is_err() || Scalar::validate(s).is_err() {
            return Err(Error::InvalidSignature);
        }
        Ok(Self(ffi::schnorr448_sig_t { bytes }))
    }

    /// Validates and constructs a canonical Schnorr signature from a 112-byte slice.
    pub fn from_slice(slice: &[u8]) -> Result<Self> {
        let bytes: [u8; SIGNATURE_LEN] = slice.try_into().map_err(|_| Error::InvalidLength {
            expected: SIGNATURE_LEN,
            actual: slice.len(),
        })?;
        Self::from_bytes(bytes)
    }

    /// Constructs a signature from raw 56-byte `R` and `s` components, validating both.
    pub fn from_components(r: [u8; Element::LEN], s: [u8; Scalar::LEN]) -> Result<Self> {
        let mut bytes = [0u8; SIGNATURE_LEN];
        bytes[..Element::LEN].copy_from_slice(&r);
        bytes[Element::LEN..].copy_from_slice(&s);
        Self::from_bytes(bytes)
    }

    /// Returns the canonical 112-byte `(R || s)` signature encoding.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; SIGNATURE_LEN] {
        self.0.bytes
    }

    /// Borrows the canonical 112-byte `(R || s)` signature encoding.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SIGNATURE_LEN] {
        &self.0.bytes
    }

    /// Returns the 56-byte canonical nonce commitment `R` (`bytes[0..56]`).
    #[must_use]
    pub fn r_bytes(&self) -> &[u8; Element::LEN] {
        self.0.bytes[..Element::LEN]
            .try_into()
            .expect("signature R slice has exact length 56")
    }

    /// Returns the 56-byte canonical response scalar `s` (`bytes[56..112]`).
    #[must_use]
    pub fn s_bytes(&self) -> &[u8; Scalar::LEN] {
        self.0.bytes[Element::LEN..]
            .try_into()
            .expect("signature s slice has exact length 56")
    }

    /// Returns the nonce commitment `R` as a validated Decaf448 [`Element`].
    #[must_use]
    pub fn r_element(&self) -> Element {
        // SAFETY: `Signature` guarantees `bytes[0..56]` is a validated canonical `Element`.
        unsafe {
            Element::from_ffi_unchecked(ffi::decaf448_element_t {
                bytes: *self.r_bytes(),
            })
        }
    }

    /// Returns the response scalar `s` as a validated [`Scalar`].
    #[must_use]
    pub fn s_scalar(&self) -> Scalar {
        // SAFETY: `Signature` guarantees `bytes[56..112]` is a validated canonical `Scalar`.
        unsafe {
            Scalar::from_ffi_unchecked(ffi::decaf448_scalar_t {
                bytes: *self.s_bytes(),
            })
        }
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Signature(")?;
        fmt_hex_lower(&self.0.bytes, f)?;
        f.write_str(")")
    }
}

impl fmt::Display for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex_lower(&self.0.bytes, f)
    }
}

impl fmt::LowerHex for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex_lower(&self.0.bytes, f)
    }
}

impl fmt::UpperHex for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex_upper(&self.0.bytes, f)
    }
}

impl FromStr for Signature {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let bytes = decode_hex::<SIGNATURE_LEN>(s, false)?;
        Self::from_bytes(bytes)
    }
}

impl AsRef<[u8]> for Signature {
    fn as_ref(&self) -> &[u8] {
        &self.0.bytes
    }
}

impl AsRef<[u8; SIGNATURE_LEN]> for Signature {
    fn as_ref(&self) -> &[u8; SIGNATURE_LEN] {
        &self.0.bytes
    }
}

impl From<Signature> for [u8; SIGNATURE_LEN] {
    fn from(sig: Signature) -> Self {
        sig.0.bytes
    }
}

impl TryFrom<[u8; SIGNATURE_LEN]> for Signature {
    type Error = Error;

    fn try_from(bytes: [u8; SIGNATURE_LEN]) -> Result<Self> {
        Self::from_bytes(bytes)
    }
}

impl TryFrom<&[u8]> for Signature {
    type Error = Error;

    fn try_from(slice: &[u8]) -> Result<Self> {
        Self::from_slice(slice)
    }
}

/// Extension trait adding hedged deterministic Decaf448 Schnorr signing to secret key types
/// (including [`SecretKey`], [`crate::Keypair`], and [`crate::ExtendedSecretKey`]).
pub trait SchnorrSigner {
    /// Signs a 32-byte pre-hashed `digest` using hedged deterministic Schnorr signing.
    ///
    /// Passing `aux_rand = None` behaves identically to `Some(&[0u8; 32])` along a
    /// branchless path and produces strictly deterministic signatures.
    fn sign(&self, digest: &Digest, aux_rand: Option<&AuxRand>) -> Result<Signature>;

    /// Signs a 32-byte `digest` deterministically (`aux_rand = None`).
    #[inline]
    fn sign_deterministic(&self, digest: &Digest) -> Result<Signature> {
        self.sign(digest, None)
    }

    /// Signs a 32-byte `digest` hedged with 32 bytes of auxiliary randomness `aux_rand`.
    #[inline]
    fn sign_hedged(&self, digest: &Digest, aux_rand: &AuxRand) -> Result<Signature> {
        self.sign(digest, Some(aux_rand))
    }
}

impl SchnorrSigner for SecretKey {
    #[inline]
    fn sign(&self, digest: &Digest, aux_rand: Option<&AuxRand>) -> Result<Signature> {
        sign(self, digest, aux_rand)
    }
}

impl SchnorrSigner for KeyPair {
    #[inline]
    fn sign(&self, digest: &Digest, aux_rand: Option<&AuxRand>) -> Result<Signature> {
        sign(self.secret_key(), digest, aux_rand)
    }
}

impl<T: SchnorrSigner + ?Sized> SchnorrSigner for &T {
    #[inline]
    fn sign(&self, digest: &Digest, aux_rand: Option<&AuxRand>) -> Result<Signature> {
        (**self).sign(digest, aux_rand)
    }
}

/// Extension trait adding strict Decaf448 Schnorr signature verification to public key types
/// (including [`PublicKey`], [`crate::Keypair`], and [`crate::ExtendedPublicKey`]).
pub trait SchnorrVerifier {
    /// Strictly verifies a 112-byte `(R || s)` Schnorr [`Signature`] over a 32-byte `digest`.
    fn verify(&self, digest: &Digest, signature: &Signature) -> Result<()>;
}

impl SchnorrVerifier for PublicKey {
    #[inline]
    fn verify(&self, digest: &Digest, signature: &Signature) -> Result<()> {
        verify(self, digest, signature)
    }
}

impl SchnorrVerifier for KeyPair {
    #[inline]
    fn verify(&self, digest: &Digest, signature: &Signature) -> Result<()> {
        verify(self.public_key(), digest, signature)
    }
}

impl<T: SchnorrVerifier + ?Sized> SchnorrVerifier for &T {
    #[inline]
    fn verify(&self, digest: &Digest, signature: &Signature) -> Result<()> {
        (**self).verify(digest, signature)
    }
}

pub(crate) fn sign_seckey_raw(
    sk: &ffi::decaf448_seckey_t,
    digest: &Digest,
    aux_rand: Option<&AuxRand>,
) -> Result<Signature> {
    let raw_digest = ffi::schnorr448_digest_t { bytes: *digest };
    let mut raw_aux = aux_rand.map(|aux| ffi::schnorr448_aux_rand_t { bytes: *aux });
    let aux_ptr = match &raw_aux {
        Some(a) => ptr::from_ref(a),
        None => ptr::null(),
    };

    let mut out_sig = ffi::schnorr448_sig_t {
        bytes: [0u8; SIGNATURE_LEN],
    };
    // SAFETY: `out_sig`, `sk`, and `raw_digest` are valid structs;
    // `aux_ptr` is either null or points to `raw_aux` for the duration of the call.
    let rc = unsafe { ffi::schnorr448_sign(&mut out_sig, sk, &raw_digest, aux_ptr) };
    if let Some(a) = &mut raw_aux {
        zeroize(&mut a.bytes);
    }

    if rc != ffi::SCHNORR448_OK {
        return Err(Error::from_proto_status(rc, false));
    }
    Ok(Signature(out_sig))
}

/// Produces a 112-byte hedged deterministic Schnorr [`Signature`] over a 32-byte
/// pre-hashed `digest` under `sk`.
///
/// Passing `aux_rand = None` yields the same deterministic signature as
/// `Some(&[0u8; 32])`.
pub fn sign(sk: &SecretKey, digest: &Digest, aux_rand: Option<&AuxRand>) -> Result<Signature> {
    sign_seckey_raw(sk.as_ffi(), digest, aux_rand)
}

/// Strictly verifies a 112-byte `(R || s)` Schnorr [`Signature`] over a 32-byte
/// `digest` against [`PublicKey`] `pk`.
pub fn verify(pk: &PublicKey, digest: &Digest, sig: &Signature) -> Result<()> {
    let raw_digest = ffi::schnorr448_digest_t { bytes: *digest };
    // SAFETY: `pk.as_ffi()`, `raw_digest`, and `sig.0` are valid structs.
    let rc = unsafe { ffi::schnorr448_verify(pk.as_ffi(), &raw_digest, &sig.0) };
    if rc != ffi::SCHNORR448_OK {
        return Err(Error::from_proto_status(rc, true));
    }
    Ok(())
}

/// Verifies raw unparsed public key (`56` B) and signature (`112` B) byte arrays
/// over a 32-byte `digest` in a single C ABI call.
///
/// Returns [`Error::InvalidPublicKey`] if `pk` is non-canonical or identity,
/// [`Error::InvalidSignature`] if `R` is non-canonical or `s >= l`, or
/// [`Error::VerificationFailed`] if `s * G != R + e * P`.
pub fn verify_raw(
    pk: &[u8; PublicKey::LEN],
    digest: &Digest,
    sig: &[u8; SIGNATURE_LEN],
) -> Result<()> {
    let raw_pk = ffi::decaf448_pubkey_t { bytes: *pk };
    let raw_digest = ffi::schnorr448_digest_t { bytes: *digest };
    let raw_sig = ffi::schnorr448_sig_t { bytes: *sig };
    // SAFETY: `raw_pk`, `raw_digest`, and `raw_sig` are valid stack structs.
    let rc = unsafe { ffi::schnorr448_verify(&raw_pk, &raw_digest, &raw_sig) };
    if rc != ffi::SCHNORR448_OK {
        return Err(Error::from_proto_status(rc, true));
    }
    Ok(())
}
