//! Error and result types for the `schnorr448` crate.

use core::{ffi::c_int, fmt};

use schnorr448_ffi as ffi;

/// Result alias used throughout the `schnorr448` crate.
pub type Result<T> = core::result::Result<T, Error>;

/// Errors returned by Decaf448 key, Schnorr signature, and BIP-32 derivation operations.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Error {
    /// Secret key is zero or not a canonical scalar (`>= l`).
    InvalidSecretKey,
    /// Public key is not a canonical RFC 9496 Decaf448 encoding or equals the identity element.
    InvalidPublicKey,
    /// Signature has a non-canonical `R` encoding or scalar `s >= l`.
    InvalidSignature,
    /// Schnorr verification equation `s * G == R + e * P` did not hold.
    VerificationFailed,
    /// BIP-32 master seed is shorter than [`crate::MIN_SEED_LEN`] (16 bytes).
    InvalidSeed,
    /// Hardened child index (`>= 0x8000_0000`) is not supported for public derivation.
    HardenedPublicDerivation,
    /// Derived master key, child key, tweaked key, or Schnorr nonce cancelled to zero/identity.
    DerivationFailed,
    /// Additive tweak is not a canonical scalar (`>= l`).
    InvalidTweak,
    /// Scalar is not canonical (`>= l`).
    InvalidScalar,
    /// Group element is not a valid canonical RFC 9496 Section 5.3.1 Decaf448 encoding.
    InvalidElement,
    /// Input byte slice length did not match the expected fixed size.
    InvalidLength {
        /// Expected byte length.
        expected: usize,
        /// Actual byte length provided.
        actual: usize,
    },
    /// Hexadecimal string has invalid length or contains non-hexadecimal characters.
    InvalidHex,
    /// BIP-32 child index or derivation path string is malformed or out of range (`>= 2^31`).
    InvalidChildIndex,
}

impl Error {
    pub(crate) fn from_proto_status(rc: c_int, key_is_public: bool) -> Self {
        match rc {
            ffi::DECAF448_ERR_INVALID_KEY => {
                if key_is_public {
                    Self::InvalidPublicKey
                } else {
                    Self::InvalidSecretKey
                }
            }
            ffi::DECAF448_ERR_INVALID_SIG => Self::InvalidSignature,
            ffi::DECAF448_ERR_VERIFY_FAILED => Self::VerificationFailed,
            ffi::DECAF448_ERR_INVALID_SEED => Self::InvalidSeed,
            ffi::DECAF448_ERR_HARDENED_PUB => Self::HardenedPublicDerivation,
            ffi::DECAF448_ERR_DERIVATION => Self::DerivationFailed,
            ffi::DECAF448_ERR_INVALID_TWEAK => Self::InvalidTweak,
            ffi::DECAF448_ERR_INVALID_SCALAR => Self::InvalidScalar,
            ffi::DECAF448_ERR_INVALID_ELEMENT => Self::InvalidElement,
            other => unreachable!("unexpected C ABI status code: {other}"),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSecretKey => {
                f.write_str("invalid Decaf448 secret key (zero or non-canonical >= l)")
            }
            Self::InvalidPublicKey => {
                f.write_str("invalid Decaf448 public key (non-canonical or identity element)")
            }
            Self::InvalidSignature => {
                f.write_str("invalid Schnorr signature encoding (non-canonical R or s >= l)")
            }
            Self::VerificationFailed => f.write_str("Schnorr signature verification failed"),
            Self::InvalidSeed => f.write_str("BIP-32 seed must be at least 16 bytes"),
            Self::HardenedPublicDerivation => {
                f.write_str("cannot derive hardened child index from extended public key")
            }
            Self::DerivationFailed => {
                f.write_str("derived key or nonce cancelled to zero/identity")
            }
            Self::InvalidTweak => f.write_str("invalid Decaf448 tweak scalar (non-canonical >= l)"),
            Self::InvalidScalar => f.write_str("invalid Decaf448 scalar (non-canonical >= l)"),
            Self::InvalidElement => f.write_str("invalid RFC 9496 Decaf448 element encoding"),
            Self::InvalidLength { expected, actual } => {
                write!(f, "expected {expected} bytes, got {actual}")
            }
            Self::InvalidHex => f.write_str("invalid hexadecimal string"),
            Self::InvalidChildIndex => f.write_str("invalid BIP-32 child index or derivation path"),
        }
    }
}

impl core::error::Error for Error {}
