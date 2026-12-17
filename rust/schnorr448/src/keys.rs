//! Decaf448 [`Keypair`] and re-exported key primitives from [`::decaf448`].

use core::fmt;

pub use ::decaf448::{PublicKey, SecretKey, Tweak};

use crate::{
    AuxRand, Digest, Result, Signature,
    schnorr::{self, SchnorrSigner, SchnorrVerifier},
};

/// Canonical encoded Decaf448 secret key length in bytes (`56`).
pub const SECRET_KEY_LEN: usize = SecretKey::LEN;

/// Canonical encoded Decaf448 public key length in bytes (`56`).
pub const PUBLIC_KEY_LEN: usize = PublicKey::LEN;

/// Canonical encoded Decaf448 additive tweak length in bytes (`56`).
pub const TWEAK_LEN: usize = Tweak::LEN;

/// Paired Decaf448 [`SecretKey`] and precomputed [`PublicKey`].
#[derive(Clone, PartialEq, Eq)]
pub struct Keypair {
    secret: SecretKey,
    public: PublicKey,
}

impl Keypair {
    /// Constructs a keypair from a validated [`SecretKey`].
    #[must_use]
    pub fn from_secret_key(secret: SecretKey) -> Self {
        let public = secret.public_key();
        Self { secret, public }
    }

    /// Validates 56 secret key bytes and derives the paired [`PublicKey`].
    pub fn from_bytes(bytes: [u8; SECRET_KEY_LEN]) -> Result<Self> {
        Ok(Self::from_secret_key(SecretKey::from_bytes(bytes)?))
    }

    /// Validates a 56-byte secret key slice and derives the paired [`PublicKey`].
    pub fn from_slice(slice: &[u8]) -> Result<Self> {
        Ok(Self::from_secret_key(SecretKey::from_slice(slice)?))
    }

    /// Reduces 112 uniform bytes modulo `l` into a [`SecretKey`] and derives its [`PublicKey`].
    pub fn from_bytes_wide(wide: &[u8; SecretKey::WIDE_LEN]) -> Result<Self> {
        Ok(Self::from_secret_key(SecretKey::from_bytes_wide(wide)?))
    }

    /// Borrows the secret key.
    #[must_use]
    pub const fn secret_key(&self) -> &SecretKey {
        &self.secret
    }

    /// Borrows the public key.
    #[must_use]
    pub const fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// Additively tweaks the keypair by `tweak`.
    pub fn tweak_add(&self, tweak: &Tweak) -> Result<Self> {
        Ok(Self::from_secret_key(self.secret.tweak_add(tweak)?))
    }

    /// Signs a 32-byte `digest` with optional 32-byte auxiliary randomness `aux_rand`.
    pub fn sign(&self, digest: &Digest, aux_rand: Option<&AuxRand>) -> Result<Signature> {
        schnorr::sign(&self.secret, digest, aux_rand)
    }

    /// Signs a 32-byte `digest` deterministically (`aux_rand = None`).
    pub fn sign_deterministic(&self, digest: &Digest) -> Result<Signature> {
        schnorr::sign(&self.secret, digest, None)
    }

    /// Signs a 32-byte `digest` hedged with `aux_rand`.
    pub fn sign_hedged(&self, digest: &Digest, aux_rand: &AuxRand) -> Result<Signature> {
        schnorr::sign(&self.secret, digest, Some(aux_rand))
    }

    /// Verifies a Schnorr `signature` over `digest` against this keypair's public key.
    pub fn verify(&self, digest: &Digest, signature: &Signature) -> Result<()> {
        schnorr::verify(&self.public, digest, signature)
    }
}

impl SchnorrSigner for Keypair {
    #[inline]
    fn sign(&self, digest: &Digest, aux_rand: Option<&AuxRand>) -> Result<Signature> {
        Keypair::sign(self, digest, aux_rand)
    }
}

impl SchnorrVerifier for Keypair {
    #[inline]
    fn verify(&self, digest: &Digest, signature: &Signature) -> Result<()> {
        Keypair::verify(self, digest, signature)
    }
}

impl fmt::Debug for Keypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keypair")
            .field("secret", &self.secret)
            .field("public", &self.public)
            .finish()
    }
}

impl From<SecretKey> for Keypair {
    fn from(secret: SecretKey) -> Self {
        Self::from_secret_key(secret)
    }
}

impl From<&SecretKey> for Keypair {
    fn from(secret: &SecretKey) -> Self {
        Self::from_secret_key(secret.clone())
    }
}
