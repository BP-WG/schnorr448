"""Exception hierarchy and C status mapping for ``schnorr448``, extending ``decaf448.Decaf448Error``."""

from __future__ import annotations

from enum import Enum

from decaf448 import (
    Decaf448Error,
    InvalidElementError,
    InvalidPublicKeyError,
    InvalidScalarError,
    InvalidSecretKeyError,
    InvalidTweakError,
)

from . import _ffi as ffi


class ErrorCode(str, Enum):
    """Canonical error codes corresponding to ``rust/schnorr448/src/error.rs``."""

    INVALID_SECRET_KEY = "invalid_secret_key"
    INVALID_PUBLIC_KEY = "invalid_public_key"
    INVALID_SIGNATURE = "invalid_signature"
    VERIFICATION_FAILED = "verification_failed"
    INVALID_SEED = "invalid_seed"
    HARDENED_PUBLIC_DERIVATION = "hardened_public_derivation"
    DERIVATION_FAILED = "derivation_failed"
    INVALID_SIGNER_COUNT = "invalid_signer_count"
    INVALID_NONCE = "invalid_nonce"
    INVALID_CONTEXT = "invalid_context"
    INVALID_PARTIAL_SIG = "invalid_partial_sig"
    INVALID_EXTRA_INPUT = "invalid_extra_input"
    INVALID_TWEAK = "invalid_tweak"
    INVALID_SCALAR = "invalid_scalar"
    INVALID_ELEMENT = "invalid_element"
    INVALID_LENGTH = "invalid_length"
    INVALID_HEX = "invalid_hex"
    INVALID_CHILD_INDEX = "invalid_child_index"


class Schnorr448Error(Decaf448Error):
    """Base exception for Schnorr, BIP-32, and MuSig2* operations (extends ``Decaf448Error``)."""

    code: ErrorCode
    default_message: str = "schnorr448 operation failed"

    def __init__(self, message: str | None = None) -> None:
        super().__init__(message if message is not None else self.default_message)


class _ProtoInvalidSecretKeyError(Schnorr448Error, InvalidSecretKeyError):
    code = ErrorCode.INVALID_SECRET_KEY
    default_message = "invalid Decaf448 secret key (zero or non-canonical >= l)"


class _ProtoInvalidPublicKeyError(Schnorr448Error, InvalidPublicKeyError):
    code = ErrorCode.INVALID_PUBLIC_KEY
    default_message = "invalid Decaf448 public key (non-canonical or identity element)"


class _ProtoInvalidTweakError(Schnorr448Error, InvalidTweakError):
    code = ErrorCode.INVALID_TWEAK
    default_message = "invalid Decaf448 tweak scalar (non-canonical >= l)"


class _ProtoInvalidScalarError(Schnorr448Error, InvalidScalarError):
    code = ErrorCode.INVALID_SCALAR
    default_message = "invalid Decaf448 scalar (non-canonical >= l)"


class _ProtoInvalidElementError(Schnorr448Error, InvalidElementError):
    code = ErrorCode.INVALID_ELEMENT
    default_message = "invalid RFC 9496 Decaf448 element encoding"


class InvalidSignatureError(Schnorr448Error):
    """Signature has a non-canonical ``R`` encoding or scalar ``s >= l``."""

    code = ErrorCode.INVALID_SIGNATURE
    default_message = "invalid Schnorr signature encoding (non-canonical R or s >= l)"


class VerificationFailedError(Schnorr448Error):
    """Schnorr or MuSig2* partial signature verification equation did not hold."""

    code = ErrorCode.VERIFICATION_FAILED
    default_message = "Schnorr signature verification failed"


class InvalidSeedError(Schnorr448Error):
    """BIP-32 master seed is shorter than 16 bytes."""

    code = ErrorCode.INVALID_SEED
    default_message = "BIP-32 seed must be at least 16 bytes"


class HardenedPublicDerivationError(Schnorr448Error):
    """Hardened child index (``>= 0x8000_0000``) rejected for public derivation."""

    code = ErrorCode.HARDENED_PUBLIC_DERIVATION
    default_message = "cannot derive hardened child index from extended public key"


class DerivationFailedError(Schnorr448Error):
    """Derived key, aggregate key, tweaked key, or nonce cancelled to zero/identity."""

    code = ErrorCode.DERIVATION_FAILED
    default_message = "derived key, aggregate key, or nonce cancelled to zero/identity"


class InvalidSignerCountError(Schnorr448Error):
    """Signer, nonce, or partial-signature sequence is empty or exceeds ``u32::MAX``."""

    code = ErrorCode.INVALID_SIGNER_COUNT
    default_message = "invalid MuSig2* signer, nonce, or partial-signature count"


class InvalidNonceError(Schnorr448Error):
    """MuSig2* nonce is non-canonical, identity, zeroed/reused, or pk-mismatched."""

    code = ErrorCode.INVALID_NONCE
    default_message = (
        "invalid MuSig2* nonce (non-canonical, identity, zeroed, or mismatched)"
    )


class InvalidContextError(Schnorr448Error):
    """MuSig2* ``KeyAggContext`` or ``Session`` contains non-canonical or invalid fields."""

    code = ErrorCode.INVALID_CONTEXT
    default_message = "invalid MuSig2* key-aggregation context or signing session"


class InvalidPartialSigError(Schnorr448Error):
    """MuSig2* partial signature scalar is non-canonical (``>= l``)."""

    code = ErrorCode.INVALID_PARTIAL_SIG
    default_message = "invalid MuSig2* partial signature scalar (non-canonical >= l)"


class InvalidExtraInputError(Schnorr448Error):
    """MuSig2* ``extra_in`` length exceeds ``u32::MAX``."""

    code = ErrorCode.INVALID_EXTRA_INPUT
    default_message = "MuSig2* extra_in length exceeds u32::MAX"


class InvalidLengthError(Schnorr448Error):
    """Input byte buffer length did not match the expected fixed size."""

    code = ErrorCode.INVALID_LENGTH
    expected: int
    actual: int

    def __init__(self, expected: int, actual: int) -> None:
        self.expected = expected
        self.actual = actual
        super().__init__(f"expected {expected} bytes, got {actual}")


class InvalidHexError(Schnorr448Error):
    """Hexadecimal string has invalid length or contains non-hexadecimal characters."""

    code = ErrorCode.INVALID_HEX
    default_message = "invalid hexadecimal string"


class InvalidChildIndexError(Schnorr448Error):
    """BIP-32 child index or derivation path string is malformed or out of range."""

    code = ErrorCode.INVALID_CHILD_INDEX
    default_message = "invalid BIP-32 child index or derivation path"


def from_proto_status(rc: int, key_is_public: bool = False) -> Schnorr448Error:
    """Map a negative C ABI status code to its specific ``Schnorr448Error`` subclass."""
    if rc == ffi.SCHNORR448_ERR_INVALID_KEY:
        return _ProtoInvalidPublicKeyError() if key_is_public else _ProtoInvalidSecretKeyError()
    if rc == ffi.SCHNORR448_ERR_INVALID_SIG:
        return InvalidSignatureError()
    if rc == ffi.SCHNORR448_ERR_VERIFY_FAILED:
        return VerificationFailedError()
    if rc == ffi.SCHNORR448_ERR_INVALID_SEED:
        return InvalidSeedError()
    if rc == ffi.SCHNORR448_ERR_HARDENED_PUB:
        return HardenedPublicDerivationError()
    if rc == ffi.SCHNORR448_ERR_DERIVATION:
        return DerivationFailedError()
    if rc == ffi.SCHNORR448_ERR_INVALID_SIGNER_COUNT:
        return InvalidSignerCountError()
    if rc == ffi.SCHNORR448_ERR_INVALID_NONCE:
        return InvalidNonceError()
    if rc == ffi.SCHNORR448_ERR_INVALID_CONTEXT:
        return InvalidContextError()
    if rc == ffi.SCHNORR448_ERR_INVALID_PARTIAL_SIG:
        return InvalidPartialSigError()
    if rc == ffi.SCHNORR448_ERR_INVALID_EXTRA_IN:
        return InvalidExtraInputError()
    if rc == ffi.SCHNORR448_ERR_INVALID_TWEAK:
        return _ProtoInvalidTweakError()
    if rc == ffi.DECAF448_ERR_INVALID_SCALAR:
        return _ProtoInvalidScalarError()
    if rc == ffi.DECAF448_ERR_INVALID_ELEMENT:
        return _ProtoInvalidElementError()
    raise AssertionError(f"unexpected C ABI status code: {rc}")


__all__ = [
    "Decaf448Error",
    "DerivationFailedError",
    "ErrorCode",
    "HardenedPublicDerivationError",
    "InvalidChildIndexError",
    "InvalidContextError",
    "InvalidElementError",
    "InvalidExtraInputError",
    "InvalidHexError",
    "InvalidLengthError",
    "InvalidNonceError",
    "InvalidPartialSigError",
    "InvalidPublicKeyError",
    "InvalidScalarError",
    "InvalidSecretKeyError",
    "InvalidSeedError",
    "InvalidSignatureError",
    "InvalidSignerCountError",
    "InvalidTweakError",
    "Schnorr448Error",
    "VerificationFailedError",
    "from_proto_status",
]
