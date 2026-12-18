"""Internal ``ctypes`` FFI bindings for ``include/schnorr448.h``.

This module mirrors ``include/schnorr448.h`` verbatim with C-shaped names,
``ctypes.Structure`` byte-wrapper structs, status code constants, and typed
``argtypes`` / ``restype`` bindings for all 18 ``libschnorr448`` functions.
"""

from __future__ import annotations

import ctypes

from ._build import load_shared_library, resolve_shared_library

# ============================================================================
# Encoded Byte Lengths & Protocol Constants (`decaf448.h` + `schnorr448.h`)
# ============================================================================

DECAF448_SCALAR_LEN: int = 56
DECAF448_WIDE_SCALAR_LEN: int = 112
DECAF448_ELEMENT_LEN: int = 56
DECAF448_PUBKEY_LEN: int = 56

SCHNORR448_SIG_LEN: int = 112
SCHNORR448_DIGEST_LEN: int = 32
SCHNORR448_AUX_RAND_LEN: int = 32
SCHNORR448_CHAINCODE_LEN: int = 32
SCHNORR448_HARDENED_BIT: int = 0x8000_0000

SCHNORR448_MUSIG2_SESSION_RAND_LEN: int = 32
SCHNORR448_MUSIG2_SECNONCE_LEN: int = 168
SCHNORR448_MUSIG2_PUBNONCE_LEN: int = 112
SCHNORR448_MUSIG2_AGGNONCE_LEN: int = 112
SCHNORR448_MUSIG2_PSIG_LEN: int = 56
SCHNORR448_MUSIG2_KEYAGG_CTX_LEN: int = 200
SCHNORR448_MUSIG2_SESSION_LEN: int = 368

# ============================================================================
# Status & Error Codes (`decaf448_status_t` + `schnorr448_status_t`)
# ============================================================================

decaf448_status_t = ctypes.c_int
schnorr448_status_t = ctypes.c_int

DECAF448_OK: int = 0
DECAF448_ERR_NULL_PTR: int = -1
DECAF448_ERR_INVALID_SCALAR: int = -2
DECAF448_ERR_INVALID_ELEMENT: int = -3
DECAF448_ERR_INVALID_KEY: int = -4
DECAF448_ERR_INVALID_TWEAK: int = -5
DECAF448_ERR_NOT_EQUAL: int = -6

SCHNORR448_OK: int = DECAF448_OK
SCHNORR448_ERR_NULL_PTR: int = DECAF448_ERR_NULL_PTR
SCHNORR448_ERR_INVALID_KEY: int = DECAF448_ERR_INVALID_KEY
SCHNORR448_ERR_INVALID_TWEAK: int = DECAF448_ERR_INVALID_TWEAK
SCHNORR448_ERR_INVALID_SIG: int = -100
SCHNORR448_ERR_VERIFY_FAILED: int = -101
SCHNORR448_ERR_INVALID_SEED: int = -102
SCHNORR448_ERR_HARDENED_PUB: int = -103
SCHNORR448_ERR_DERIVATION: int = -104
SCHNORR448_ERR_INVALID_SIGNER_COUNT: int = -105
SCHNORR448_ERR_INVALID_NONCE: int = -106
SCHNORR448_ERR_INVALID_CONTEXT: int = -107
SCHNORR448_ERR_INVALID_PARTIAL_SIG: int = -108
SCHNORR448_ERR_INVALID_EXTRA_IN: int = -109

# ============================================================================
# C ABI Fixed-Length Byte Wrappers (`ctypes.Structure`)
# ============================================================================


class decaf448_scalar_t(ctypes.Structure):
    _fields_ = [("bytes", ctypes.c_uint8 * DECAF448_SCALAR_LEN)]


class decaf448_wide_scalar_t(ctypes.Structure):
    _fields_ = [("bytes", ctypes.c_uint8 * DECAF448_WIDE_SCALAR_LEN)]


class decaf448_element_t(ctypes.Structure):
    _fields_ = [("bytes", ctypes.c_uint8 * DECAF448_ELEMENT_LEN)]


class decaf448_seckey_t(ctypes.Structure):
    _fields_ = [("bytes", ctypes.c_uint8 * DECAF448_SCALAR_LEN)]


class decaf448_pubkey_t(ctypes.Structure):
    _fields_ = [("bytes", ctypes.c_uint8 * DECAF448_PUBKEY_LEN)]


class decaf448_tweak_t(ctypes.Structure):
    _fields_ = [("bytes", ctypes.c_uint8 * DECAF448_SCALAR_LEN)]


class schnorr448_sig_t(ctypes.Structure):
    _fields_ = [("bytes", ctypes.c_uint8 * SCHNORR448_SIG_LEN)]


class schnorr448_digest_t(ctypes.Structure):
    _fields_ = [("bytes", ctypes.c_uint8 * SCHNORR448_DIGEST_LEN)]


class schnorr448_aux_rand_t(ctypes.Structure):
    _fields_ = [("bytes", ctypes.c_uint8 * SCHNORR448_AUX_RAND_LEN)]


class schnorr448_chaincode_t(ctypes.Structure):
    _fields_ = [("bytes", ctypes.c_uint8 * SCHNORR448_CHAINCODE_LEN)]


class schnorr448_xprv_t(ctypes.Structure):
    _fields_ = [
        ("seckey", decaf448_seckey_t),
        ("chain_code", schnorr448_chaincode_t),
    ]


class schnorr448_xpub_t(ctypes.Structure):
    _fields_ = [
        ("pubkey", decaf448_pubkey_t),
        ("chain_code", schnorr448_chaincode_t),
    ]


class schnorr448_musig2_session_rand_t(ctypes.Structure):
    _fields_ = [("bytes", ctypes.c_uint8 * SCHNORR448_MUSIG2_SESSION_RAND_LEN)]


class schnorr448_musig2_secnonce_t(ctypes.Structure):
    _fields_ = [
        ("k1", decaf448_scalar_t),
        ("k2", decaf448_scalar_t),
        ("pk", decaf448_pubkey_t),
    ]


class schnorr448_musig2_pubnonce_t(ctypes.Structure):
    _fields_ = [("bytes", ctypes.c_uint8 * SCHNORR448_MUSIG2_PUBNONCE_LEN)]


class schnorr448_musig2_aggnonce_t(ctypes.Structure):
    _fields_ = [("bytes", ctypes.c_uint8 * SCHNORR448_MUSIG2_AGGNONCE_LEN)]


class schnorr448_musig2_psig_t(ctypes.Structure):
    _fields_ = [("bytes", ctypes.c_uint8 * SCHNORR448_MUSIG2_PSIG_LEN)]


class schnorr448_musig2_keyagg_ctx_t(ctypes.Structure):
    _fields_ = [
        ("agg_pubkey", decaf448_pubkey_t),
        ("tweak_acc", decaf448_tweak_t),
        ("keyagg_list_hash", ctypes.c_uint8 * 32),
        ("second_key", decaf448_pubkey_t),
    ]


class schnorr448_musig2_session_t(ctypes.Structure):
    _fields_ = [
        ("keyagg_ctx", schnorr448_musig2_keyagg_ctx_t),
        ("nonce_coeff", decaf448_scalar_t),
        ("final_nonce", decaf448_pubkey_t),
        ("challenge", decaf448_scalar_t),
    ]


assert ctypes.sizeof(schnorr448_xprv_t) == 88
assert ctypes.sizeof(schnorr448_xpub_t) == 88
assert ctypes.sizeof(schnorr448_musig2_secnonce_t) == 168
assert ctypes.sizeof(schnorr448_musig2_keyagg_ctx_t) == 200
assert ctypes.sizeof(schnorr448_musig2_session_t) == 368

# ============================================================================
# Native `libschnorr448` Bindings (18 Exported Functions)
# ============================================================================

_proto_lib = load_shared_library()

_PTR_SECKEY = ctypes.POINTER(decaf448_seckey_t)
_PTR_PUBKEY = ctypes.POINTER(decaf448_pubkey_t)
_PTR_TWEAK = ctypes.POINTER(decaf448_tweak_t)
_PTR_SIG = ctypes.POINTER(schnorr448_sig_t)
_PTR_DIGEST = ctypes.POINTER(schnorr448_digest_t)
_PTR_AUX_RAND = ctypes.POINTER(schnorr448_aux_rand_t)
_PTR_XPRV = ctypes.POINTER(schnorr448_xprv_t)
_PTR_XPUB = ctypes.POINTER(schnorr448_xpub_t)
_PTR_SESSION_RAND = ctypes.POINTER(schnorr448_musig2_session_rand_t)
_PTR_SECNONCE = ctypes.POINTER(schnorr448_musig2_secnonce_t)
_PTR_PUBNONCE = ctypes.POINTER(schnorr448_musig2_pubnonce_t)
_PTR_AGGNONCE = ctypes.POINTER(schnorr448_musig2_aggnonce_t)
_PTR_PSIG = ctypes.POINTER(schnorr448_musig2_psig_t)
_PTR_KEYAGG_CTX = ctypes.POINTER(schnorr448_musig2_keyagg_ctx_t)
_PTR_SESSION = ctypes.POINTER(schnorr448_musig2_session_t)
_PTR_U8 = ctypes.POINTER(ctypes.c_uint8)


def _bind(name: str, argtypes: list[object]) -> ctypes._NamedFuncPointer:  # type: ignore[name-defined]
    fn = getattr(_proto_lib, name)
    fn.argtypes = argtypes
    fn.restype = schnorr448_status_t
    return fn


schnorr448_sign = _bind("schnorr448_sign", [_PTR_SIG, _PTR_SECKEY, _PTR_DIGEST, _PTR_AUX_RAND])
schnorr448_verify = _bind("schnorr448_verify", [_PTR_PUBKEY, _PTR_DIGEST, _PTR_SIG])

schnorr448_bip32_master_from_seed = _bind(
    "schnorr448_bip32_master_from_seed", [_PTR_XPRV, _PTR_U8, ctypes.c_size_t]
)
schnorr448_bip32_xpub_from_xprv = _bind("schnorr448_bip32_xpub_from_xprv", [_PTR_XPUB, _PTR_XPRV])
schnorr448_bip32_derive_xprv = _bind(
    "schnorr448_bip32_derive_xprv", [_PTR_XPRV, _PTR_XPRV, ctypes.c_uint32]
)
schnorr448_bip32_derive_xpub = _bind(
    "schnorr448_bip32_derive_xpub", [_PTR_XPUB, _PTR_XPUB, ctypes.c_uint32]
)
schnorr448_bip32_derive_xpub_tweak = _bind(
    "schnorr448_bip32_derive_xpub_tweak", [_PTR_XPUB, _PTR_TWEAK, _PTR_XPUB, ctypes.c_uint32]
)

schnorr448_musig2_key_sort = _bind(
    "schnorr448_musig2_key_sort", [_PTR_PUBKEY, ctypes.c_size_t]
)
schnorr448_musig2_key_agg = _bind(
    "schnorr448_musig2_key_agg", [_PTR_KEYAGG_CTX, _PTR_PUBKEY, ctypes.c_size_t]
)
schnorr448_musig2_apply_tweak = _bind(
    "schnorr448_musig2_apply_tweak", [_PTR_KEYAGG_CTX, _PTR_KEYAGG_CTX, _PTR_TWEAK]
)
schnorr448_musig2_nonce_gen = _bind(
    "schnorr448_musig2_nonce_gen",
    [
        _PTR_SECNONCE,
        _PTR_PUBNONCE,
        _PTR_SESSION_RAND,
        _PTR_SECKEY,
        _PTR_PUBKEY,
        _PTR_PUBKEY,
        _PTR_DIGEST,
        _PTR_U8,
        ctypes.c_size_t,
    ],
)
schnorr448_musig2_counter_nonce_gen = _bind(
    "schnorr448_musig2_counter_nonce_gen",
    [
        _PTR_SECNONCE,
        _PTR_PUBNONCE,
        ctypes.c_uint64,
        _PTR_SECKEY,
        _PTR_PUBKEY,
        _PTR_PUBKEY,
        _PTR_DIGEST,
        _PTR_U8,
        ctypes.c_size_t,
    ],
)
schnorr448_musig2_nonce_agg = _bind(
    "schnorr448_musig2_nonce_agg", [_PTR_AGGNONCE, _PTR_PUBNONCE, ctypes.c_size_t]
)
schnorr448_musig2_session_init = _bind(
    "schnorr448_musig2_session_init", [_PTR_SESSION, _PTR_KEYAGG_CTX, _PTR_AGGNONCE, _PTR_DIGEST]
)
schnorr448_musig2_partial_sign = _bind(
    "schnorr448_musig2_partial_sign", [_PTR_PSIG, _PTR_SECNONCE, _PTR_SECKEY, _PTR_SESSION]
)
schnorr448_musig2_partial_verify = _bind(
    "schnorr448_musig2_partial_verify", [_PTR_PSIG, _PTR_PUBNONCE, _PTR_PUBKEY, _PTR_SESSION]
)
schnorr448_musig2_partial_sig_agg = _bind(
    "schnorr448_musig2_partial_sig_agg", [_PTR_SIG, _PTR_PSIG, ctypes.c_size_t, _PTR_SESSION]
)
schnorr448_musig2_deterministic_sign = _bind(
    "schnorr448_musig2_deterministic_sign",
    [
        _PTR_PUBNONCE,
        _PTR_PSIG,
        _PTR_SECKEY,
        _PTR_AGGNONCE,
        _PTR_PUBKEY,
        ctypes.c_size_t,
        _PTR_TWEAK,
        ctypes.c_size_t,
        _PTR_DIGEST,
        _PTR_AUX_RAND,
    ],
)
