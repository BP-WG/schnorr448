"""Constant-time byte comparison, secure zeroization, and C struct staging helpers."""

from __future__ import annotations

import ctypes
from typing import Any, Callable, Union

from decaf448 import (
    Decaf448Error,
    PublicKey,
    SecretKey,
    Tweak,
    ct_eq as _decaf_ct_eq,
    ct_is_zero as _decaf_ct_is_zero,
    zeroize as _decaf_zeroize,
)

from . import _ffi as ffi
from .error import InvalidHexError, InvalidLengthError

BytesLike = Union[bytes, bytearray, memoryview]
ZeroizableBuffer = Union[bytearray, memoryview, ctypes.Structure, "ctypes.Array[Any]"]


def zeroize(buf: ZeroizableBuffer) -> None:
    """Securely overwrite ``buf`` with zeros in place."""
    if isinstance(buf, (ctypes.Structure, ctypes.Array)):
        size = ctypes.sizeof(buf)
        if size > 0:
            raw = (ctypes.c_uint8 * size).from_buffer(buf)
            _decaf_zeroize(memoryview(raw))
        return
    _decaf_zeroize(buf)


def ct_eq(
    a: Union[BytesLike, "ctypes.Array[Any]"],
    b: Union[BytesLike, "ctypes.Array[Any]"],
) -> bool:
    """Compare two byte buffers in constant time via ``decaf448.ct_eq``."""
    mv_a = memoryview(a).cast("B")
    mv_b = memoryview(b).cast("B")
    return _decaf_ct_eq(mv_a.tobytes(), mv_b.tobytes())


def ct_is_zero(data: Union[BytesLike, "ctypes.Array[Any]"]) -> bool:
    """Check whether all bytes in ``data`` equal zero in constant time."""
    return _decaf_ct_is_zero(memoryview(data).cast("B").tobytes())


def is_valid_decaf(validate_fn: Callable[[Any], None], data: BytesLike) -> bool:
    """Return True if ``validate_fn(data)`` succeeds without raising ``Decaf448Error``."""
    raw = data if isinstance(data, bytes) else memoryview(data).cast("B").tobytes()
    try:
        validate_fn(raw)
        return True
    except Decaf448Error:
        return False


def stage_seckey(sk: SecretKey) -> ffi.decaf448_seckey_t:
    """Copy a ``decaf448.SecretKey`` into a ``decaf448_seckey_t`` C struct (caller must ``zeroize``)."""
    return ffi.decaf448_seckey_t.from_buffer_copy(bytes(sk))


def stage_pubkey(pk: PublicKey) -> ffi.decaf448_pubkey_t:
    """Copy a ``decaf448.PublicKey`` into a ``decaf448_pubkey_t`` C struct."""
    return ffi.decaf448_pubkey_t.from_buffer_copy(bytes(pk))


def stage_tweak(tw: Tweak) -> ffi.decaf448_tweak_t:
    """Copy a ``decaf448.Tweak`` into a ``decaf448_tweak_t`` C struct (caller must ``zeroize``)."""
    return ffi.decaf448_tweak_t.from_buffer_copy(bytes(tw))


def require_bytes_like(
    data: BytesLike, expected_len: int | None = None
) -> memoryview:
    """Validate a bytes-like input and optional exact byte length."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError(f"expected bytes-like object, got {type(data).__name__}")
    mv = memoryview(data).cast("B")
    if expected_len is not None and mv.nbytes != expected_len:
        raise InvalidLengthError(expected=expected_len, actual=mv.nbytes)
    return mv


def _decode_nibble(ch: int) -> int:
    if 0x30 <= ch <= 0x39:
        return ch - 0x30
    if 0x61 <= ch <= 0x66:
        return ch - 0x61 + 10
    if 0x41 <= ch <= 0x46:
        return ch - 0x41 + 10
    return -1


def decode_hex(s: str, expected_len: int, *, wipe_on_err: bool = False) -> bytearray:
    """Decode an exact-length hexadecimal string into a mutable ``bytearray``."""
    if not isinstance(s, str) or not s.isascii() or len(s) != expected_len * 2:
        raise InvalidHexError()
    raw = s.encode("ascii")
    out = bytearray(expected_len)
    for i in range(expected_len):
        hi = _decode_nibble(raw[2 * i])
        lo = _decode_nibble(raw[2 * i + 1])
        if hi < 0 or lo < 0:
            if wipe_on_err:
                zeroize(out)
            raise InvalidHexError()
        out[i] = (hi << 4) | lo
    return out


def fmt_hex_lower(buf: Union[BytesLike, "ctypes.Array[Any]"]) -> str:
    """Format a byte buffer as lowercase hexadecimal."""
    return memoryview(buf).cast("B").tobytes().hex()


def fmt_hex_upper(buf: Union[BytesLike, "ctypes.Array[Any]"]) -> str:
    """Format a byte buffer as uppercase hexadecimal."""
    return memoryview(buf).cast("B").tobytes().hex().upper()


__all__ = [
    "BytesLike",
    "ZeroizableBuffer",
    "ct_eq",
    "ct_is_zero",
    "decode_hex",
    "fmt_hex_lower",
    "fmt_hex_upper",
    "is_valid_decaf",
    "require_bytes_like",
    "stage_pubkey",
    "stage_seckey",
    "stage_tweak",
    "zeroize",
]
