package org.lnpbp.schnorr448

import io.cyphernet.decaf448.Decaf448Exception as CoreDecaf448Exception
import io.cyphernet.decaf448.ELEMENT_LEN as CORE_ELEMENT_LEN
import io.cyphernet.decaf448.Element as CoreElement
import io.cyphernet.decaf448.KeyPair as CoreKeyPair
import io.cyphernet.decaf448.PUBLIC_KEY_LEN as CORE_PUBLIC_KEY_LEN
import io.cyphernet.decaf448.PublicKey as CorePublicKey
import io.cyphernet.decaf448.SCALAR_LEN as CORE_SCALAR_LEN
import io.cyphernet.decaf448.SECRET_KEY_LEN as CORE_SECRET_KEY_LEN
import io.cyphernet.decaf448.Scalar as CoreScalar
import io.cyphernet.decaf448.SecretKey as CoreSecretKey
import io.cyphernet.decaf448.TWEAK_LEN as CORE_TWEAK_LEN
import io.cyphernet.decaf448.Tweak as CoreTweak
import io.cyphernet.decaf448.WIDE_SCALAR_LEN as CORE_WIDE_SCALAR_LEN
import io.cyphernet.decaf448.compareUnsignedLex as coreCompareUnsignedLex
import io.cyphernet.decaf448.ctEq as coreCtEq
import io.cyphernet.decaf448.ctIsZero as coreCtIsZero
import io.cyphernet.decaf448.decodeHex as coreDecodeHex
import io.cyphernet.decaf448.encodeHexLower as coreEncodeHexLower
import io.cyphernet.decaf448.encodeHexUpper as coreEncodeHexUpper
import io.cyphernet.decaf448.orderPublicKeys as coreOrderPublicKeys
import io.cyphernet.decaf448.sortPublicKeys as coreSortPublicKeys
import io.cyphernet.decaf448.zeroize as coreZeroize
import java.lang.foreign.Arena
import java.lang.foreign.MemoryLayout
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout.JAVA_BYTE

// ============================================================================
// Re-exported `io.cyphernet.decaf448` Core Types, Constants, and Helpers
// ============================================================================

typealias Scalar = CoreScalar
typealias Element = CoreElement
typealias SecretKey = CoreSecretKey
typealias PublicKey = CorePublicKey
typealias Tweak = CoreTweak
typealias KeyPair = CoreKeyPair
typealias Keypair = CoreKeyPair

const val SCALAR_LEN: Int = CORE_SCALAR_LEN
const val WIDE_SCALAR_LEN: Int = CORE_WIDE_SCALAR_LEN
const val ELEMENT_LEN: Int = CORE_ELEMENT_LEN
const val SECRET_KEY_LEN: Int = CORE_SECRET_KEY_LEN
const val PUBLIC_KEY_LEN: Int = CORE_PUBLIC_KEY_LEN
const val TWEAK_LEN: Int = CORE_TWEAK_LEN

/** Securely overwrites [buf] with zeros using C `decaf448_zeroize`. */
fun zeroize(buf: ByteArray) = coreZeroize(buf)

/** Securely overwrites [segment] with zeros using C `decaf448_zeroize`. */
fun zeroize(segment: MemorySegment) = coreZeroize(segment)

/** Compares two byte arrays in constant time when their lengths match. */
fun ctEq(a: ByteArray, b: ByteArray): Boolean = coreCtEq(a, b)

/** Checks whether all bytes in [bytes] equal zero in constant time. */
fun ctIsZero(bytes: ByteArray): Boolean = coreCtIsZero(bytes)

/** Orders two [PublicKey] values in ascending unsigned lexicographical byte order. */
fun orderPublicKeys(a: PublicKey, b: PublicKey): Pair<PublicKey, PublicKey> = coreOrderPublicKeys(a, b)

/** Returns a new list of [pubkeys] sorted in ascending unsigned lexicographical byte order. */
fun sortPublicKeys(pubkeys: List<PublicKey>): List<PublicKey> = coreSortPublicKeys(pubkeys)

/** Compatibility alias matching `Signature.toHexUpper()` / `ExtendedPublicKey.toHexUpper()`. */
fun PublicKey.toHexUpper(): String = toUpperHex()

internal fun encodeHexLower(bytes: ByteArray): String = coreEncodeHexLower(bytes)

internal fun encodeHexUpper(bytes: ByteArray): String = coreEncodeHexUpper(bytes)

internal fun compareUnsignedLex(a: ByteArray, b: ByteArray): Int = coreCompareUnsignedLex(a, b)

internal fun decodeSchnorrHex(s: String, expectedBytes: Int, wipeOnErr: Boolean): ByteArray {
    return try {
        coreDecodeHex(s, expectedBytes, wipeOnError = wipeOnErr)
    } catch (_: CoreDecaf448Exception.InvalidHex) {
        throw Schnorr448Exception.InvalidHex()
    }
}

internal fun requireExactLength(bytes: ByteArray, expected: Int) {
    if (bytes.size != expected) {
        throw Schnorr448Exception.InvalidLength(expected, bytes.size)
    }
}

internal inline fun isValidDecaf(block: () -> Unit): Boolean =
    try {
        block()
        true
    } catch (_: CoreDecaf448Exception) {
        false
    }

internal fun Arena.stageBytes(layout: MemoryLayout, src: ByteArray, offset: Int = 0): MemorySegment {
    val seg = allocate(layout)
    MemorySegment.copy(src, offset, seg, JAVA_BYTE, 0L, layout.byteSize().toInt())
    return seg
}

internal fun MemorySegment.readBytes(len: Int, offset: Long = 0L): ByteArray {
    val out = ByteArray(len)
    MemorySegment.copy(this, JAVA_BYTE, offset, out, 0, len)
    return out
}
