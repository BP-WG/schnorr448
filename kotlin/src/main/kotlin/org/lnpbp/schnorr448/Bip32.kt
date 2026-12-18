package org.lnpbp.schnorr448

import io.cyphernet.decaf448.Decaf448Exception
import io.cyphernet.decaf448.SecretSegment
import java.lang.foreign.Arena
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout.JAVA_BYTE
import java.util.Arrays

/** BIP-32 chain code length in bytes (`32`). */
const val CHAIN_CODE_LEN: Int = SCHNORR448_CHAINCODE_LEN

/** Serialized extended key (`xprv` / `xpub`) length in bytes (`88` = `56` + `32`). */
const val EXTENDED_KEY_LEN: Int = SECRET_KEY_LEN + CHAIN_CODE_LEN

/** Minimum permitted master seed length in bytes (`16` bytes = 128 bits). */
const val MIN_SEED_LEN: Int = 16

/** Bit 31 mask distinguishing hardened (`>= 0x8000_0000`) from normal (`< 0x8000_0000`) child indices. */
const val HARDENED_BIT: UInt = SCHNORR448_HARDENED_BIT

/**
 * 32-byte HMAC-SHA256 chain code bound to an extended key.
 */
class ChainCode internal constructor(internal val rawBytes: ByteArray) : Comparable<ChainCode> {
    companion object {
        /** Constructs a chain code from 32 bytes. */
        fun fromBytes(bytes: ByteArray): ChainCode {
            requireExactLength(bytes, CHAIN_CODE_LEN)
            return ChainCode(bytes.copyOf())
        }

        /** Parses a chain code from a 64-character hexadecimal string. */
        fun fromHex(hex: String): ChainCode =
            fromBytes(decodeSchnorrHex(hex, CHAIN_CODE_LEN, wipeOnErr = false))
    }

    /** Returns a copy of the 32-byte chain code array. */
    fun toBytes(): ByteArray = rawBytes.copyOf()

    /** Returns the lowercase hexadecimal encoding of this chain code. */
    fun toHex(): String = encodeHexLower(rawBytes)

    /** Returns the uppercase hexadecimal encoding of this chain code. */
    fun toHexUpper(): String = encodeHexUpper(rawBytes)

    override fun equals(other: Any?): Boolean =
        other is ChainCode && rawBytes.contentEquals(other.rawBytes)

    override fun hashCode(): Int = rawBytes.contentHashCode()

    override fun compareTo(other: ChainCode): Int = compareUnsignedLex(rawBytes, other.rawBytes)

    override fun toString(): String = toHex()
}

/**
 * BIP-32 child derivation index (normal `0..2^31` or hardened `2^31..2^32`).
 */
class ChildIndex private constructor(private val raw: UInt) : Comparable<ChildIndex> {
    companion object {
        /** Constructs a non-hardened child index in `0..<0x8000_0000`. */
        fun normal(index: UInt): ChildIndex {
            if (index >= HARDENED_BIT) {
                throw Schnorr448Exception.InvalidChildIndex()
            }
            return ChildIndex(index)
        }

        /** Constructs a non-hardened child index in `0..<0x8000_0000`. */
        fun normal(index: Int): ChildIndex {
            if (index < 0) {
                throw Schnorr448Exception.InvalidChildIndex()
            }
            return normal(index.toUInt())
        }

        /** Constructs a hardened child index (`HARDENED_BIT or index`) for `index` in `0..<0x8000_0000`. */
        fun hardened(index: UInt): ChildIndex {
            if (index >= HARDENED_BIT) {
                throw Schnorr448Exception.InvalidChildIndex()
            }
            return ChildIndex(HARDENED_BIT or index)
        }

        /** Constructs a hardened child index (`HARDENED_BIT or index`) for `index` in `0..<0x8000_0000`. */
        fun hardened(index: Int): ChildIndex {
            if (index < 0) {
                throw Schnorr448Exception.InvalidChildIndex()
            }
            return hardened(index.toUInt())
        }

        /** Wraps a raw 32-bit BIP-32 index (`>= 0x8000_0000` is hardened, `< 0x8000_0000` is normal). */
        fun fromRaw(raw: UInt): ChildIndex = ChildIndex(raw)

        /** Parses a BIP-32 child index component such as `"7"`, `"44'"`, `"44h"`, or `"44H"`. */
        fun parse(s: String): ChildIndex {
            val (digits, hardened) = when {
                s.endsWith('\'') || s.endsWith('h') || s.endsWith('H') -> s.dropLast(1) to true
                else -> s to false
            }
            if (digits.isEmpty() || !digits.all { it in '0'..'9' }) {
                throw Schnorr448Exception.InvalidChildIndex()
            }
            val value = digits.toUIntOrNull() ?: throw Schnorr448Exception.InvalidChildIndex()
            return if (hardened) hardened(value) else normal(value)
        }
    }

    /** Returns the raw 32-bit BIP-32 index (including [HARDENED_BIT] if hardened). */
    fun toRaw(): UInt = raw

    /** Returns the 31-bit index value with [HARDENED_BIT] cleared (`0..<0x8000_0000`). */
    fun index(): UInt = raw and HARDENED_BIT.inv()

    /** Returns true if this child index is hardened (`>= 0x8000_0000`). */
    fun isHardened(): Boolean = (raw and HARDENED_BIT) != 0u

    /** Returns true if this child index is non-hardened (`< 0x8000_0000`). */
    fun isNormal(): Boolean = !isHardened()

    override fun equals(other: Any?): Boolean =
        other is ChildIndex && raw == other.raw

    override fun hashCode(): Int = raw.hashCode()

    override fun compareTo(other: ChildIndex): Int = raw.compareTo(other.raw)

    override fun toString(): String = if (isHardened()) "${index()}'" else "${index()}"
}

private fun validateAndStripPathPrefix(path: String): String? {
    if (path.isEmpty()) {
        throw Schnorr448Exception.InvalidChildIndex()
    }
    if (path == "m" || path == "M") {
        return null
    }
    if (path.startsWith("m/") || path.startsWith("M/")) {
        val rest = path.substring(2)
        if (rest.isEmpty()) {
            throw Schnorr448Exception.InvalidChildIndex()
        }
        return rest
    }
    return path
}

/** Convenience type alias for [ExtendedSecretKey]. */
typealias Xprv = ExtendedSecretKey

/** Convenience type alias for [ExtendedPublicKey]. */
typealias Xpub = ExtendedPublicKey

/**
 * Extended private key (`xprv`: 56-byte [SecretKey] + 32-byte [ChainCode] = 88 bytes).
 *
 * Stored off-heap in a [SecretSegment] wiped via `decaf448_zeroize` on [close]/[zeroize]
 * or GC reachability, compared in constant time, and redacted in [toString].
 */
class ExtendedSecretKey internal constructor(
    internal val secret: SecretSegment,
) : AutoCloseable {
    companion object {
        /**
         * Derives a master extended secret key from [seed] (`seed.size >= 16`).
         * Throws [Schnorr448Exception.InvalidSeed] if [seed] is shorter than [MIN_SEED_LEN].
         */
        fun masterFromSeed(seed: ByteArray): ExtendedSecretKey {
            val out = SecretSegment.allocate(SCHNORR448_XPRV_LAYOUT)
            try {
                Arena.ofConfined().use { arena ->
                    val seedSeg = arena.allocate(maxOf(1L, seed.size.toLong()))
                    if (seed.isNotEmpty()) {
                        MemorySegment.copy(seed, 0, seedSeg, JAVA_BYTE, 0L, seed.size)
                    }
                    try {
                        val rc = out.withSegment({ Schnorr448Exception.InvalidSecretKey() }) { outSeg ->
                            Schnorr448Ffi.schnorr448_bip32_master_from_seed(outSeg, seedSeg, seed.size.toLong())
                        }
                        if (rc != SCHNORR448_OK) {
                            throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic = false)
                        }
                        return ExtendedSecretKey(out)
                    } finally {
                        zeroize(seedSeg)
                    }
                }
            } catch (t: Throwable) {
                out.close()
                throw t
            }
        }

        /** Combines a validated [SecretKey] and [ChainCode] into an [ExtendedSecretKey]. */
        fun fromParts(seckey: SecretKey, chainCode: ChainCode): ExtendedSecretKey =
            seckey.withSegment { skSeg ->
                val out = SecretSegment.allocate(SCHNORR448_XPRV_LAYOUT)
                out.withSegment({ Schnorr448Exception.InvalidSecretKey() }) { dst ->
                    MemorySegment.copy(skSeg, 0L, dst, 0L, SECRET_KEY_LEN.toLong())
                    MemorySegment.copy(chainCode.rawBytes, 0, dst, JAVA_BYTE, SECRET_KEY_LEN.toLong(), CHAIN_CODE_LEN)
                }
                ExtendedSecretKey(out)
            }

        /** Parses an 88-byte serialized extended secret key (`seckey[56] || chain_code[32]`). */
        fun fromBytes(bytes: ByteArray): ExtendedSecretKey {
            requireExactLength(bytes, EXTENDED_KEY_LEN)
            val skSlice = bytes.copyOfRange(0, SECRET_KEY_LEN)
            val ccSlice = bytes.copyOfRange(SECRET_KEY_LEN, EXTENDED_KEY_LEN)
            try {
                if (!isValidDecaf { SecretKey.validate(skSlice) }) {
                    throw Schnorr448Exception.InvalidSecretKey()
                }
                return ExtendedSecretKey(SecretSegment.copyOf(bytes, SCHNORR448_XPRV_LAYOUT))
            } finally {
                zeroize(skSlice)
                zeroize(ccSlice)
            }
        }

        /** Parses an extended secret key from a 176-character hexadecimal string. */
        fun fromHex(hex: String): ExtendedSecretKey {
            val decoded = decodeSchnorrHex(hex, EXTENDED_KEY_LEN, wipeOnErr = true)
            return try {
                fromBytes(decoded)
            } finally {
                zeroize(decoded)
            }
        }
    }

    val isClosed: Boolean
        get() = secret.isClosed

    internal fun <R> withSegment(block: (MemorySegment) -> R): R =
        secret.withSegment({ Schnorr448Exception.InvalidSecretKey() }, block)

    /** Serializes this extended secret key into 88 bytes (`seckey[56] || chain_code[32]`). */
    fun toBytes(): ByteArray = secret.toBytes { Schnorr448Exception.InvalidSecretKey() }

    /** Returns an independent [SecretKey] copy for this extended key. */
    fun secretKey(): SecretKey {
        val skRaw = secretKeyBytes()
        return try {
            SecretKey.fromBytes(skRaw)
        } finally {
            zeroize(skRaw)
        }
    }

    /** Returns a copy of the raw 56-byte secret key bytes. */
    fun secretKeyBytes(): ByteArray = withSegment { seg -> seg.readBytes(SECRET_KEY_LEN, offset = 0L) }

    /** Returns the 32-byte [ChainCode]. */
    fun chainCode(): ChainCode = withSegment { seg ->
        ChainCode(seg.readBytes(CHAIN_CODE_LEN, offset = SECRET_KEY_LEN.toLong()))
    }

    /** Derives the standalone [PublicKey] corresponding to this extended secret key. */
    fun publicKey(): PublicKey = toExtendedPublic().publicKey()

    /** Derives the [ExtendedPublicKey] (`xpub`) corresponding to this extended secret key. */
    fun toExtendedPublic(): ExtendedPublicKey = ExtendedPublicKey.fromExtendedSecret(this)

    /** Derives a hardened or non-hardened child [ExtendedSecretKey] at [index]. */
    fun deriveChild(index: ChildIndex): ExtendedSecretKey = deriveChild(index.toRaw())

    /** Derives a hardened or non-hardened child [ExtendedSecretKey] at [rawIndex]. */
    fun deriveChild(rawIndex: UInt): ExtendedSecretKey = withSegment { parentSeg ->
        val out = SecretSegment.allocate(SCHNORR448_XPRV_LAYOUT)
        val rc = out.withSegment({ Schnorr448Exception.InvalidSecretKey() }) { outSeg ->
            Schnorr448Ffi.schnorr448_bip32_derive_xprv(outSeg, parentSeg, rawIndex)
        }
        if (rc != SCHNORR448_OK) {
            out.close()
            throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic = false)
        }
        ExtendedSecretKey(out)
    }

    /** Iteratively derives a descendant [ExtendedSecretKey] along [path] (wiping intermediate keys). */
    fun derivePath(path: Iterable<ChildIndex>): ExtendedSecretKey {
        var current = copy()
        try {
            for (step in path) {
                val next = current.deriveChild(step)
                current.close()
                current = next
            }
            return current
        } catch (e: Throwable) {
            current.close()
            throw e
        }
    }

    /** Iteratively derives a descendant [ExtendedSecretKey] along raw 32-bit indices [path]. */
    @JvmName("derivePathRaw")
    fun derivePath(path: Iterable<UInt>): ExtendedSecretKey =
        derivePath(path.map(ChildIndex::fromRaw))

    /**
     * Derives a descendant [ExtendedSecretKey] along a BIP-32 path string such as
     * `"m/44'/0'/0/7"` or `"44h/0h/0/7"`.
     */
    fun derivePathStr(path: String): ExtendedSecretKey {
        val rest = validateAndStripPathPrefix(path) ?: return copy()
        val steps = rest.split('/').map(ChildIndex::parse)
        return derivePath(steps)
    }

    /** Signs a 32-byte [digest] with this extended key's secret key and optional [auxRand]. */
    fun sign(digest: ByteArray, auxRand: ByteArray? = null): Signature =
        withSegment { xprvSeg -> signSeckeySegment(xprvSeg.asSlice(0L, SECRET_KEY_LEN.toLong()), digest, auxRand) }

    /** Signs a 32-byte [digest] deterministically (`auxRand = null`). */
    fun signDeterministic(digest: ByteArray): Signature = sign(digest, null)

    /** Signs a 32-byte [digest] hedged with [auxRand]. */
    fun signHedged(digest: ByteArray, auxRand: ByteArray): Signature {
        requireExactLength(auxRand, AUX_RAND_LEN)
        return sign(digest, auxRand)
    }

    /** Creates an independent copy of this extended secret key. */
    fun copy(): ExtendedSecretKey = withSegment { seg ->
        val out = SecretSegment.allocate(SCHNORR448_XPRV_LAYOUT)
        out.withSegment({ Schnorr448Exception.InvalidSecretKey() }) { dst ->
            MemorySegment.copy(seg, 0L, dst, 0L, EXTENDED_KEY_LEN.toLong())
        }
        ExtendedSecretKey(out)
    }

    /** Securely wipes all 88 bytes (secret key + chain code) via `decaf448_zeroize`. */
    fun zeroize() {
        secret.zeroize()
    }

    override fun close() {
        zeroize()
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return !isClosed
        if (other !is ExtendedSecretKey || isClosed || other.isClosed) return false
        val a = toBytes()
        val b = other.toBytes()
        return try {
            ctEq(a, b)
        } finally {
            zeroize(a)
            zeroize(b)
        }
    }

    override fun hashCode(): Int {
        val raw = toBytes()
        return try {
            Arrays.hashCode(raw)
        } finally {
            zeroize(raw)
        }
    }

    override fun toString(): String =
        if (isClosed) "ExtendedSecretKey([ZEROIZED])" else "ExtendedSecretKey([REDACTED])"
}

/**
 * Extended public key (`xpub`: 56-byte [PublicKey] + 32-byte [ChainCode] = 88 bytes).
 */
class ExtendedPublicKey internal constructor(internal val rawBytes: ByteArray) : Comparable<ExtendedPublicKey> {
    companion object {
        /** Derives the extended public key corresponding to [xprv]. */
        fun fromExtendedSecret(xprv: ExtendedSecretKey): ExtendedPublicKey =
            xprv.withSegment { xprvSeg ->
                Arena.ofConfined().use { arena ->
                    val outSeg = arena.allocate(SCHNORR448_XPUB_LAYOUT)
                    val rc = Schnorr448Ffi.schnorr448_bip32_xpub_from_xprv(outSeg, xprvSeg)
                    if (rc != SCHNORR448_OK) {
                        throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic = false)
                    }
                    ExtendedPublicKey(outSeg.readBytes(EXTENDED_KEY_LEN))
                }
            }

        /** Combines a validated [PublicKey] and [ChainCode] into an [ExtendedPublicKey]. */
        fun fromParts(pubkey: PublicKey, chainCode: ChainCode): ExtendedPublicKey {
            val combined = ByteArray(EXTENDED_KEY_LEN)
            pubkey.toBytes().copyInto(combined, destinationOffset = 0)
            chainCode.rawBytes.copyInto(combined, destinationOffset = PUBLIC_KEY_LEN)
            return ExtendedPublicKey(combined)
        }

        /** Parses an 88-byte serialized extended public key (`pubkey[56] || chain_code[32]`). */
        fun fromBytes(bytes: ByteArray): ExtendedPublicKey {
            requireExactLength(bytes, EXTENDED_KEY_LEN)
            val pkSlice = bytes.copyOfRange(0, PUBLIC_KEY_LEN)
            val pk = try {
                PublicKey.fromBytes(pkSlice)
            } catch (_: Decaf448Exception) {
                throw Schnorr448Exception.InvalidPublicKey()
            }
            val cc = ChainCode.fromBytes(bytes.copyOfRange(PUBLIC_KEY_LEN, EXTENDED_KEY_LEN))
            return fromParts(pk, cc)
        }

        /** Parses an extended public key from a 176-character hexadecimal string. */
        fun fromHex(hex: String): ExtendedPublicKey =
            fromBytes(decodeSchnorrHex(hex, EXTENDED_KEY_LEN, wipeOnErr = false))
    }

    /** Serializes this extended public key into 88 bytes (`pubkey[56] || chain_code[32]`). */
    fun toBytes(): ByteArray = rawBytes.copyOf()

    /** Returns the lowercase hexadecimal encoding of this extended public key. */
    fun toHex(): String = encodeHexLower(rawBytes)

    /** Returns the uppercase hexadecimal encoding of this extended public key. */
    fun toHexUpper(): String = encodeHexUpper(rawBytes)

    /** Returns the 56-byte [PublicKey]. */
    fun publicKey(): PublicKey = PublicKey.fromBytes(publicKeyBytes())

    /** Returns a copy of the canonical 56-byte public key bytes. */
    fun publicKeyBytes(): ByteArray = rawBytes.copyOfRange(0, PUBLIC_KEY_LEN)

    /** Returns the 32-byte [ChainCode]. */
    fun chainCode(): ChainCode = ChainCode(rawBytes.copyOfRange(PUBLIC_KEY_LEN, EXTENDED_KEY_LEN))

    /** Derives a non-hardened child [ExtendedPublicKey] at [index]. */
    fun deriveChild(index: ChildIndex): ExtendedPublicKey = deriveChild(index.toRaw())

    /** Derives a non-hardened child [ExtendedPublicKey] at [rawIndex]. */
    fun deriveChild(rawIndex: UInt): ExtendedPublicKey {
        Arena.ofConfined().use { arena ->
            val parentSeg = arena.stageBytes(SCHNORR448_XPUB_LAYOUT, rawBytes)
            val outSeg = arena.allocate(SCHNORR448_XPUB_LAYOUT)
            val rc = Schnorr448Ffi.schnorr448_bip32_derive_xpub(outSeg, parentSeg, rawIndex)
            if (rc != SCHNORR448_OK) {
                throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic = true)
            }
            return ExtendedPublicKey(outSeg.readBytes(EXTENDED_KEY_LEN))
        }
    }

    /** Derives a non-hardened child [ExtendedPublicKey] together with its additive [Tweak] at [index]. */
    fun deriveChildWithTweak(index: ChildIndex): Pair<ExtendedPublicKey, Tweak> =
        deriveChildWithTweak(index.toRaw())

    /** Derives a non-hardened child [ExtendedPublicKey] together with its additive [Tweak] at [rawIndex]. */
    fun deriveChildWithTweak(rawIndex: UInt): Pair<ExtendedPublicKey, Tweak> {
        Arena.ofConfined().use { arena ->
            val parentSeg = arena.stageBytes(SCHNORR448_XPUB_LAYOUT, rawBytes)
            val outXpubSeg = arena.allocate(SCHNORR448_XPUB_LAYOUT)
            val outTweakSeg = arena.allocate(DECAF448_TWEAK_LAYOUT)
            try {
                val rc = Schnorr448Ffi.schnorr448_bip32_derive_xpub_tweak(
                    outXpubSeg,
                    outTweakSeg,
                    parentSeg,
                    rawIndex,
                )
                if (rc != SCHNORR448_OK) {
                    throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic = true)
                }
                val tweakBytes = outTweakSeg.readBytes(TWEAK_LEN)
                return try {
                    ExtendedPublicKey(outXpubSeg.readBytes(EXTENDED_KEY_LEN)) to
                        Tweak.fromBytes(tweakBytes)
                } finally {
                    zeroize(tweakBytes)
                }
            } finally {
                zeroize(outTweakSeg)
            }
        }
    }

    /** Iteratively derives a descendant [ExtendedPublicKey] along [path]. */
    fun derivePath(path: Iterable<ChildIndex>): ExtendedPublicKey {
        var current = this
        for (step in path) {
            current = current.deriveChild(step)
        }
        return current
    }

    /** Iteratively derives a descendant [ExtendedPublicKey] along raw 32-bit indices [path]. */
    @JvmName("derivePathRaw")
    fun derivePath(path: Iterable<UInt>): ExtendedPublicKey =
        derivePath(path.map(ChildIndex::fromRaw))

    /** Derives a descendant [ExtendedPublicKey] along a non-hardened BIP-32 path string. */
    fun derivePathStr(path: String): ExtendedPublicKey {
        val rest = validateAndStripPathPrefix(path) ?: return this
        val steps = rest.split('/').map(ChildIndex::parse)
        return derivePath(steps)
    }

    /** Verifies a Schnorr [signature] over [digest] against this extended public key. */
    fun verify(digest: ByteArray, signature: Signature) {
        publicKey().verify(digest, signature)
    }

    override fun equals(other: Any?): Boolean =
        other is ExtendedPublicKey && ctEq(rawBytes, other.rawBytes)

    override fun hashCode(): Int = rawBytes.contentHashCode()

    override fun compareTo(other: ExtendedPublicKey): Int = compareUnsignedLex(rawBytes, other.rawBytes)

    override fun toString(): String = toHex()
}

/** Derives a master [ExtendedSecretKey] from [seed] (`seed.size >= 16`). */
fun masterFromSeed(seed: ByteArray): ExtendedSecretKey = ExtendedSecretKey.masterFromSeed(seed)

/** Extracts the [ExtendedPublicKey] corresponding to [xprv]. */
fun toExtendedPublic(xprv: ExtendedSecretKey): ExtendedPublicKey = xprv.toExtendedPublic()

/** Derives a hardened or non-hardened child [ExtendedSecretKey] from [parent] at [index]. */
fun deriveChildSecret(parent: ExtendedSecretKey, index: ChildIndex): ExtendedSecretKey =
    parent.deriveChild(index)

/** Derives a hardened or non-hardened child [ExtendedSecretKey] from [parent] at [rawIndex]. */
fun deriveChildSecret(parent: ExtendedSecretKey, rawIndex: UInt): ExtendedSecretKey =
    parent.deriveChild(rawIndex)

/** Derives a non-hardened child [ExtendedPublicKey] from [parent] at [index]. */
fun deriveChildPublic(parent: ExtendedPublicKey, index: ChildIndex): ExtendedPublicKey =
    parent.deriveChild(index)

/** Derives a non-hardened child [ExtendedPublicKey] from [parent] at [rawIndex]. */
fun deriveChildPublic(parent: ExtendedPublicKey, rawIndex: UInt): ExtendedPublicKey =
    parent.deriveChild(rawIndex)

/** Derives a non-hardened child [ExtendedPublicKey] and its intermediate additive [Tweak]. */
fun deriveChildPublicWithTweak(parent: ExtendedPublicKey, index: ChildIndex): Pair<ExtendedPublicKey, Tweak> =
    parent.deriveChildWithTweak(index)

/** Derives a non-hardened child [ExtendedPublicKey] and its intermediate additive [Tweak]. */
fun deriveChildPublicWithTweak(parent: ExtendedPublicKey, rawIndex: UInt): Pair<ExtendedPublicKey, Tweak> =
    parent.deriveChildWithTweak(rawIndex)
