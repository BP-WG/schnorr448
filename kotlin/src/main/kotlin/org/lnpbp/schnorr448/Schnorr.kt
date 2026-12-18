package org.lnpbp.schnorr448

import java.lang.foreign.Arena
import java.lang.foreign.MemorySegment

/** Canonical `(R || s)` Schnorr signature length in bytes (`112`). */
const val SIGNATURE_LEN: Int = SCHNORR448_SIG_LEN

/** Fixed pre-hashed message digest length in bytes (`32`). */
const val DIGEST_LEN: Int = SCHNORR448_DIGEST_LEN

/** Auxiliary randomness length in bytes (`32`). */
const val AUX_RAND_LEN: Int = SCHNORR448_AUX_RAND_LEN

/**
 * Canonical 112-byte Schnorr signature `(R || s)` over Decaf448.
 *
 * Consists of a canonical 56-byte RFC 9496 Decaf448 nonce commitment `R`
 * (`bytes[0..56]`) followed by a canonical 56-byte little-endian scalar `s`
 * strictly in `[0, l - 1]` (`bytes[56..112]`).
 */
class Signature internal constructor(internal val rawBytes: ByteArray) : Comparable<Signature> {
    companion object {
        /**
         * Validates and constructs a canonical 112-byte `(R || s)` Schnorr signature.
         * Rejects non-canonical `R` encodings or `s >= l` with [Schnorr448Exception.InvalidSignature].
         */
        fun fromBytes(bytes: ByteArray): Signature {
            requireExactLength(bytes, SIGNATURE_LEN)
            val rSlice = bytes.copyOfRange(0, ELEMENT_LEN)
            val sSlice = bytes.copyOfRange(ELEMENT_LEN, SIGNATURE_LEN)
            val valid = try {
                isValidDecaf { Element.validate(rSlice) } &&
                    isValidDecaf { Scalar.validate(sSlice) }
            } finally {
                zeroize(sSlice)
            }
            if (!valid) {
                throw Schnorr448Exception.InvalidSignature()
            }
            return Signature(bytes.copyOf())
        }

        /** Constructs a signature from raw 56-byte `R` and `s` components, validating both. */
        fun fromComponents(r: ByteArray, s: ByteArray): Signature {
            requireExactLength(r, ELEMENT_LEN)
            requireExactLength(s, SCALAR_LEN)
            val combined = ByteArray(SIGNATURE_LEN)
            r.copyInto(combined, destinationOffset = 0)
            s.copyInto(combined, destinationOffset = ELEMENT_LEN)
            return fromBytes(combined)
        }

        /** Parses and validates a signature from a 224-character hexadecimal string. */
        fun fromHex(hex: String): Signature =
            fromBytes(decodeSchnorrHex(hex, SIGNATURE_LEN, wipeOnErr = false))
    }

    /** Returns a copy of the canonical 112-byte `(R || s)` signature encoding. */
    fun toBytes(): ByteArray = rawBytes.copyOf()

    /** Returns the lowercase hexadecimal encoding of this signature. */
    fun toHex(): String = encodeHexLower(rawBytes)

    /** Returns the uppercase hexadecimal encoding of this signature. */
    fun toHexUpper(): String = encodeHexUpper(rawBytes)

    /** Returns a copy of the 56-byte canonical nonce commitment `R` (`bytes[0..56]`). */
    fun rBytes(): ByteArray = rawBytes.copyOfRange(0, ELEMENT_LEN)

    /** Returns a copy of the 56-byte canonical response scalar `s` (`bytes[56..112]`). */
    fun sBytes(): ByteArray = rawBytes.copyOfRange(ELEMENT_LEN, SIGNATURE_LEN)

    /** Returns the nonce commitment `R` as a validated Decaf448 [Element]. */
    fun rElement(): Element = Element.fromBytes(rBytes())

    /** Returns the response scalar `s` as a validated [Scalar]. */
    fun sScalar(): Scalar {
        val rawS = sBytes()
        return try {
            Scalar.fromBytes(rawS)
        } finally {
            zeroize(rawS)
        }
    }

    override fun equals(other: Any?): Boolean =
        other is Signature && ctEq(rawBytes, other.rawBytes)

    override fun hashCode(): Int = rawBytes.contentHashCode()

    override fun compareTo(other: Signature): Int = compareUnsignedLex(rawBytes, other.rawBytes)

    override fun toString(): String = toHex()
}

internal fun signSeckeySegment(skSeg: MemorySegment, digest: ByteArray, auxRand: ByteArray?): Signature {
    requireExactLength(digest, DIGEST_LEN)
    if (auxRand != null) {
        requireExactLength(auxRand, AUX_RAND_LEN)
    }
    Arena.ofConfined().use { arena ->
        val digestSeg = arena.stageBytes(SCHNORR448_DIGEST_LAYOUT, digest)
        val auxSeg = if (auxRand != null) {
            arena.stageBytes(SCHNORR448_AUX_RAND_LAYOUT, auxRand)
        } else {
            MemorySegment.NULL
        }
        val outSigSeg = arena.allocate(SCHNORR448_SIG_LAYOUT)
        try {
            val rc = Schnorr448Ffi.schnorr448_sign(outSigSeg, skSeg, digestSeg, auxSeg)
            if (rc != SCHNORR448_OK) {
                throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic = false)
            }
            return Signature(outSigSeg.readBytes(SIGNATURE_LEN))
        } finally {
            if (auxSeg != MemorySegment.NULL) {
                zeroize(auxSeg)
            }
        }
    }
}

/**
 * Produces a 112-byte hedged deterministic Schnorr [Signature] over a 32-byte
 * pre-hashed [digest] under [sk].
 *
 * Passing `auxRand = null` yields the identical deterministic signature to 32 zero bytes.
 */
fun sign(sk: SecretKey, digest: ByteArray, auxRand: ByteArray? = null): Signature =
    sk.withSegment { skSeg -> signSeckeySegment(skSeg, digest, auxRand) }

/**
 * Strictly verifies a 112-byte `(R || s)` Schnorr [Signature] over a 32-byte
 * [digest] against [pk].
 */
fun verify(pk: PublicKey, digest: ByteArray, sig: Signature) {
    requireExactLength(digest, DIGEST_LEN)
    Arena.ofConfined().use { arena ->
        pk.withSegment(arena) { pkSeg ->
            val digestSeg = arena.stageBytes(SCHNORR448_DIGEST_LAYOUT, digest)
            val sigSeg = arena.stageBytes(SCHNORR448_SIG_LAYOUT, sig.rawBytes)
            val rc = Schnorr448Ffi.schnorr448_verify(pkSeg, digestSeg, sigSeg)
            if (rc != SCHNORR448_OK) {
                throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic = true)
            }
        }
    }
}

/**
 * Verifies raw unparsed public key (`56` B) and signature (`112` B) byte arrays
 * over a 32-byte [digest] in a single C ABI call.
 */
fun verifyRaw(pk: ByteArray, digest: ByteArray, sig: ByteArray) {
    requireExactLength(pk, PUBLIC_KEY_LEN)
    requireExactLength(digest, DIGEST_LEN)
    requireExactLength(sig, SIGNATURE_LEN)
    Arena.ofConfined().use { arena ->
        val pkSeg = arena.stageBytes(DECAF448_PUBKEY_LAYOUT, pk)
        val digestSeg = arena.stageBytes(SCHNORR448_DIGEST_LAYOUT, digest)
        val sigSeg = arena.stageBytes(SCHNORR448_SIG_LAYOUT, sig)
        val rc = Schnorr448Ffi.schnorr448_verify(pkSeg, digestSeg, sigSeg)
        if (rc != SCHNORR448_OK) {
            throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic = true)
        }
    }
}

// ============================================================================
// Schnorr Signing & Verification Extensions on `io.cyphernet.decaf448` Keys
// ============================================================================

/** Signs a 32-byte pre-hashed [digest] using hedged deterministic Schnorr signing. */
@JvmName("signWithSecretKey")
fun SecretKey.sign(digest: ByteArray, auxRand: ByteArray? = null): Signature =
    org.lnpbp.schnorr448.sign(this, digest, auxRand)

/** Signs a 32-byte [digest] deterministically (`auxRand = null`). */
fun SecretKey.signDeterministic(digest: ByteArray): Signature =
    org.lnpbp.schnorr448.sign(this, digest, null)

/** Signs a 32-byte [digest] hedged with 32 bytes of auxiliary randomness [auxRand]. */
fun SecretKey.signHedged(digest: ByteArray, auxRand: ByteArray): Signature {
    requireExactLength(auxRand, AUX_RAND_LEN)
    return org.lnpbp.schnorr448.sign(this, digest, auxRand)
}

/** Strictly verifies a 112-byte Schnorr [sig] over a 32-byte [digest]. */
@JvmName("verifyWithPublicKey")
fun PublicKey.verify(digest: ByteArray, sig: Signature) {
    org.lnpbp.schnorr448.verify(this, digest, sig)
}

/** Signs a 32-byte pre-hashed [digest] using this key pair's secret key. */
fun KeyPair.sign(digest: ByteArray, auxRand: ByteArray? = null): Signature =
    secretKey().use { sk -> org.lnpbp.schnorr448.sign(sk, digest, auxRand) }

/** Signs a 32-byte [digest] deterministically (`auxRand = null`). */
fun KeyPair.signDeterministic(digest: ByteArray): Signature =
    secretKey().use { sk -> sk.signDeterministic(digest) }

/** Signs a 32-byte [digest] hedged with 32 bytes of auxiliary randomness [auxRand]. */
fun KeyPair.signHedged(digest: ByteArray, auxRand: ByteArray): Signature =
    secretKey().use { sk -> sk.signHedged(digest, auxRand) }

/** Strictly verifies a 112-byte Schnorr [sig] over [digest] against this key pair's public key. */
fun KeyPair.verify(digest: ByteArray, sig: Signature) {
    publicKey().verify(digest, sig)
}

/**
 * Namespace object providing static-style access to top-level Schnorr signing and
 * verification operations.
 */
object Schnorr448 {
    fun sign(sk: SecretKey, digest: ByteArray, auxRand: ByteArray? = null): Signature =
        org.lnpbp.schnorr448.sign(sk, digest, auxRand)

    fun verify(pk: PublicKey, digest: ByteArray, sig: Signature) {
        org.lnpbp.schnorr448.verify(pk, digest, sig)
    }

    fun verifyRaw(pk: ByteArray, digest: ByteArray, sig: ByteArray) {
        org.lnpbp.schnorr448.verifyRaw(pk, digest, sig)
    }
}
