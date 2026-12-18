package org.lnpbp.schnorr448

import io.cyphernet.decaf448.DECAF448_ERR_INVALID_KEY
import io.cyphernet.decaf448.DECAF448_ERR_INVALID_TWEAK
import io.cyphernet.decaf448.DECAF448_ERR_NULL_PTR
import io.cyphernet.decaf448.DECAF448_OK
import io.cyphernet.decaf448.Decaf448Native
import java.lang.foreign.FunctionDescriptor
import java.lang.foreign.MemoryLayout
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout.ADDRESS
import java.lang.foreign.ValueLayout.JAVA_INT
import java.lang.foreign.ValueLayout.JAVA_LONG
import java.lang.invoke.MethodHandle
import java.lang.invoke.MethodHandles
import java.lang.invoke.MethodType

// ============================================================================
// Protocol Constants & Status Codes (`include/schnorr448.h`)
// ============================================================================

internal const val SCHNORR448_SIG_LEN: Int = 112
internal const val SCHNORR448_DIGEST_LEN: Int = 32
internal const val SCHNORR448_AUX_RAND_LEN: Int = 32
internal const val SCHNORR448_CHAINCODE_LEN: Int = 32
internal const val SCHNORR448_HARDENED_BIT: UInt = 0x8000_0000u

internal const val SCHNORR448_MUSIG2_SESSION_RAND_LEN: Int = 32
internal const val SCHNORR448_MUSIG2_SECNONCE_LEN: Int = 168
internal const val SCHNORR448_MUSIG2_PUBNONCE_LEN: Int = 112
internal const val SCHNORR448_MUSIG2_AGGNONCE_LEN: Int = 112
internal const val SCHNORR448_MUSIG2_PSIG_LEN: Int = 56
internal const val SCHNORR448_MUSIG2_KEYAGG_CTX_LEN: Int = 200
internal const val SCHNORR448_MUSIG2_SESSION_LEN: Int = 368

internal const val SCHNORR448_OK: Int = DECAF448_OK
internal const val SCHNORR448_ERR_NULL_PTR: Int = DECAF448_ERR_NULL_PTR
internal const val SCHNORR448_ERR_INVALID_KEY: Int = DECAF448_ERR_INVALID_KEY
internal const val SCHNORR448_ERR_INVALID_TWEAK: Int = DECAF448_ERR_INVALID_TWEAK
internal const val SCHNORR448_ERR_INVALID_SIG: Int = -100
internal const val SCHNORR448_ERR_VERIFY_FAILED: Int = -101
internal const val SCHNORR448_ERR_INVALID_SEED: Int = -102
internal const val SCHNORR448_ERR_HARDENED_PUB: Int = -103
internal const val SCHNORR448_ERR_DERIVATION: Int = -104
internal const val SCHNORR448_ERR_INVALID_SIGNER_COUNT: Int = -105
internal const val SCHNORR448_ERR_INVALID_NONCE: Int = -106
internal const val SCHNORR448_ERR_INVALID_CONTEXT: Int = -107
internal const val SCHNORR448_ERR_INVALID_PARTIAL_SIG: Int = -108
internal const val SCHNORR448_ERR_INVALID_EXTRA_IN: Int = -109

/**
 * Low-level Project Panama (`java.lang.foreign`) downcall bindings to all 18
 * `libschnorr448` C ABI functions declared in `include/schnorr448.h`.
 */
internal object Schnorr448Ffi {
    private val C_SIZE_T = Decaf448Native.sizeTLayout

    private fun protoDowncall(
        symbol: String,
        vararg argLayouts: MemoryLayout,
        sizeTArgIndices: IntArray = intArrayOf(),
    ): MethodHandle {
        val addr = NativeLibrary.schnorr448Lookup.find(symbol).orElseThrow {
            UnsatisfiedLinkError("Missing C ABI symbol `$symbol` in libschnorr448")
        }
        var handle = Decaf448Native.linker.downcallHandle(
            addr,
            FunctionDescriptor.of(JAVA_INT, *argLayouts),
        )
        if (C_SIZE_T.byteSize() != 8L && sizeTArgIndices.isNotEmpty()) {
            val narrow = MethodHandles.explicitCastArguments(
                MethodHandles.identity(Int::class.javaPrimitiveType),
                MethodType.methodType(Int::class.javaPrimitiveType, Long::class.javaPrimitiveType),
            )
            for (idx in sizeTArgIndices) {
                handle = MethodHandles.filterArguments(handle, idx, narrow)
            }
        }
        return handle
    }

    private val mhSign: MethodHandle =
        protoDowncall("schnorr448_sign", ADDRESS, ADDRESS, ADDRESS, ADDRESS)
    private val mhVerify: MethodHandle =
        protoDowncall("schnorr448_verify", ADDRESS, ADDRESS, ADDRESS)

    private val mhBip32MasterFromSeed: MethodHandle =
        protoDowncall(
            "schnorr448_bip32_master_from_seed",
            ADDRESS,
            ADDRESS,
            C_SIZE_T,
            sizeTArgIndices = intArrayOf(2),
        )
    private val mhBip32XpubFromXprv: MethodHandle =
        protoDowncall("schnorr448_bip32_xpub_from_xprv", ADDRESS, ADDRESS)
    private val mhBip32DeriveXprv: MethodHandle =
        protoDowncall("schnorr448_bip32_derive_xprv", ADDRESS, ADDRESS, JAVA_INT)
    private val mhBip32DeriveXpub: MethodHandle =
        protoDowncall("schnorr448_bip32_derive_xpub", ADDRESS, ADDRESS, JAVA_INT)
    private val mhBip32DeriveXpubTweak: MethodHandle =
        protoDowncall("schnorr448_bip32_derive_xpub_tweak", ADDRESS, ADDRESS, ADDRESS, JAVA_INT)

    private val mhMusig2KeySort: MethodHandle =
        protoDowncall(
            "schnorr448_musig2_key_sort",
            ADDRESS,
            C_SIZE_T,
            sizeTArgIndices = intArrayOf(1),
        )
    private val mhMusig2KeyAgg: MethodHandle =
        protoDowncall(
            "schnorr448_musig2_key_agg",
            ADDRESS,
            ADDRESS,
            C_SIZE_T,
            sizeTArgIndices = intArrayOf(2),
        )
    private val mhMusig2ApplyTweak: MethodHandle =
        protoDowncall("schnorr448_musig2_apply_tweak", ADDRESS, ADDRESS, ADDRESS)
    private val mhMusig2NonceGen: MethodHandle =
        protoDowncall(
            "schnorr448_musig2_nonce_gen",
            ADDRESS,
            ADDRESS,
            ADDRESS,
            ADDRESS,
            ADDRESS,
            ADDRESS,
            ADDRESS,
            ADDRESS,
            C_SIZE_T,
            sizeTArgIndices = intArrayOf(8),
        )
    private val mhMusig2CounterNonceGen: MethodHandle =
        protoDowncall(
            "schnorr448_musig2_counter_nonce_gen",
            ADDRESS,
            ADDRESS,
            JAVA_LONG,
            ADDRESS,
            ADDRESS,
            ADDRESS,
            ADDRESS,
            ADDRESS,
            C_SIZE_T,
            sizeTArgIndices = intArrayOf(8),
        )
    private val mhMusig2NonceAgg: MethodHandle =
        protoDowncall(
            "schnorr448_musig2_nonce_agg",
            ADDRESS,
            ADDRESS,
            C_SIZE_T,
            sizeTArgIndices = intArrayOf(2),
        )
    private val mhMusig2SessionInit: MethodHandle =
        protoDowncall("schnorr448_musig2_session_init", ADDRESS, ADDRESS, ADDRESS, ADDRESS)
    private val mhMusig2PartialSign: MethodHandle =
        protoDowncall("schnorr448_musig2_partial_sign", ADDRESS, ADDRESS, ADDRESS, ADDRESS)
    private val mhMusig2PartialVerify: MethodHandle =
        protoDowncall("schnorr448_musig2_partial_verify", ADDRESS, ADDRESS, ADDRESS, ADDRESS)
    private val mhMusig2PartialSigAgg: MethodHandle =
        protoDowncall(
            "schnorr448_musig2_partial_sig_agg",
            ADDRESS,
            ADDRESS,
            C_SIZE_T,
            ADDRESS,
            sizeTArgIndices = intArrayOf(2),
        )
    private val mhMusig2DeterministicSign: MethodHandle =
        protoDowncall(
            "schnorr448_musig2_deterministic_sign",
            ADDRESS,
            ADDRESS,
            ADDRESS,
            ADDRESS,
            ADDRESS,
            C_SIZE_T,
            ADDRESS,
            C_SIZE_T,
            ADDRESS,
            ADDRESS,
            sizeTArgIndices = intArrayOf(5, 7),
        )

    fun schnorr448_sign(
        outSig: MemorySegment,
        sk: MemorySegment,
        digest: MemorySegment,
        auxRand: MemorySegment,
    ): Int = mhSign.invokeExact(outSig, sk, digest, auxRand) as Int

    fun schnorr448_verify(
        pk: MemorySegment,
        digest: MemorySegment,
        sig: MemorySegment,
    ): Int = mhVerify.invokeExact(pk, digest, sig) as Int

    fun schnorr448_bip32_master_from_seed(
        outXprv: MemorySegment,
        seed: MemorySegment,
        seedLen: Long,
    ): Int = mhBip32MasterFromSeed.invokeExact(outXprv, seed, seedLen) as Int

    fun schnorr448_bip32_xpub_from_xprv(
        outXpub: MemorySegment,
        xprv: MemorySegment,
    ): Int = mhBip32XpubFromXprv.invokeExact(outXpub, xprv) as Int

    fun schnorr448_bip32_derive_xprv(
        outChild: MemorySegment,
        parent: MemorySegment,
        index: UInt,
    ): Int = mhBip32DeriveXprv.invokeExact(outChild, parent, index.toInt()) as Int

    fun schnorr448_bip32_derive_xpub(
        outChild: MemorySegment,
        parent: MemorySegment,
        index: UInt,
    ): Int = mhBip32DeriveXpub.invokeExact(outChild, parent, index.toInt()) as Int

    fun schnorr448_bip32_derive_xpub_tweak(
        outChild: MemorySegment,
        outTweak: MemorySegment,
        parent: MemorySegment,
        index: UInt,
    ): Int = mhBip32DeriveXpubTweak.invokeExact(outChild, outTweak, parent, index.toInt()) as Int

    fun schnorr448_musig2_key_sort(
        pubkeys: MemorySegment,
        count: Long,
    ): Int = mhMusig2KeySort.invokeExact(pubkeys, count) as Int

    fun schnorr448_musig2_key_agg(
        outCtx: MemorySegment,
        pubkeys: MemorySegment,
        count: Long,
    ): Int = mhMusig2KeyAgg.invokeExact(outCtx, pubkeys, count) as Int

    fun schnorr448_musig2_apply_tweak(
        outCtx: MemorySegment,
        ctx: MemorySegment,
        tweak: MemorySegment,
    ): Int = mhMusig2ApplyTweak.invokeExact(outCtx, ctx, tweak) as Int

    fun schnorr448_musig2_nonce_gen(
        outSecnonce: MemorySegment,
        outPubnonce: MemorySegment,
        sessionRand: MemorySegment,
        sk: MemorySegment,
        pk: MemorySegment,
        aggpk: MemorySegment,
        digest: MemorySegment,
        extraIn: MemorySegment,
        extraInLen: Long,
    ): Int = mhMusig2NonceGen.invokeExact(
        outSecnonce,
        outPubnonce,
        sessionRand,
        sk,
        pk,
        aggpk,
        digest,
        extraIn,
        extraInLen,
    ) as Int

    fun schnorr448_musig2_counter_nonce_gen(
        outSecnonce: MemorySegment,
        outPubnonce: MemorySegment,
        counter: ULong,
        sk: MemorySegment,
        pk: MemorySegment,
        aggpk: MemorySegment,
        digest: MemorySegment,
        extraIn: MemorySegment,
        extraInLen: Long,
    ): Int = mhMusig2CounterNonceGen.invokeExact(
        outSecnonce,
        outPubnonce,
        counter.toLong(),
        sk,
        pk,
        aggpk,
        digest,
        extraIn,
        extraInLen,
    ) as Int

    fun schnorr448_musig2_nonce_agg(
        outAggnonce: MemorySegment,
        pubnonces: MemorySegment,
        count: Long,
    ): Int = mhMusig2NonceAgg.invokeExact(outAggnonce, pubnonces, count) as Int

    fun schnorr448_musig2_session_init(
        outSession: MemorySegment,
        ctx: MemorySegment,
        aggnonce: MemorySegment,
        digest: MemorySegment,
    ): Int = mhMusig2SessionInit.invokeExact(outSession, ctx, aggnonce, digest) as Int

    fun schnorr448_musig2_partial_sign(
        outPsig: MemorySegment,
        secnonce: MemorySegment,
        sk: MemorySegment,
        session: MemorySegment,
    ): Int = mhMusig2PartialSign.invokeExact(outPsig, secnonce, sk, session) as Int

    fun schnorr448_musig2_partial_verify(
        psig: MemorySegment,
        pubnonce: MemorySegment,
        pk: MemorySegment,
        session: MemorySegment,
    ): Int = mhMusig2PartialVerify.invokeExact(psig, pubnonce, pk, session) as Int

    fun schnorr448_musig2_partial_sig_agg(
        outSig: MemorySegment,
        psigs: MemorySegment,
        count: Long,
        session: MemorySegment,
    ): Int = mhMusig2PartialSigAgg.invokeExact(outSig, psigs, count, session) as Int

    fun schnorr448_musig2_deterministic_sign(
        outPubnonce: MemorySegment,
        outPsig: MemorySegment,
        sk: MemorySegment,
        aggothernonce: MemorySegment,
        pubkeys: MemorySegment,
        pubkeyCount: Long,
        tweaks: MemorySegment,
        tweakCount: Long,
        digest: MemorySegment,
        auxRand: MemorySegment,
    ): Int = mhMusig2DeterministicSign.invokeExact(
        outPubnonce,
        outPsig,
        sk,
        aggothernonce,
        pubkeys,
        pubkeyCount,
        tweaks,
        tweakCount,
        digest,
        auxRand,
    ) as Int
}
