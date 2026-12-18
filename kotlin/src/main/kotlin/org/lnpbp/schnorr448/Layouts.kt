package org.lnpbp.schnorr448

import io.cyphernet.decaf448.Decaf448Layouts
import java.lang.foreign.MemoryLayout
import java.lang.foreign.MemoryLayout.PathElement.groupElement
import java.lang.foreign.StructLayout
import java.lang.foreign.ValueLayout.JAVA_BYTE

/**
 * Exact C ABI `StructLayout` definitions for `include/schnorr448.h`, reusing
 * [Decaf448Layouts] directly for `decaf448_*_t` primitive layouts.
 */
internal object Layouts {
    val DECAF448_SCALAR_LAYOUT: StructLayout = Decaf448Layouts.SCALAR_LAYOUT
    val DECAF448_WIDE_SCALAR_LAYOUT: StructLayout = Decaf448Layouts.WIDE_SCALAR_LAYOUT
    val DECAF448_ELEMENT_LAYOUT: StructLayout = Decaf448Layouts.ELEMENT_LAYOUT
    val DECAF448_SECKEY_LAYOUT: StructLayout = Decaf448Layouts.SECKEY_LAYOUT
    val DECAF448_PUBKEY_LAYOUT: StructLayout = Decaf448Layouts.PUBKEY_LAYOUT
    val DECAF448_TWEAK_LAYOUT: StructLayout = Decaf448Layouts.TWEAK_LAYOUT

    val SCHNORR448_SIG_LAYOUT: StructLayout = MemoryLayout.structLayout(
        MemoryLayout.sequenceLayout(SCHNORR448_SIG_LEN.toLong(), JAVA_BYTE).withName("bytes"),
    ).withName("schnorr448_sig_t")

    val SCHNORR448_DIGEST_LAYOUT: StructLayout = MemoryLayout.structLayout(
        MemoryLayout.sequenceLayout(SCHNORR448_DIGEST_LEN.toLong(), JAVA_BYTE).withName("bytes"),
    ).withName("schnorr448_digest_t")

    val SCHNORR448_AUX_RAND_LAYOUT: StructLayout = MemoryLayout.structLayout(
        MemoryLayout.sequenceLayout(SCHNORR448_AUX_RAND_LEN.toLong(), JAVA_BYTE).withName("bytes"),
    ).withName("schnorr448_aux_rand_t")

    val SCHNORR448_CHAINCODE_LAYOUT: StructLayout = MemoryLayout.structLayout(
        MemoryLayout.sequenceLayout(SCHNORR448_CHAINCODE_LEN.toLong(), JAVA_BYTE).withName("bytes"),
    ).withName("schnorr448_chaincode_t")

    val SCHNORR448_XPRV_LAYOUT: StructLayout = MemoryLayout.structLayout(
        DECAF448_SECKEY_LAYOUT.withName("seckey"),
        SCHNORR448_CHAINCODE_LAYOUT.withName("chain_code"),
    ).withName("schnorr448_xprv_t")

    val SCHNORR448_XPUB_LAYOUT: StructLayout = MemoryLayout.structLayout(
        DECAF448_PUBKEY_LAYOUT.withName("pubkey"),
        SCHNORR448_CHAINCODE_LAYOUT.withName("chain_code"),
    ).withName("schnorr448_xpub_t")

    val SCHNORR448_MUSIG2_SESSION_RAND_LAYOUT: StructLayout = MemoryLayout.structLayout(
        MemoryLayout.sequenceLayout(SCHNORR448_MUSIG2_SESSION_RAND_LEN.toLong(), JAVA_BYTE).withName("bytes"),
    ).withName("schnorr448_musig2_session_rand_t")

    val SCHNORR448_MUSIG2_PUBNONCE_LAYOUT: StructLayout = MemoryLayout.structLayout(
        MemoryLayout.sequenceLayout(SCHNORR448_MUSIG2_PUBNONCE_LEN.toLong(), JAVA_BYTE).withName("bytes"),
    ).withName("schnorr448_musig2_pubnonce_t")

    val SCHNORR448_MUSIG2_AGGNONCE_LAYOUT: StructLayout = MemoryLayout.structLayout(
        MemoryLayout.sequenceLayout(SCHNORR448_MUSIG2_AGGNONCE_LEN.toLong(), JAVA_BYTE).withName("bytes"),
    ).withName("schnorr448_musig2_aggnonce_t")

    val SCHNORR448_MUSIG2_PSIG_LAYOUT: StructLayout = MemoryLayout.structLayout(
        MemoryLayout.sequenceLayout(SCHNORR448_MUSIG2_PSIG_LEN.toLong(), JAVA_BYTE).withName("bytes"),
    ).withName("schnorr448_musig2_psig_t")

    val SCHNORR448_MUSIG2_SECNONCE_LAYOUT: StructLayout = MemoryLayout.structLayout(
        DECAF448_SCALAR_LAYOUT.withName("k1"),
        DECAF448_SCALAR_LAYOUT.withName("k2"),
        DECAF448_PUBKEY_LAYOUT.withName("pk"),
    ).withName("schnorr448_musig2_secnonce_t")

    val SCHNORR448_MUSIG2_KEYAGG_CTX_LAYOUT: StructLayout = MemoryLayout.structLayout(
        DECAF448_PUBKEY_LAYOUT.withName("agg_pubkey"),
        DECAF448_TWEAK_LAYOUT.withName("tweak_acc"),
        MemoryLayout.sequenceLayout(32L, JAVA_BYTE).withName("keyagg_list_hash"),
        MemoryLayout.sequenceLayout(56L, JAVA_BYTE).withName("second_key"),
    ).withName("schnorr448_musig2_keyagg_ctx_t")

    val SCHNORR448_MUSIG2_SESSION_LAYOUT: StructLayout = MemoryLayout.structLayout(
        SCHNORR448_MUSIG2_KEYAGG_CTX_LAYOUT.withName("keyagg_ctx"),
        DECAF448_SCALAR_LAYOUT.withName("nonce_coeff"),
        DECAF448_PUBKEY_LAYOUT.withName("final_nonce"),
        DECAF448_SCALAR_LAYOUT.withName("challenge"),
    ).withName("schnorr448_musig2_session_t")

    init {
        check(SCHNORR448_SIG_LAYOUT.byteSize() == 112L && SCHNORR448_SIG_LAYOUT.byteAlignment() == 1L)
        check(SCHNORR448_SIG_LAYOUT.byteOffset(groupElement("bytes")) == 0L)

        check(SCHNORR448_DIGEST_LAYOUT.byteSize() == 32L && SCHNORR448_DIGEST_LAYOUT.byteAlignment() == 1L)
        check(SCHNORR448_DIGEST_LAYOUT.byteOffset(groupElement("bytes")) == 0L)

        check(SCHNORR448_AUX_RAND_LAYOUT.byteSize() == 32L && SCHNORR448_AUX_RAND_LAYOUT.byteAlignment() == 1L)
        check(SCHNORR448_AUX_RAND_LAYOUT.byteOffset(groupElement("bytes")) == 0L)

        check(SCHNORR448_CHAINCODE_LAYOUT.byteSize() == 32L && SCHNORR448_CHAINCODE_LAYOUT.byteAlignment() == 1L)
        check(SCHNORR448_CHAINCODE_LAYOUT.byteOffset(groupElement("bytes")) == 0L)

        check(SCHNORR448_XPRV_LAYOUT.byteSize() == 88L && SCHNORR448_XPRV_LAYOUT.byteAlignment() == 1L)
        check(SCHNORR448_XPRV_LAYOUT.byteOffset(groupElement("seckey")) == 0L)
        check(SCHNORR448_XPRV_LAYOUT.byteOffset(groupElement("chain_code")) == 56L)

        check(SCHNORR448_XPUB_LAYOUT.byteSize() == 88L && SCHNORR448_XPUB_LAYOUT.byteAlignment() == 1L)
        check(SCHNORR448_XPUB_LAYOUT.byteOffset(groupElement("pubkey")) == 0L)
        check(SCHNORR448_XPUB_LAYOUT.byteOffset(groupElement("chain_code")) == 56L)

        check(
            SCHNORR448_MUSIG2_SESSION_RAND_LAYOUT.byteSize() == 32L &&
                SCHNORR448_MUSIG2_SESSION_RAND_LAYOUT.byteAlignment() == 1L,
        )
        check(SCHNORR448_MUSIG2_SESSION_RAND_LAYOUT.byteOffset(groupElement("bytes")) == 0L)

        check(
            SCHNORR448_MUSIG2_PUBNONCE_LAYOUT.byteSize() == 112L &&
                SCHNORR448_MUSIG2_PUBNONCE_LAYOUT.byteAlignment() == 1L,
        )
        check(SCHNORR448_MUSIG2_PUBNONCE_LAYOUT.byteOffset(groupElement("bytes")) == 0L)

        check(
            SCHNORR448_MUSIG2_AGGNONCE_LAYOUT.byteSize() == 112L &&
                SCHNORR448_MUSIG2_AGGNONCE_LAYOUT.byteAlignment() == 1L,
        )
        check(SCHNORR448_MUSIG2_AGGNONCE_LAYOUT.byteOffset(groupElement("bytes")) == 0L)

        check(
            SCHNORR448_MUSIG2_PSIG_LAYOUT.byteSize() == 56L &&
                SCHNORR448_MUSIG2_PSIG_LAYOUT.byteAlignment() == 1L,
        )
        check(SCHNORR448_MUSIG2_PSIG_LAYOUT.byteOffset(groupElement("bytes")) == 0L)

        check(
            SCHNORR448_MUSIG2_SECNONCE_LAYOUT.byteSize() == 168L &&
                SCHNORR448_MUSIG2_SECNONCE_LAYOUT.byteAlignment() == 1L,
        )
        check(SCHNORR448_MUSIG2_SECNONCE_LAYOUT.byteOffset(groupElement("k1")) == 0L)
        check(SCHNORR448_MUSIG2_SECNONCE_LAYOUT.byteOffset(groupElement("k2")) == 56L)
        check(SCHNORR448_MUSIG2_SECNONCE_LAYOUT.byteOffset(groupElement("pk")) == 112L)

        check(
            SCHNORR448_MUSIG2_KEYAGG_CTX_LAYOUT.byteSize() == 200L &&
                SCHNORR448_MUSIG2_KEYAGG_CTX_LAYOUT.byteAlignment() == 1L,
        )
        check(SCHNORR448_MUSIG2_KEYAGG_CTX_LAYOUT.byteOffset(groupElement("agg_pubkey")) == 0L)
        check(SCHNORR448_MUSIG2_KEYAGG_CTX_LAYOUT.byteOffset(groupElement("tweak_acc")) == 56L)
        check(SCHNORR448_MUSIG2_KEYAGG_CTX_LAYOUT.byteOffset(groupElement("keyagg_list_hash")) == 112L)
        check(SCHNORR448_MUSIG2_KEYAGG_CTX_LAYOUT.byteOffset(groupElement("second_key")) == 144L)

        check(
            SCHNORR448_MUSIG2_SESSION_LAYOUT.byteSize() == 368L &&
                SCHNORR448_MUSIG2_SESSION_LAYOUT.byteAlignment() == 1L,
        )
        check(SCHNORR448_MUSIG2_SESSION_LAYOUT.byteOffset(groupElement("keyagg_ctx")) == 0L)
        check(SCHNORR448_MUSIG2_SESSION_LAYOUT.byteOffset(groupElement("nonce_coeff")) == 200L)
        check(SCHNORR448_MUSIG2_SESSION_LAYOUT.byteOffset(groupElement("final_nonce")) == 256L)
        check(SCHNORR448_MUSIG2_SESSION_LAYOUT.byteOffset(groupElement("challenge")) == 312L)
    }
}

internal val DECAF448_SCALAR_LAYOUT: StructLayout = Layouts.DECAF448_SCALAR_LAYOUT
internal val DECAF448_WIDE_SCALAR_LAYOUT: StructLayout = Layouts.DECAF448_WIDE_SCALAR_LAYOUT
internal val DECAF448_ELEMENT_LAYOUT: StructLayout = Layouts.DECAF448_ELEMENT_LAYOUT
internal val DECAF448_SECKEY_LAYOUT: StructLayout = Layouts.DECAF448_SECKEY_LAYOUT
internal val DECAF448_PUBKEY_LAYOUT: StructLayout = Layouts.DECAF448_PUBKEY_LAYOUT
internal val DECAF448_TWEAK_LAYOUT: StructLayout = Layouts.DECAF448_TWEAK_LAYOUT
internal val SCHNORR448_SIG_LAYOUT: StructLayout = Layouts.SCHNORR448_SIG_LAYOUT
internal val SCHNORR448_DIGEST_LAYOUT: StructLayout = Layouts.SCHNORR448_DIGEST_LAYOUT
internal val SCHNORR448_AUX_RAND_LAYOUT: StructLayout = Layouts.SCHNORR448_AUX_RAND_LAYOUT
internal val SCHNORR448_CHAINCODE_LAYOUT: StructLayout = Layouts.SCHNORR448_CHAINCODE_LAYOUT
internal val SCHNORR448_XPRV_LAYOUT: StructLayout = Layouts.SCHNORR448_XPRV_LAYOUT
internal val SCHNORR448_XPUB_LAYOUT: StructLayout = Layouts.SCHNORR448_XPUB_LAYOUT
internal val SCHNORR448_MUSIG2_SESSION_RAND_LAYOUT: StructLayout = Layouts.SCHNORR448_MUSIG2_SESSION_RAND_LAYOUT
internal val SCHNORR448_MUSIG2_PUBNONCE_LAYOUT: StructLayout = Layouts.SCHNORR448_MUSIG2_PUBNONCE_LAYOUT
internal val SCHNORR448_MUSIG2_AGGNONCE_LAYOUT: StructLayout = Layouts.SCHNORR448_MUSIG2_AGGNONCE_LAYOUT
internal val SCHNORR448_MUSIG2_PSIG_LAYOUT: StructLayout = Layouts.SCHNORR448_MUSIG2_PSIG_LAYOUT
internal val SCHNORR448_MUSIG2_SECNONCE_LAYOUT: StructLayout = Layouts.SCHNORR448_MUSIG2_SECNONCE_LAYOUT
internal val SCHNORR448_MUSIG2_KEYAGG_CTX_LAYOUT: StructLayout = Layouts.SCHNORR448_MUSIG2_KEYAGG_CTX_LAYOUT
internal val SCHNORR448_MUSIG2_SESSION_LAYOUT: StructLayout = Layouts.SCHNORR448_MUSIG2_SESSION_LAYOUT
