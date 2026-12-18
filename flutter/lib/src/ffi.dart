import 'dart:ffi';

import 'package:decaf448/decaf448.dart';

/// Asset identifier bound by `hook/build.dart` for `@Native` declarations.
const String schnorr448AssetId = 'package:schnorr448/src/ffi.dart';

/// C ABI `SCHNORR448_OK` status code (`0`).
const int schnorr448Ok = decaf448Ok;

/// C ABI `SCHNORR448_ERR_NULL_PTR` status code (`-1`).
const int schnorr448ErrNullPtr = decaf448ErrNullPtr;

/// C ABI `SCHNORR448_ERR_INVALID_KEY` status code (`-4`).
const int schnorr448ErrInvalidKey = decaf448ErrInvalidKey;

/// C ABI `SCHNORR448_ERR_INVALID_TWEAK` status code (`-5`).
const int schnorr448ErrInvalidTweak = decaf448ErrInvalidTweak;

/// C ABI `SCHNORR448_ERR_INVALID_SIG` status code (`-100`).
const int schnorr448ErrInvalidSig = -100;

/// C ABI `SCHNORR448_ERR_VERIFY_FAILED` status code (`-101`).
const int schnorr448ErrVerifyFailed = -101;

/// C ABI `SCHNORR448_ERR_INVALID_SEED` status code (`-102`).
const int schnorr448ErrInvalidSeed = -102;

/// C ABI `SCHNORR448_ERR_HARDENED_PUB` status code (`-103`).
const int schnorr448ErrHardenedPub = -103;

/// C ABI `SCHNORR448_ERR_DERIVATION` status code (`-104`).
const int schnorr448ErrDerivation = -104;

/// C ABI `SCHNORR448_ERR_INVALID_SIGNER_COUNT` status code (`-105`).
const int schnorr448ErrInvalidSignerCount = -105;

/// C ABI `SCHNORR448_ERR_INVALID_NONCE` status code (`-106`).
const int schnorr448ErrInvalidNonce = -106;

/// C ABI `SCHNORR448_ERR_INVALID_CONTEXT` status code (`-107`).
const int schnorr448ErrInvalidContext = -107;

/// C ABI `SCHNORR448_ERR_INVALID_PARTIAL_SIG` status code (`-108`).
const int schnorr448ErrInvalidPartialSig = -108;

/// C ABI `SCHNORR448_ERR_INVALID_EXTRA_IN` status code (`-109`).
const int schnorr448ErrInvalidExtraIn = -109;

/// Native C struct `schnorr448_sig_t` (`{ uint8_t bytes[112]; }`).
final class Schnorr448SigStruct extends Struct {
  @Array(112)
  external Array<Uint8> bytes;
}

/// Native C struct `schnorr448_digest_t` (`{ uint8_t bytes[32]; }`).
final class Schnorr448DigestStruct extends Struct {
  @Array(32)
  external Array<Uint8> bytes;
}

/// Native C struct `schnorr448_aux_rand_t` (`{ uint8_t bytes[32]; }`).
final class Schnorr448AuxRandStruct extends Struct {
  @Array(32)
  external Array<Uint8> bytes;
}

/// Native C struct `schnorr448_chaincode_t` (`{ uint8_t bytes[32]; }`).
final class Schnorr448ChaincodeStruct extends Struct {
  @Array(32)
  external Array<Uint8> bytes;
}

/// Native C struct `schnorr448_xprv_t` (`88` bytes: `seckey` + `chain_code`).
final class Schnorr448XprvStruct extends Struct {
  external Decaf448SeckeyStruct seckey;
  external Schnorr448ChaincodeStruct chainCode;
}

/// Native C struct `schnorr448_xpub_t` (`88` bytes: `pubkey` + `chain_code`).
final class Schnorr448XpubStruct extends Struct {
  external Decaf448PubkeyStruct pubkey;
  external Schnorr448ChaincodeStruct chainCode;
}

/// Native C struct `schnorr448_musig2_session_rand_t` (`{ uint8_t bytes[32]; }`).
final class Schnorr448Musig2SessionRandStruct extends Struct {
  @Array(32)
  external Array<Uint8> bytes;
}

/// Native C struct `schnorr448_musig2_pubnonce_t` (`{ uint8_t bytes[112]; }`).
final class Schnorr448Musig2PubnonceStruct extends Struct {
  @Array(112)
  external Array<Uint8> bytes;
}

/// Native C struct `schnorr448_musig2_aggnonce_t` (`{ uint8_t bytes[112]; }`).
final class Schnorr448Musig2AggnonceStruct extends Struct {
  @Array(112)
  external Array<Uint8> bytes;
}

/// Native C struct `schnorr448_musig2_psig_t` (`{ uint8_t bytes[56]; }`).
final class Schnorr448Musig2PsigStruct extends Struct {
  @Array(56)
  external Array<Uint8> bytes;
}

/// Native C struct `schnorr448_musig2_secnonce_t` (`168` bytes: `k1`, `k2`, `pk`).
final class Schnorr448Musig2SecnonceStruct extends Struct {
  external Decaf448ScalarStruct k1;
  external Decaf448ScalarStruct k2;
  external Decaf448PubkeyStruct pk;
}

/// Native C struct `schnorr448_musig2_keyagg_ctx_t` (`200` bytes).
final class Schnorr448Musig2KeyaggCtxStruct extends Struct {
  external Decaf448PubkeyStruct aggPubkey;
  external Decaf448TweakStruct tweakAcc;
  @Array(32)
  external Array<Uint8> keyaggListHash;
  @Array(56)
  external Array<Uint8> secondKey;
}

/// Native C struct `schnorr448_musig2_session_t` (`368` bytes).
final class Schnorr448Musig2SessionStruct extends Struct {
  external Schnorr448Musig2KeyaggCtxStruct keyaggCtx;
  external Decaf448ScalarStruct nonceCoeff;
  external Decaf448PubkeyStruct finalNonce;
  external Decaf448ScalarStruct challenge;
}

/// Verified C ABI struct byte sizes matching `include/schnorr448.h`.
abstract final class Schnorr448Layouts {
  static final int sigSize = _verify(
    'schnorr448_sig_t',
    sizeOf<Schnorr448SigStruct>(),
    112,
  );
  static final int digestSize = _verify(
    'schnorr448_digest_t',
    sizeOf<Schnorr448DigestStruct>(),
    32,
  );
  static final int auxRandSize = _verify(
    'schnorr448_aux_rand_t',
    sizeOf<Schnorr448AuxRandStruct>(),
    32,
  );
  static final int chaincodeSize = _verify(
    'schnorr448_chaincode_t',
    sizeOf<Schnorr448ChaincodeStruct>(),
    32,
  );
  static final int xprvSize = _verify(
    'schnorr448_xprv_t',
    sizeOf<Schnorr448XprvStruct>(),
    88,
  );
  static final int xpubSize = _verify(
    'schnorr448_xpub_t',
    sizeOf<Schnorr448XpubStruct>(),
    88,
  );
  static final int sessionRandSize = _verify(
    'schnorr448_musig2_session_rand_t',
    sizeOf<Schnorr448Musig2SessionRandStruct>(),
    32,
  );
  static final int pubnonceSize = _verify(
    'schnorr448_musig2_pubnonce_t',
    sizeOf<Schnorr448Musig2PubnonceStruct>(),
    112,
  );
  static final int aggnonceSize = _verify(
    'schnorr448_musig2_aggnonce_t',
    sizeOf<Schnorr448Musig2AggnonceStruct>(),
    112,
  );
  static final int psigSize = _verify(
    'schnorr448_musig2_psig_t',
    sizeOf<Schnorr448Musig2PsigStruct>(),
    56,
  );
  static final int secnonceSize = _verify(
    'schnorr448_musig2_secnonce_t',
    sizeOf<Schnorr448Musig2SecnonceStruct>(),
    168,
  );
  static final int keyaggCtxSize = _verify(
    'schnorr448_musig2_keyagg_ctx_t',
    sizeOf<Schnorr448Musig2KeyaggCtxStruct>(),
    200,
  );
  static final int sessionSize = _verify(
    'schnorr448_musig2_session_t',
    sizeOf<Schnorr448Musig2SessionStruct>(),
    368,
  );

  static int _verify(String name, int actual, int expected) {
    if (actual != expected) {
      throw StateError(
        'ABI size mismatch for $name: expected $expected, got $actual',
      );
    }
    return actual;
  }
}

@Native<
  Int Function(
    Pointer<Schnorr448SigStruct>,
    Pointer<Decaf448SeckeyStruct>,
    Pointer<Schnorr448DigestStruct>,
    Pointer<Schnorr448AuxRandStruct>,
  )
>(assetId: schnorr448AssetId, symbol: 'schnorr448_sign', isLeaf: true)
external int _schnorr448Sign(
  Pointer<Schnorr448SigStruct> outSig,
  Pointer<Decaf448SeckeyStruct> sk,
  Pointer<Schnorr448DigestStruct> digest,
  Pointer<Schnorr448AuxRandStruct> auxRand,
);

@Native<
  Int Function(
    Pointer<Decaf448PubkeyStruct>,
    Pointer<Schnorr448DigestStruct>,
    Pointer<Schnorr448SigStruct>,
  )
>(assetId: schnorr448AssetId, symbol: 'schnorr448_verify', isLeaf: true)
external int _schnorr448Verify(
  Pointer<Decaf448PubkeyStruct> pk,
  Pointer<Schnorr448DigestStruct> digest,
  Pointer<Schnorr448SigStruct> sig,
);

@Native<Int Function(Pointer<Schnorr448XprvStruct>, Pointer<Uint8>, Size)>(
  assetId: schnorr448AssetId,
  symbol: 'schnorr448_bip32_master_from_seed',
  isLeaf: true,
)
external int _bip32MasterFromSeed(
  Pointer<Schnorr448XprvStruct> outXprv,
  Pointer<Uint8> seed,
  int seedLen,
);

@Native<
  Int Function(Pointer<Schnorr448XpubStruct>, Pointer<Schnorr448XprvStruct>)
>(
  assetId: schnorr448AssetId,
  symbol: 'schnorr448_bip32_xpub_from_xprv',
  isLeaf: true,
)
external int _bip32XpubFromXprv(
  Pointer<Schnorr448XpubStruct> outXpub,
  Pointer<Schnorr448XprvStruct> xprv,
);

@Native<
  Int Function(
    Pointer<Schnorr448XprvStruct>,
    Pointer<Schnorr448XprvStruct>,
    Uint32,
  )
>(
  assetId: schnorr448AssetId,
  symbol: 'schnorr448_bip32_derive_xprv',
  isLeaf: true,
)
external int _bip32DeriveXprv(
  Pointer<Schnorr448XprvStruct> outChild,
  Pointer<Schnorr448XprvStruct> parent,
  int index,
);

@Native<
  Int Function(
    Pointer<Schnorr448XpubStruct>,
    Pointer<Schnorr448XpubStruct>,
    Uint32,
  )
>(
  assetId: schnorr448AssetId,
  symbol: 'schnorr448_bip32_derive_xpub',
  isLeaf: true,
)
external int _bip32DeriveXpub(
  Pointer<Schnorr448XpubStruct> outChild,
  Pointer<Schnorr448XpubStruct> parent,
  int index,
);

@Native<
  Int Function(
    Pointer<Schnorr448XpubStruct>,
    Pointer<Decaf448TweakStruct>,
    Pointer<Schnorr448XpubStruct>,
    Uint32,
  )
>(
  assetId: schnorr448AssetId,
  symbol: 'schnorr448_bip32_derive_xpub_tweak',
  isLeaf: true,
)
external int _bip32DeriveXpubTweak(
  Pointer<Schnorr448XpubStruct> outChild,
  Pointer<Decaf448TweakStruct> outTweak,
  Pointer<Schnorr448XpubStruct> parent,
  int index,
);

@Native<Int Function(Pointer<Decaf448PubkeyStruct>, Size)>(
  assetId: schnorr448AssetId,
  symbol: 'schnorr448_musig2_key_sort',
  isLeaf: true,
)
external int _musig2KeySort(Pointer<Decaf448PubkeyStruct> pubkeys, int count);

@Native<
  Int Function(
    Pointer<Schnorr448Musig2KeyaggCtxStruct>,
    Pointer<Decaf448PubkeyStruct>,
    Size,
  )
>(assetId: schnorr448AssetId, symbol: 'schnorr448_musig2_key_agg', isLeaf: true)
external int _musig2KeyAgg(
  Pointer<Schnorr448Musig2KeyaggCtxStruct> outCtx,
  Pointer<Decaf448PubkeyStruct> pubkeys,
  int count,
);

@Native<
  Int Function(
    Pointer<Schnorr448Musig2KeyaggCtxStruct>,
    Pointer<Schnorr448Musig2KeyaggCtxStruct>,
    Pointer<Decaf448TweakStruct>,
  )
>(
  assetId: schnorr448AssetId,
  symbol: 'schnorr448_musig2_apply_tweak',
  isLeaf: true,
)
external int _musig2ApplyTweak(
  Pointer<Schnorr448Musig2KeyaggCtxStruct> outCtx,
  Pointer<Schnorr448Musig2KeyaggCtxStruct> ctx,
  Pointer<Decaf448TweakStruct> tweak,
);

@Native<
  Int Function(
    Pointer<Schnorr448Musig2SecnonceStruct>,
    Pointer<Schnorr448Musig2PubnonceStruct>,
    Pointer<Schnorr448Musig2SessionRandStruct>,
    Pointer<Decaf448SeckeyStruct>,
    Pointer<Decaf448PubkeyStruct>,
    Pointer<Decaf448PubkeyStruct>,
    Pointer<Schnorr448DigestStruct>,
    Pointer<Uint8>,
    Size,
  )
>(
  assetId: schnorr448AssetId,
  symbol: 'schnorr448_musig2_nonce_gen',
  isLeaf: true,
)
external int _musig2NonceGen(
  Pointer<Schnorr448Musig2SecnonceStruct> outSecnonce,
  Pointer<Schnorr448Musig2PubnonceStruct> outPubnonce,
  Pointer<Schnorr448Musig2SessionRandStruct> sessionRand,
  Pointer<Decaf448SeckeyStruct> sk,
  Pointer<Decaf448PubkeyStruct> pk,
  Pointer<Decaf448PubkeyStruct> aggpk,
  Pointer<Schnorr448DigestStruct> digest,
  Pointer<Uint8> extraIn,
  int extraInLen,
);

@Native<
  Int Function(
    Pointer<Schnorr448Musig2SecnonceStruct>,
    Pointer<Schnorr448Musig2PubnonceStruct>,
    Uint64,
    Pointer<Decaf448SeckeyStruct>,
    Pointer<Decaf448PubkeyStruct>,
    Pointer<Decaf448PubkeyStruct>,
    Pointer<Schnorr448DigestStruct>,
    Pointer<Uint8>,
    Size,
  )
>(
  assetId: schnorr448AssetId,
  symbol: 'schnorr448_musig2_counter_nonce_gen',
  isLeaf: true,
)
external int _musig2CounterNonceGen(
  Pointer<Schnorr448Musig2SecnonceStruct> outSecnonce,
  Pointer<Schnorr448Musig2PubnonceStruct> outPubnonce,
  int counter,
  Pointer<Decaf448SeckeyStruct> sk,
  Pointer<Decaf448PubkeyStruct> pk,
  Pointer<Decaf448PubkeyStruct> aggpk,
  Pointer<Schnorr448DigestStruct> digest,
  Pointer<Uint8> extraIn,
  int extraInLen,
);

@Native<
  Int Function(
    Pointer<Schnorr448Musig2AggnonceStruct>,
    Pointer<Schnorr448Musig2PubnonceStruct>,
    Size,
  )
>(
  assetId: schnorr448AssetId,
  symbol: 'schnorr448_musig2_nonce_agg',
  isLeaf: true,
)
external int _musig2NonceAgg(
  Pointer<Schnorr448Musig2AggnonceStruct> outAggnonce,
  Pointer<Schnorr448Musig2PubnonceStruct> pubnonces,
  int count,
);

@Native<
  Int Function(
    Pointer<Schnorr448Musig2SessionStruct>,
    Pointer<Schnorr448Musig2KeyaggCtxStruct>,
    Pointer<Schnorr448Musig2AggnonceStruct>,
    Pointer<Schnorr448DigestStruct>,
  )
>(
  assetId: schnorr448AssetId,
  symbol: 'schnorr448_musig2_session_init',
  isLeaf: true,
)
external int _musig2SessionInit(
  Pointer<Schnorr448Musig2SessionStruct> outSession,
  Pointer<Schnorr448Musig2KeyaggCtxStruct> keyaggCtx,
  Pointer<Schnorr448Musig2AggnonceStruct> aggnonce,
  Pointer<Schnorr448DigestStruct> digest,
);

@Native<
  Int Function(
    Pointer<Schnorr448Musig2PsigStruct>,
    Pointer<Schnorr448Musig2SecnonceStruct>,
    Pointer<Decaf448SeckeyStruct>,
    Pointer<Schnorr448Musig2SessionStruct>,
  )
>(
  assetId: schnorr448AssetId,
  symbol: 'schnorr448_musig2_partial_sign',
  isLeaf: true,
)
external int _musig2PartialSign(
  Pointer<Schnorr448Musig2PsigStruct> outPsig,
  Pointer<Schnorr448Musig2SecnonceStruct> secnonce,
  Pointer<Decaf448SeckeyStruct> sk,
  Pointer<Schnorr448Musig2SessionStruct> session,
);

@Native<
  Int Function(
    Pointer<Schnorr448Musig2PsigStruct>,
    Pointer<Schnorr448Musig2PubnonceStruct>,
    Pointer<Decaf448PubkeyStruct>,
    Pointer<Schnorr448Musig2SessionStruct>,
  )
>(
  assetId: schnorr448AssetId,
  symbol: 'schnorr448_musig2_partial_verify',
  isLeaf: true,
)
external int _musig2PartialVerify(
  Pointer<Schnorr448Musig2PsigStruct> psig,
  Pointer<Schnorr448Musig2PubnonceStruct> pubnonce,
  Pointer<Decaf448PubkeyStruct> pk,
  Pointer<Schnorr448Musig2SessionStruct> session,
);

@Native<
  Int Function(
    Pointer<Schnorr448SigStruct>,
    Pointer<Schnorr448Musig2PsigStruct>,
    Size,
    Pointer<Schnorr448Musig2SessionStruct>,
  )
>(
  assetId: schnorr448AssetId,
  symbol: 'schnorr448_musig2_partial_sig_agg',
  isLeaf: true,
)
external int _musig2PartialSigAgg(
  Pointer<Schnorr448SigStruct> outSig,
  Pointer<Schnorr448Musig2PsigStruct> psigs,
  int count,
  Pointer<Schnorr448Musig2SessionStruct> session,
);

@Native<
  Int Function(
    Pointer<Schnorr448Musig2PubnonceStruct>,
    Pointer<Schnorr448Musig2PsigStruct>,
    Pointer<Decaf448SeckeyStruct>,
    Pointer<Schnorr448Musig2AggnonceStruct>,
    Pointer<Decaf448PubkeyStruct>,
    Size,
    Pointer<Decaf448TweakStruct>,
    Size,
    Pointer<Schnorr448DigestStruct>,
    Pointer<Schnorr448AuxRandStruct>,
  )
>(
  assetId: schnorr448AssetId,
  symbol: 'schnorr448_musig2_deterministic_sign',
  isLeaf: true,
)
external int _musig2DeterministicSign(
  Pointer<Schnorr448Musig2PubnonceStruct> outPubnonce,
  Pointer<Schnorr448Musig2PsigStruct> outPsig,
  Pointer<Decaf448SeckeyStruct> sk,
  Pointer<Schnorr448Musig2AggnonceStruct> aggothernonce,
  Pointer<Decaf448PubkeyStruct> pubkeys,
  int pubkeyCount,
  Pointer<Decaf448TweakStruct> tweaks,
  int tweakCount,
  Pointer<Schnorr448DigestStruct> digest,
  Pointer<Schnorr448AuxRandStruct> auxRand,
);

/// Low-level leaf FFI bindings to all 18 exported C ABI symbols in `libschnorr448`.
abstract final class Schnorr448Ffi {
  static int sign(
    Pointer<Schnorr448SigStruct> outSig,
    Pointer<Decaf448SeckeyStruct> sk,
    Pointer<Schnorr448DigestStruct> digest,
    Pointer<Schnorr448AuxRandStruct> auxRand,
  ) => _schnorr448Sign(outSig, sk, digest, auxRand);

  static int verify(
    Pointer<Decaf448PubkeyStruct> pk,
    Pointer<Schnorr448DigestStruct> digest,
    Pointer<Schnorr448SigStruct> sig,
  ) => _schnorr448Verify(pk, digest, sig);

  static int bip32MasterFromSeed(
    Pointer<Schnorr448XprvStruct> outXprv,
    Pointer<Uint8> seed,
    int seedLen,
  ) => _bip32MasterFromSeed(outXprv, seed, seedLen);

  static int bip32XpubFromXprv(
    Pointer<Schnorr448XpubStruct> outXpub,
    Pointer<Schnorr448XprvStruct> xprv,
  ) => _bip32XpubFromXprv(outXpub, xprv);

  static int bip32DeriveXprv(
    Pointer<Schnorr448XprvStruct> outChild,
    Pointer<Schnorr448XprvStruct> parent,
    int index,
  ) => _bip32DeriveXprv(outChild, parent, index);

  static int bip32DeriveXpub(
    Pointer<Schnorr448XpubStruct> outChild,
    Pointer<Schnorr448XpubStruct> parent,
    int index,
  ) => _bip32DeriveXpub(outChild, parent, index);

  static int bip32DeriveXpubTweak(
    Pointer<Schnorr448XpubStruct> outChild,
    Pointer<Decaf448TweakStruct> outTweak,
    Pointer<Schnorr448XpubStruct> parent,
    int index,
  ) => _bip32DeriveXpubTweak(outChild, outTweak, parent, index);

  static int musig2KeySort(Pointer<Decaf448PubkeyStruct> pubkeys, int count) =>
      _musig2KeySort(pubkeys, count);

  static int musig2KeyAgg(
    Pointer<Schnorr448Musig2KeyaggCtxStruct> outCtx,
    Pointer<Decaf448PubkeyStruct> pubkeys,
    int count,
  ) => _musig2KeyAgg(outCtx, pubkeys, count);

  static int musig2ApplyTweak(
    Pointer<Schnorr448Musig2KeyaggCtxStruct> outCtx,
    Pointer<Schnorr448Musig2KeyaggCtxStruct> ctx,
    Pointer<Decaf448TweakStruct> tweak,
  ) => _musig2ApplyTweak(outCtx, ctx, tweak);

  static int musig2NonceGen(
    Pointer<Schnorr448Musig2SecnonceStruct> outSecnonce,
    Pointer<Schnorr448Musig2PubnonceStruct> outPubnonce,
    Pointer<Schnorr448Musig2SessionRandStruct> sessionRand,
    Pointer<Decaf448SeckeyStruct> sk,
    Pointer<Decaf448PubkeyStruct> pk,
    Pointer<Decaf448PubkeyStruct> aggpk,
    Pointer<Schnorr448DigestStruct> digest,
    Pointer<Uint8> extraIn,
    int extraInLen,
  ) => _musig2NonceGen(
    outSecnonce,
    outPubnonce,
    sessionRand,
    sk,
    pk,
    aggpk,
    digest,
    extraIn,
    extraInLen,
  );

  static int musig2CounterNonceGen(
    Pointer<Schnorr448Musig2SecnonceStruct> outSecnonce,
    Pointer<Schnorr448Musig2PubnonceStruct> outPubnonce,
    int counter,
    Pointer<Decaf448SeckeyStruct> sk,
    Pointer<Decaf448PubkeyStruct> pk,
    Pointer<Decaf448PubkeyStruct> aggpk,
    Pointer<Schnorr448DigestStruct> digest,
    Pointer<Uint8> extraIn,
    int extraInLen,
  ) => _musig2CounterNonceGen(
    outSecnonce,
    outPubnonce,
    counter,
    sk,
    pk,
    aggpk,
    digest,
    extraIn,
    extraInLen,
  );

  static int musig2NonceAgg(
    Pointer<Schnorr448Musig2AggnonceStruct> outAggnonce,
    Pointer<Schnorr448Musig2PubnonceStruct> pubnonces,
    int count,
  ) => _musig2NonceAgg(outAggnonce, pubnonces, count);

  static int musig2SessionInit(
    Pointer<Schnorr448Musig2SessionStruct> outSession,
    Pointer<Schnorr448Musig2KeyaggCtxStruct> keyaggCtx,
    Pointer<Schnorr448Musig2AggnonceStruct> aggnonce,
    Pointer<Schnorr448DigestStruct> digest,
  ) => _musig2SessionInit(outSession, keyaggCtx, aggnonce, digest);

  static int musig2PartialSign(
    Pointer<Schnorr448Musig2PsigStruct> outPsig,
    Pointer<Schnorr448Musig2SecnonceStruct> secnonce,
    Pointer<Decaf448SeckeyStruct> sk,
    Pointer<Schnorr448Musig2SessionStruct> session,
  ) => _musig2PartialSign(outPsig, secnonce, sk, session);

  static int musig2PartialVerify(
    Pointer<Schnorr448Musig2PsigStruct> psig,
    Pointer<Schnorr448Musig2PubnonceStruct> pubnonce,
    Pointer<Decaf448PubkeyStruct> pk,
    Pointer<Schnorr448Musig2SessionStruct> session,
  ) => _musig2PartialVerify(psig, pubnonce, pk, session);

  static int musig2PartialSigAgg(
    Pointer<Schnorr448SigStruct> outSig,
    Pointer<Schnorr448Musig2PsigStruct> psigs,
    int count,
    Pointer<Schnorr448Musig2SessionStruct> session,
  ) => _musig2PartialSigAgg(outSig, psigs, count, session);

  static int musig2DeterministicSign(
    Pointer<Schnorr448Musig2PubnonceStruct> outPubnonce,
    Pointer<Schnorr448Musig2PsigStruct> outPsig,
    Pointer<Decaf448SeckeyStruct> sk,
    Pointer<Schnorr448Musig2AggnonceStruct> aggothernonce,
    Pointer<Decaf448PubkeyStruct> pubkeys,
    int pubkeyCount,
    Pointer<Decaf448TweakStruct> tweaks,
    int tweakCount,
    Pointer<Schnorr448DigestStruct> digest,
    Pointer<Schnorr448AuxRandStruct> auxRand,
  ) => _musig2DeterministicSign(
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
  );
}
