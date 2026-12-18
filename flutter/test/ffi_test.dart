import 'dart:ffi';
import 'dart:typed_data';

import 'package:schnorr448/schnorr448.dart';
import 'package:test/test.dart';

void main() {
  test('C ABI struct layouts and status constants match headers', () {
    expect(Decaf448Layouts.scalarSize, 56);
    expect(Decaf448Layouts.wideScalarSize, 112);
    expect(Decaf448Layouts.elementSize, 56);
    expect(Decaf448Layouts.seckeySize, 56);
    expect(Decaf448Layouts.pubkeySize, 56);
    expect(Decaf448Layouts.tweakSize, 56);

    expect(Schnorr448Layouts.sigSize, 112);
    expect(Schnorr448Layouts.digestSize, 32);
    expect(Schnorr448Layouts.auxRandSize, 32);
    expect(Schnorr448Layouts.chaincodeSize, 32);
    expect(Schnorr448Layouts.xprvSize, 88);
    expect(Schnorr448Layouts.xpubSize, 88);
    expect(Schnorr448Layouts.sessionRandSize, 32);
    expect(Schnorr448Layouts.pubnonceSize, 112);
    expect(Schnorr448Layouts.aggnonceSize, 112);
    expect(Schnorr448Layouts.psigSize, 56);
    expect(Schnorr448Layouts.secnonceSize, 168);
    expect(Schnorr448Layouts.keyaggCtxSize, 200);
    expect(Schnorr448Layouts.sessionSize, 368);

    expect(schnorr448Ok, 0);
    expect(schnorr448ErrNullPtr, -1);
    expect(schnorr448ErrInvalidKey, -4);
    expect(schnorr448ErrInvalidTweak, -5);
    expect(schnorr448ErrInvalidSig, -100);
    expect(schnorr448ErrVerifyFailed, -101);
    expect(schnorr448ErrInvalidSeed, -102);
    expect(schnorr448ErrHardenedPub, -103);
    expect(schnorr448ErrDerivation, -104);
    expect(schnorr448ErrInvalidSignerCount, -105);
    expect(schnorr448ErrInvalidNonce, -106);
    expect(schnorr448ErrInvalidContext, -107);
    expect(schnorr448ErrInvalidPartialSig, -108);
    expect(schnorr448ErrInvalidExtraIn, -109);
  });

  test(
    'raw FFI dual-library flow, null guards, and unconditional secnonce wipe',
    () {
      withWipedScratch((arena) {
        final seedBytes = Uint8List.fromList(
          'decaf448-rust-ffi-dual-library-seed-0123456789'.codeUnits,
        );
        final seedPtr = arena.allocBytes(seedBytes.length)
          ..asTypedList(seedBytes.length).setAll(0, seedBytes);
        final master = arena.allocStruct<Schnorr448XprvStruct>(extendedKeyLen);

        expect(
          Schnorr448Ffi.bip32MasterFromSeed(nullptr, seedPtr, seedBytes.length),
          schnorr448ErrNullPtr,
        );
        expect(
          Schnorr448Ffi.bip32MasterFromSeed(master, nullptr, 0),
          schnorr448ErrNullPtr,
        );
        expect(
          Schnorr448Ffi.bip32MasterFromSeed(master, seedPtr, 15),
          schnorr448ErrInvalidSeed,
        );
        expect(
          Schnorr448Ffi.bip32MasterFromSeed(master, seedPtr, seedBytes.length),
          schnorr448Ok,
        );
        expect(
          Decaf448Ffi.seckeyValidate(master.cast<Decaf448SeckeyStruct>()),
          decaf448Ok,
        );

        final acct = arena.stageFixed<Schnorr448XprvStruct>(
          arena.readBytes(master, extendedKeyLen),
          extendedKeyLen,
        );
        expect(
          Schnorr448Ffi.bip32DeriveXprv(acct, acct, hardenedBit | 44),
          schnorr448Ok,
        );

        final acctXpub = arena.allocStruct<Schnorr448XpubStruct>(
          extendedKeyLen,
        );
        expect(Schnorr448Ffi.bip32XpubFromXprv(acctXpub, acct), schnorr448Ok);
        expect(
          Decaf448Ffi.pubkeyValidate(acctXpub.cast<Decaf448PubkeyStruct>()),
          decaf448Ok,
        );
        expect(
          Schnorr448Ffi.bip32DeriveXpub(acctXpub, acctXpub, hardenedBit),
          schnorr448ErrHardenedPub,
        );

        final digest = arena.stageFixed<Schnorr448DigestStruct>(
          Uint8List(32)..fillRange(0, 32, 0x42),
          digestLen,
        );
        final zeroAux = arena.allocStruct<Schnorr448AuxRandStruct>(auxRandLen);
        final sigNull = arena.allocStruct<Schnorr448SigStruct>(signatureLen);
        final sigZero = arena.allocStruct<Schnorr448SigStruct>(signatureLen);

        expect(
          Schnorr448Ffi.sign(
            sigNull,
            acct.cast<Decaf448SeckeyStruct>(),
            digest,
            nullptr,
          ),
          schnorr448Ok,
        );
        expect(
          Schnorr448Ffi.sign(
            sigZero,
            acct.cast<Decaf448SeckeyStruct>(),
            digest,
            zeroAux,
          ),
          schnorr448Ok,
        );
        expect(
          arena.readBytes(sigNull, signatureLen),
          equals(arena.readBytes(sigZero, signatureLen)),
        );
        expect(
          Schnorr448Ffi.verify(
            acctXpub.cast<Decaf448PubkeyStruct>(),
            digest,
            sigNull,
          ),
          schnorr448Ok,
        );

        // Verify unconditional secnonce wipe even when out_psig is NULL.
        final snWipe = arena.stageFixed<Schnorr448Musig2SecnonceStruct>(
          Uint8List(secNonceLen)..fillRange(0, secNonceLen, 0xaa),
          secNonceLen,
        );
        final sessionBuf = arena.allocStruct<Schnorr448Musig2SessionStruct>(
          sessionLen,
        );
        expect(
          Schnorr448Ffi.musig2PartialSign(
            nullptr,
            snWipe,
            acct.cast<Decaf448SeckeyStruct>(),
            sessionBuf,
          ),
          schnorr448ErrNullPtr,
        );
        expect(
          arena.readBytes(snWipe, secNonceLen),
          equals(Uint8List(secNonceLen)),
        );
      });
    },
  );
}
