import 'dart:typed_data';

import 'package:decaf448/decaf448.dart' as core;
import 'package:schnorr448/schnorr448.dart';
import 'package:test/test.dart';

Uint8List _decodeHexClean(String hex, int expectedLen) {
  final clean = hex.replaceAll(RegExp(r'\s+'), '');
  expect(clean.length, expectedLen * 2);
  return decodeHex(clean);
}

Uint8List _fillPattern(int len, int mul, int bias) =>
    Uint8List.fromList(List<int>.generate(len, (i) => (i * mul + bias) & 0xff));

Uint8List _deterministicSkBytes(int mulStep, int addBias, int msb) {
  final out = Uint8List(56);
  for (var i = 0; i < 55; i++) {
    out[i] = (i * mulStep + addBias) & 0xff;
  }
  out[55] = msb & 0xff;
  return out;
}

Uint8List _addBytes56(Uint8List a, Uint8List b) {
  final out = Uint8List(56);
  var carry = 0;
  for (var i = 0; i < 56; i++) {
    final sum = a[i] + b[i] + carry;
    out[i] = sum & 0xff;
    carry = sum >> 8;
  }
  expect(carry, 0);
  return out;
}

final Uint8List _scalarLMinus1 = _decodeHexClean(
  'f24458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c '
  'ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f',
  56,
);

final Uint8List _scalarL = _decodeHexClean(
  'f34458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c '
  'ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f',
  56,
);

final Uint8List _scalarLPlus1 = _decodeHexClean(
  'f44458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c '
  'ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f',
  56,
);

final Uint8List _scalarPow446 = _decodeHexClean(
  '00000000 00000000 00000000 00000000 00000000 00000000 00000000 '
  '00000000 00000000 00000000 00000000 00000000 00000000 00000040',
  56,
);

final Uint8List _fieldP = _decodeHexClean(
  'ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff '
  'feffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff',
  56,
);

final Uint8List _fieldPPlus1 = _decodeHexClean(
  '00000000 00000000 00000000 00000000 00000000 00000000 00000000 '
  'ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff',
  56,
);

final Uint8List _invalidElemNonCanonical = _decodeHexClean(
  '8e24f838 059ee9fe f1e20912 6defe53d cd74ef9b 6304601c 6966099e '
  'ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff',
  56,
);

final Uint8List _invalidElemNegativeLsb = _decodeHexClean(
  '15141bd2 121837ef 71a0016b d11be757 507221c2 6542244f 23806f3f '
  'd3496b7d 4c368262 76f3bf5d eea2c60c 4fa4cec6 9946876d a497e795',
  56,
);

final Uint8List _invalidElemNonSquare = _decodeHexClean(
  '58ad4871 5c9a1025 69b68b88 362a4b06 45781f5a 19eb7e59 c6a4686f '
  'd0f0750f f42e3d7a f1ab38c2 9d69b670 f3125891 9c9fdbf6 093d06c0',
  56,
);

void main() {
  test('direct decaf448 type and exception unification', () {
    expect(SecretKey, same(core.SecretKey));
    expect(PublicKey, same(core.PublicKey));
    expect(Tweak, same(core.Tweak));
    expect(Scalar, same(core.Scalar));
    expect(Element, same(core.Element));
    expect(KeyPair, same(core.KeyPair));
    expect(Keypair, same(core.KeyPair));
    expect(const InvalidSignatureException(), isA<Decaf448Exception>());
  });

  test('matches independent Python RFC 9496 BIP-32 + Schnorr oracle', () {
    final seed = Uint8List.fromList(List<int>.generate(32, (i) => i));
    final master = ExtendedSecretKey.masterFromSeed(seed);
    try {
      final child = master.derivePathStr("m/44'/7");
      try {
        final childXpub = child.toExtendedPublic();
        final expectedSk = _decodeHexClean(
          '690daa824dd6feec608b2c83bdadefc0999b06404e277dbe40779049b3f1e373'
          '5f922bef6e4042d7971eaf875f6941afdd179151c6738925',
          56,
        );
        final expectedPk = _decodeHexClean(
          '2cae703a07e5630f22ea37dfc7faf0198cdb88c6e780a088b47b173dbef35546'
          '1ec210a275b7e4739a66c3ec41e7a89ee77879e7feca17c5',
          56,
        );
        final expectedCc = _decodeHexClean(
          '54f4dfd4ea5b8fb1af315694ed01a41ebb14760e1cc748a73197b385ab061c65',
          32,
        );
        final digest = _decodeHexClean(
          '6a946b351b37bd7b8ca6800318de5ae6a5a21372fc93c83814b38467590fbff8',
          32,
        );
        final expectedSigHedged = _decodeHexClean(
          '7eef5118ce5fabfbdb190620de236b4f5a4b8dc0119020ae929696caad127c6e'
          '973062ffb1f7bdbf4e357ea40bf8b884603e5f071215eeb0669dd619ce8179a9'
          'b638c7f7c5942be857348eb1e7a0bbdf28bf8823647763bf98a01ea7ecbe5580'
          '6a8236791fbeee2defd0f8b44934111a',
          112,
        );
        final expectedSigDet = _decodeHexClean(
          'd4d610a8f24f02cc78acf029128a09ee1422f9d1d3a2b6590c66557cb3691510'
          'ca552332fb9b5162b7c16741f8854f6964aed4e41d98e2a42f76a6e7daf15ce1'
          '51d888afd304d78bc110e2eef0831765685b495505db2a542507d273dc7358ed'
          '7592a071ae280213a6adc2bf86e24300',
          112,
        );

        final skBytes = child.secretKeyBytes();
        try {
          expect(skBytes, equals(expectedSk));
        } finally {
          zeroizeBytes(skBytes);
        }
        expect(child.chainCode().toBytes(), equals(expectedCc));
        expect(childXpub.publicKeyBytes(), equals(expectedPk));
        expect(childXpub.chainCode().toBytes(), equals(expectedCc));

        final sigHedged = child.signHedged(
          digest,
          Uint8List(32)..fillRange(0, 32, 0xa5),
        );
        final sigDet = child.signDeterministic(digest);
        final sigZeroAux = child.signHedged(digest, Uint8List(32));

        expect(sigHedged.toBytes(), equals(expectedSigHedged));
        expect(sigDet.toBytes(), equals(expectedSigDet));
        expect(sigDet, equals(sigZeroAux));

        childXpub.verify(digest, sigHedged);
        childXpub.verify(digest, sigDet);
      } finally {
        child.close();
      }
    } finally {
      master.close();
    }
  });

  test('Schnorr determinism, hedging, and KeyPair roundtrip', () {
    final sk = SecretKey.fromBytes(_deterministicSkBytes(37, 13, 0x2a));
    final kp = KeyPair.fromSecretKey(sk);
    try {
      final kpSk = kp.secretKey();
      try {
        expect(kpSk, equals(sk));
      } finally {
        kpSk.close();
      }
      expect(kp.publicKey(), equals(sk.publicKey()));

      final digest = _fillPattern(32, 29, 7);
      final auxA = _fillPattern(32, 17, 5);
      final auxB = _fillPattern(32, 89, 23);

      final sDet1 = sign(sk, digest);
      final sDet2 = kp.signDeterministic(digest);
      final sZero = kp.signHedged(digest, Uint8List(32));
      expect(sDet1, equals(sDet2));
      expect(sDet1, equals(sZero));

      final sA1 = kp.signHedged(digest, auxA);
      final sA2 = sign(sk, digest, auxRand: auxA);
      final sB = kp.signHedged(digest, auxB);
      expect(sA1, equals(sA2));
      expect(sDet1 == sA1, isFalse);
      expect(sA1 == sB, isFalse);

      for (final sig in [sDet1, sA1, sB]) {
        kp.verify(digest, sig);
        verify(kp.publicKey(), digest, sig);
        verifyRaw(kp.publicKey().toBytes(), digest, sig.toBytes());
      }
    } finally {
      kp.close();
      sk.close();
    }
  });

  test('Schnorr boundary keys, malleability, and single-bit flips', () {
    final digest = _fillPattern(32, 41, 9);
    final aux = _fillPattern(32, 53, 11);

    for (final badSk in <Uint8List>[
      Uint8List(56),
      _scalarL,
      _scalarLPlus1,
      _scalarPow446,
      Uint8List(56)..fillRange(0, 56, 0xff),
    ]) {
      expect(
        () => SecretKey.fromBytes(badSk),
        throwsA(isA<InvalidSecretKeyException>()),
      );
      expect(
        () => KeyPair.fromBytes(badSk),
        throwsA(isA<InvalidSecretKeyException>()),
      );
    }

    final oneBytes = Uint8List(56)..[0] = 1;
    for (final extreme in <Uint8List>[oneBytes, _scalarLMinus1]) {
      final sk = SecretKey.fromBytes(extreme);
      try {
        final pk = sk.publicKey();
        final sigD = sk.signDeterministic(digest);
        final sigH = sk.signHedged(digest, aux);
        pk.verify(digest, sigD);
        pk.verify(digest, sigH);
      } finally {
        sk.close();
      }
    }

    final sk = SecretKey.fromBytes(_deterministicSkBytes(71, 19, 0x2e));
    final otherSk = SecretKey.fromBytes(_deterministicSkBytes(89, 47, 0x2c));
    try {
      final pk = sk.publicKey();
      final otherPk = otherSk.publicKey();
      final sig = sk.signHedged(digest, aux);

      final genNegLsb = Element.generator().toBytes()..[0] |= 1;
      for (final badPk in <Uint8List>[
        Uint8List(56),
        _fieldP,
        _fieldPPlus1,
        Uint8List(56)..fillRange(0, 56, 0xff),
        _invalidElemNonCanonical,
        _invalidElemNegativeLsb,
        genNegLsb,
        _invalidElemNonSquare,
      ]) {
        expect(
          () => PublicKey.fromBytes(badPk),
          throwsA(isA<InvalidPublicKeyException>()),
        );
        expect(
          () => verifyRaw(badPk, digest, sig.toBytes()),
          throwsA(isA<Schnorr448InvalidPublicKeyException>()),
        );
      }

      final rNegLsb = sig.rBytes()..[0] |= 1;
      for (final badR in <Uint8List>[
        _fieldP,
        _fieldPPlus1,
        Uint8List(56)..fillRange(0, 56, 0xff),
        _invalidElemNonCanonical,
        _invalidElemNegativeLsb,
        rNegLsb,
        _invalidElemNonSquare,
      ]) {
        expect(
          () => Signature.fromComponents(badR, sig.sBytes()),
          throwsA(isA<InvalidSignatureException>()),
        );
        final raw = sig.toBytes()..setRange(0, 56, badR);
        expect(
          () => verifyRaw(pk.toBytes(), digest, raw),
          throwsA(isA<InvalidSignatureException>()),
        );
      }

      final sPlusL = _addBytes56(sig.sBytes(), _scalarL);
      for (final badS in <Uint8List>[
        _scalarL,
        _scalarLPlus1,
        sPlusL,
        _scalarPow446,
        Uint8List(56)..fillRange(0, 56, 0xff),
      ]) {
        expect(
          () => Signature.fromComponents(sig.rBytes(), badS),
          throwsA(isA<InvalidSignatureException>()),
        );
        final raw = sig.toBytes()..setRange(56, 112, badS);
        expect(
          () => verifyRaw(pk.toBytes(), digest, raw),
          throwsA(isA<InvalidSignatureException>()),
        );
      }

      final sScalar = sig.sScalar();
      final negS = -sScalar;
      final negSBytes = negS.toBytes();
      negS.close();
      sScalar.close();

      final negSSig = Signature.fromComponents(sig.rBytes(), negSBytes);
      expect(
        () => pk.verify(digest, negSSig),
        throwsA(isA<VerificationFailedException>()),
      );
      expect(
        () => otherPk.verify(digest, sig),
        throwsA(isA<VerificationFailedException>()),
      );

      for (var i = 0; i < 56; i++) {
        final flippedPk = pk.toBytes()..[i] ^= 1 << (i & 7);
        var validPk = true;
        try {
          PublicKey.validate(flippedPk);
        } on Decaf448Exception {
          validPk = false;
        }
        if (validPk) {
          expect(
            () => verifyRaw(flippedPk, digest, sig.toBytes()),
            throwsA(isA<VerificationFailedException>()),
          );
        } else {
          expect(
            () => verifyRaw(flippedPk, digest, sig.toBytes()),
            throwsA(isA<Schnorr448InvalidPublicKeyException>()),
          );
        }
      }

      for (var i = 0; i < 32; i++) {
        final flippedDigest = Uint8List.fromList(digest)..[i] ^= 1 << (i & 7);
        expect(
          () => pk.verify(flippedDigest, sig),
          throwsA(isA<VerificationFailedException>()),
        );
      }

      for (var i = 0; i < 112; i++) {
        final flippedSig = sig.toBytes()..[i] ^= 1 << (i & 7);
        var validSig = true;
        try {
          Signature.fromBytes(flippedSig);
        } on Schnorr448Exception {
          validSig = false;
        }
        if (validSig) {
          expect(
            () => verifyRaw(pk.toBytes(), digest, flippedSig),
            throwsA(isA<VerificationFailedException>()),
          );
        } else {
          expect(
            () => verifyRaw(pk.toBytes(), digest, flippedSig),
            throwsA(isA<InvalidSignatureException>()),
          );
        }
      }
    } finally {
      otherSk.close();
      sk.close();
    }
  });

  test(
    'BIP-32 seed bounds, ChildIndex parsing, paths, tweaking, and close',
    () {
      final seed = _fillPattern(128, 67, 13);
      for (final shortLen in const [0, 1, 15]) {
        expect(
          () => masterFromSeed(seed.sublist(0, shortLen)),
          throwsA(isA<InvalidSeedException>()),
        );
      }

      final m16 = masterFromSeed(seed.sublist(0, 16));
      final m64 = masterFromSeed(seed.sublist(0, 64));
      try {
        expect(m16 == m64, isFalse);

        expect(
          () => ChildIndex.normal(hardenedBit),
          throwsA(isA<InvalidChildIndexException>()),
        );
        expect(
          () => ChildIndex.hardened(hardenedBit),
          throwsA(isA<InvalidChildIndexException>()),
        );

        final h44 = ChildIndex.hardened(44);
        expect(h44.isHardened, isTrue);
        expect(h44.index, 44);
        expect(h44.toRaw(), hardenedBit | 44);
        expect(h44.toString(), "44'");
        expect(ChildIndex.parse("44'"), equals(h44));
        expect(ChildIndex.parse('44h'), equals(h44));
        expect(ChildIndex.parse('44H'), equals(h44));

        for (final badIdx in const [
          '',
          "'",
          'h',
          '+7',
          '-1',
          '2147483648',
          "2147483648'",
          '44x',
        ]) {
          expect(
            () => ChildIndex.parse(badIdx),
            throwsA(isA<InvalidChildIndexException>()),
          );
        }

        final acctXprv = m64.derivePathStr("m/44'/0'/0'");
        final acctXpub = acctXprv.toExtendedPublic();
        try {
          expect(acctXpub.derivePathStr('M'), equals(acctXpub));
          expect(
            () => acctXpub.deriveChildRaw(hardenedBit),
            throwsA(isA<HardenedPublicDerivationException>()),
          );
          expect(
            () => acctXpub.derivePathStr("0'/7"),
            throwsA(isA<HardenedPublicDerivationException>()),
          );

          final leafPrv = acctXprv.derivePathStr('0/7/42');
          final leafPub = acctXpub.derivePathStr('0/7/42');
          try {
            expect(leafPrv.toExtendedPublic(), equals(leafPub));
          } finally {
            leafPrv.close();
          }
        } finally {
          acctXprv.close();
        }
      } finally {
        m16.close();
        m64.close();
      }

      // Serialization, redaction, and close() invalidation.
      final xprv = masterFromSeed(_fillPattern(32, 97, 29));
      expect(xprv.toString(), 'ExtendedSecretKey([REDACTED])');
      final xpub = xprv.toExtendedPublic();
      expect(ExtendedPublicKey.fromHex(xpub.toHexUpper()), equals(xpub));
      final xprvCopy = ExtendedSecretKey.fromHex(xprv.toHexUpper());
      expect(xprvCopy, equals(xprv));
      xprvCopy.close();

      xprv.close();
      expect(xprv.isClosed, isTrue);
      expect(xprv.toString(), 'ExtendedSecretKey([ZEROIZED])');
      expect(
        () => xprv.toBytes(),
        throwsA(isA<Schnorr448InvalidSecretKeyException>()),
      );
    },
  );
}
