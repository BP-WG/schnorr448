import 'dart:typed_data';

import 'package:schnorr448/schnorr448.dart';
import 'package:test/test.dart';

List<(SecretKey, PublicKey)> _makeSigners(int count, int tag) {
  final out = <(SecretKey, PublicKey)>[];
  for (var i = 0; i < count; i++) {
    final seed = Uint8List.fromList(
      List<int>.generate(32, (j) => (j * 37 + i * 13 + tag) & 0xff),
    );
    final xprv = ExtendedSecretKey.masterFromSeed(seed);
    final sk = xprv.secretKey();
    xprv.close();
    out.add((sk, sk.publicKey()));
  }
  return out;
}

void _closeSigners(List<(SecretKey, PublicKey)> signers) {
  for (final (sk, _) in signers) {
    sk.close();
  }
}

Uint8List _fillPattern(int len, int mul, int bias) =>
    Uint8List.fromList(List<int>.generate(len, (i) => (i * mul + bias) & 0xff));

Signature _runStandardSession(
  List<(SecretKey, PublicKey)> signers,
  KeyAggContext ctx,
  Uint8List digest,
  int sessionTag,
) {
  final secnonces = <SecNonce>[];
  final pubnonces = <PubNonce>[];
  try {
    for (var i = 0; i < signers.length; i++) {
      final (sk, pk) = signers[i];
      final (sn, pn) = nonceGen(
        _fillPattern(32, (23 + i) & 0xff, sessionTag),
        pk,
        NonceGenOptions(
          seckey: sk,
          aggPubkey: ctx.aggregatePublicKey(),
          digest: digest,
          extraIn: Uint8List.fromList([sessionTag & 0xff, i & 0xff]),
        ),
      );
      secnonces.add(sn);
      pubnonces.add(pn);
    }
    final aggnonce = nonceAgg(pubnonces);
    final session = sessionInit(ctx, aggnonce, digest);
    final psigs = <PartialSignature>[];
    for (var i = 0; i < signers.length; i++) {
      final (sk, pk) = signers[i];
      final psig = session.partialSign(secnonces[i], sk);
      session.partialVerify(psig, pubnonces[i], pk);
      psigs.add(psig);
    }
    final sig = session.aggregatePartialSigs(psigs);
    ctx.aggregatePublicKey().verify(digest, sig);
    return sig;
  } finally {
    for (final sn in secnonces) {
      sn.close();
    }
  }
}

void main() {
  test('2-of-2 roundtrip and SecNonce redaction', () {
    final x0 = masterFromSeed(
      Uint8List.fromList('unit-musig2-signer-0-seed-0001'.codeUnits),
    );
    final sk0 = x0.secretKey();
    x0.close();
    final x1 = masterFromSeed(
      Uint8List.fromList('unit-musig2-signer-1-seed-0002'.codeUnits),
    );
    final sk1 = x1.secretKey();
    x1.close();

    try {
      final pks = <PublicKey>[sk0.publicKey(), sk1.publicKey()];
      final ctx = KeyAggContext.aggregate(pks);
      final digest = Uint8List(32)..fillRange(0, 32, 0x5a);

      final (sn0, pn0) = nonceGen(
        Uint8List(32)..fillRange(0, 32, 0x11),
        pks[0],
        NonceGenOptions(
          seckey: sk0,
          aggPubkey: ctx.aggregatePublicKey(),
          digest: digest,
          extraIn: Uint8List.fromList('unit'.codeUnits),
        ),
      );
      expect(sn0.publicKey(), equals(pks[0]));
      expect(sn0.toString(), 'SecNonce([REDACTED])');

      final (sn1, pn1) = counterNonceGen(
        1,
        sk1,
        pks[1],
        aggPubkey: ctx.aggregatePublicKey(),
        digest: digest,
      );

      final aggnonce = nonceAgg([pn0, pn1]);
      final session = ctx.startSession(aggnonce, digest);
      final psig0 = session.partialSign(sn0, sk0);
      final psig1 = session.partialSign(sn1, sk1);
      expect(sn0.isClosed, isTrue);
      expect(sn0.toString(), 'SecNonce([ZEROIZED])');

      session.partialVerify(psig0, pn0, pks[0]);
      session.partialVerify(psig1, pn1, pks[1]);
      final sig = session.aggregatePartialSigs([psig0, psig1]);
      ctx.aggregatePublicKey().verify(digest, sig);
    } finally {
      sk0.close();
      sk1.close();
    }
  });

  test('n-of-n flows, sortPubkeys, and BIP-32 aggregate key tweaking', () {
    final digest = _fillPattern(32, 41, 7);
    for (final n in const [1, 2, 3, 5]) {
      final signers = _makeSigners(n, n * 11);
      try {
        final pks = signers.map((s) => s.$2).toList();
        sortPubkeys(pks);
        signers.sort((a, b) => a.$2.compareTo(b.$2));
        final ctx = keyAgg(pks);
        _runStandardSession(signers, ctx, digest, n);
      } finally {
        _closeSigners(signers);
      }
    }

    final signers = _makeSigners(3, 0x31);
    try {
      signers.sort((a, b) => a.$2.compareTo(b.$2));
      final pks = signers.map((s) => s.$2).toList();
      var curCtx = keyAgg(pks);
      var curXpub = ExtendedPublicKey.fromParts(
        curCtx.aggregatePublicKey(),
        ChainCode.fromBytes(_fillPattern(32, 53, 19)),
      );
      final xpub0 = curXpub;

      for (final idx in const [0, 7, 42]) {
        final plainChild = curXpub.deriveChildRaw(idx);
        final (childXpub, tw) = curXpub.deriveChildRawWithTweak(idx);
        try {
          expect(childXpub, equals(plainChild));
          curCtx = curCtx.applyTweak(tw);
          expect(curCtx.aggregatePublicKey(), equals(childXpub.publicKey()));
          curXpub = childXpub;
        } finally {
          tw.close();
        }
      }

      final sig = _runStandardSession(signers, curCtx, digest, 0x99);
      curXpub.verify(digest, sig);
      expect(
        () => xpub0.verify(digest, sig),
        throwsA(isA<VerificationFailedException>()),
      );
    } finally {
      _closeSigners(signers);
    }
  });

  test('duplicate keys, deterministicSign, infinity fallback, and single-use SecNonce', () {
    final signers = _makeSigners(3, 0x77);
    final tw = Tweak.fromBytesWide(_fillPattern(112, 67, 17));
    try {
      signers.sort((a, b) => a.$2.compareTo(b.$2));
      final pks = signers.map((s) => s.$2).toList();
      final digest = _fillPattern(32, 29, 3);
      final ctx = keyAgg(pks);

      // Duplicate keys tweaked & untweaked.
      final dupSigners = [signers[0], signers[0], signers[1]];
      final dupCtx = keyAgg(dupSigners.map((s) => s.$2).toList());
      _runStandardSession(dupSigners, dupCtx, digest, 1);
      _runStandardSession(dupSigners, dupCtx.applyTweak(tw), digest, 2);

      // CounterNonceGen + DeterministicSign.
      const ctr = 0x0102030405060708;
      final expectedRand = Uint8List(32);
      ByteData.sublistView(expectedRand).setUint64(24, ctr, Endian.big);

      final (snCtr, pnCtr) = counterNonceGen(
        ctr,
        signers[0].$1,
        signers[0].$2,
        aggPubkey: ctx.aggregatePublicKey(),
        digest: digest,
        extraIn: Uint8List.fromList('ctr'.codeUnits),
      );
      final (snRef, pnRef) = nonceGen(
        expectedRand,
        signers[0].$2,
        NonceGenOptions(
          seckey: signers[0].$1,
          aggPubkey: ctx.aggregatePublicKey(),
          digest: digest,
          extraIn: Uint8List.fromList('ctr'.codeUnits),
        ),
      );
      snRef.close();
      expect(pnCtr, equals(pnRef));

      final (sn1, pn1) = counterNonceGen(
        ctr + 1,
        signers[1].$1,
        signers[1].$2,
        aggPubkey: ctx.aggregatePublicKey(),
        digest: digest,
      );
      final aggOther = nonceAgg([pnCtr, pn1]);
      final (pn2, psig2) = deterministicSign(
        signers[2].$1,
        aggOther,
        pks,
        digest: digest,
        auxRand: _fillPattern(32, 59, 9),
      );
      final aggnonce = nonceAgg([pnCtr, pn1, pn2]);
      final ses = ctx.startSession(aggnonce, digest);
      final psig0 = ses.partialSign(snCtr, signers[0].$1);
      final psig1 = ses.partialSign(sn1, signers[1].$1);
      final sig = ses.aggregatePartialSigs([psig0, psig1, psig2]);
      ctx.aggregatePublicKey().verify(digest, sig);

      // Cancelling PubNonces -> identity AggNonce -> finalNonce falls back to G.
      final pnBytes = pn2.toBytes();
      final r1 = Element.fromBytes(pnBytes.sublist(0, 56));
      final r2 = Element.fromBytes(pnBytes.sublist(56, 112));
      final negPnBytes = Uint8List(112)
        ..setRange(0, 56, (-r1).toBytes())
        ..setRange(56, 112, (-r2).toBytes());
      final negPn = PubNonce.fromBytes(negPnBytes);
      final cancelledAgg = nonceAgg([pn2, negPn]);
      expect(cancelledAgg.toBytes(), equals(Uint8List(112)));
      final infSession = ctx.startSession(cancelledAgg, digest);
      expect(
        infSession.finalNonce().toBytes(),
        equals(Element.generator().toBytes()),
      );

      // Single-use SecNonce enforcement on success, error, and close().
      final (snUse, pnUse) = nonceGen(
        Uint8List(32)..fillRange(0, 32, 0x51),
        signers[0].$2,
      );
      final (snOther, pnOther) = nonceGen(
        Uint8List(32)..fillRange(0, 32, 0x52),
        signers[1].$2,
      );
      try {
        final sesUse = keyAgg([signers[0].$2, signers[1].$2])
            .startSession(nonceAgg([pnUse, pnOther]), digest);
        sesUse.partialSign(snUse, signers[0].$1);
        expect(
          () => sesUse.partialSign(snUse, signers[0].$1),
          throwsA(isA<InvalidNonceException>()),
        );

        final (snMismatch, _) = nonceGen(
          Uint8List(32)..fillRange(0, 32, 0x53),
          signers[0].$2,
        );
        expect(
          () => sesUse.partialSign(snMismatch, signers[1].$1),
          throwsA(isA<InvalidNonceException>()),
        );
        expect(
          () => sesUse.partialSign(snMismatch, signers[0].$1),
          throwsA(isA<InvalidNonceException>()),
        );

        final (snClosed, _) = nonceGen(
          Uint8List(32)..fillRange(0, 32, 0x54),
          signers[0].$2,
        );
        snClosed.close();
        snClosed.close();
        expect(
          () => sesUse.partialSign(snClosed, signers[0].$1),
          throwsA(isA<InvalidNonceException>()),
        );
      } finally {
        snOther.close();
      }
    } finally {
      tw.close();
      _closeSigners(signers);
    }
  });
}
