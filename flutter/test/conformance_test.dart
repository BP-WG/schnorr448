import 'dart:io';
import 'dart:typed_data';

import 'package:schnorr448/schnorr448.dart';
import 'package:test/test.dart';

BigInt _decafOrder() =>
    (BigInt.one << 446) -
    BigInt.parse(
      '13818066809895115352007386748515426880336692474882178609894547503885',
    );

Uint8List _le56Big(BigInt n) {
  assert(n >= BigInt.zero);
  final out = Uint8List(56);
  var cur = n;
  for (var i = 0; i < 56 && cur > BigInt.zero; i++) {
    out[i] = (cur & BigInt.from(0xff)).toInt();
    cur = cur >> 8;
  }
  if (cur != BigInt.zero) {
    throw ArgumentError('Scalar exceeds 56 bytes');
  }
  return out;
}

Uint8List _le56Int(int n) => _le56Big(BigInt.from(n));

Uint8List _sequenceBytes(int len, [int start = 0]) =>
    Uint8List.fromList(List<int>.generate(len, (i) => (start + i) & 0xff));

File _locateFixture(List<String> candidates) {
  final sep = Platform.pathSeparator;
  for (final rel in candidates) {
    final f = File(rel.replaceAll('/', sep));
    if (f.existsSync()) {
      return f;
    }
  }
  var cur = Directory.current.absolute;
  while (true) {
    for (final rel in candidates) {
      final f = File('${cur.path}$sep${rel.replaceAll('/', sep)}');
      if (f.existsSync()) {
        return f;
      }
    }
    final parent = cur.parent;
    if (parent.path == cur.path) {
      break;
    }
    cur = parent;
  }
  throw StateError('Unable to locate test fixture among $candidates');
}

Map<String, Uint8List> _loadProfileFixtures() {
  final file = _locateFixture(const [
    'test/fixtures/profile.txt',
    'tests/profile.txt',
  ]);
  final out = <String, Uint8List>{};
  for (final rawLine in file.readAsLinesSync()) {
    final line = rawLine.trim();
    if (line.isEmpty) {
      continue;
    }
    final sep = line.indexOf(' ');
    expect(sep, greaterThan(0));
    final name = line.substring(0, sep);
    final hex = line.substring(sep + 1).trim();
    expect(out.containsKey(name), isFalse);
    out[name] = decodeHex(hex);
  }
  expect(out.length, 33);
  return out;
}

void main() {
  test(
    'all 33 profile.txt conformance fixtures match Zig and Python reference',
    () {
      final fixtures = _loadProfileFixtures();
      final verified = <String>{};
      final order = _decafOrder();

      Uint8List fixture(int len, String name) {
        final bytes = fixtures[name];
        expect(bytes, isNotNull, reason: 'Missing fixture $name');
        expect(bytes!.length, len, reason: 'Unexpected length for $name');
        verified.add(name);
        return bytes;
      }

      // 1..5 + 10: BIP-32 master, child0..child3, derived_pk
      var node = ExtendedSecretKey.masterFromSeed(_sequenceBytes(16));
      try {
        expect(node.toBytes(), equals(fixture(88, 'master')));
        const path = <int>[0x80000000, 0xffffffff, 0, 0x7fffffff];
        for (var i = 0; i < path.length; i++) {
          final index = path[i];
          final parentPub = node.toExtendedPublic();
          final next = node.deriveChildRaw(index);
          node.close();
          node = next;

          expect(node.toBytes(), equals(fixture(88, 'child$i')));
          if (index < hardenedBit) {
            final childPub = parentPub.deriveChildRaw(index);
            expect(node.toExtendedPublic(), equals(childPub));
          } else {
            expect(
              () => parentPub.deriveChildRaw(index),
              throwsA(isA<HardenedPublicDerivationException>()),
            );
          }
        }
        expect(
          node.toExtendedPublic().publicKeyBytes(),
          equals(fixture(56, 'derived_pk')),
        );
      } finally {
        node.close();
      }

      // 6..11: Schnorr known-answer vectors (`one`, `maximum`, `derived`)
      void expectSignature(
        String name,
        Uint8List skBytes,
        Uint8List digest,
        Uint8List? aux,
      ) {
        final expectedPk = fixture(56, '${name}_pk');
        final expectedSig = fixture(112, '${name}_sig');
        final sk = SecretKey.fromBytes(skBytes);
        try {
          final pk = sk.publicKey();
          expect(pk.toBytes(), equals(expectedPk));
          final sig = sk.sign(digest, auxRand: aux);
          expect(sig.toBytes(), equals(expectedSig));
          pk.verify(digest, sig);
          verifyRaw(expectedPk, digest, expectedSig);
        } finally {
          sk.close();
        }
      }

      expectSignature('one', _le56Int(1), Uint8List(32), null);
      expectSignature('one', _le56Int(1), Uint8List(32), Uint8List(32));
      expectSignature(
        'maximum',
        _le56Big(order - BigInt.one),
        _sequenceBytes(32, 0),
        _sequenceBytes(32, 32),
      );
      final child3Sk = fixture(88, 'child3').sublist(0, 56);
      expectSignature(
        'derived',
        child3Sk,
        Uint8List(32)..fillRange(0, 32, 0xa5),
        Uint8List(32)..fillRange(0, 32, 0x5a),
      );
      zeroizeBytes(child3Sk);

      // 12..33: MuSig2* key aggregation, multi-tweak BIP-32 derivation, all nonce modes, partial & aggregate sigs
      final signerSecretBytes = <Uint8List>[
        _le56Int(3),
        _le56Int(3),
        _le56Big(BigInt.one << 445),
        _le56Int(11),
      ];
      final signerKeys = signerSecretBytes.map(SecretKey.fromBytes).toList();
      try {
        final keys = signerKeys.map((sk) => sk.publicKey()).toList();

        final allEqual = keyAgg([keys[0], keys[0], keys[0]]);
        expect(allEqual.secondKeyBytes(), equals(_le56Int(0)));
        expect(
          allEqual.aggregatePublicKey().toBytes(),
          equals(fixture(56, 'equal_keys')),
        );

        final repeated = keyAgg([keys[0], keys[3], keys[3]]);
        expect(repeated.secondKeyBytes(), equals(keys[3].toBytes()));
        expect(
          repeated.aggregatePublicKey().toBytes(),
          equals(fixture(56, 'repeated_second')),
        );

        var ctx = keyAgg(keys);
        expect(ctx.secondKeyBytes(), equals(keys[2].toBytes()));
        expect(ctx.keyaggListHash(), equals(fixture(32, 'keys_hash')));
        expect(
          ctx.aggregatePublicKey().toBytes(),
          equals(fixture(56, 'untweaked')),
        );

        final t1 = Tweak.fromBytes(_le56Big(order - BigInt.one));
        final t2 = Tweak.fromBytes(_le56Int(8));
        try {
          ctx = ctx.applyTweak(t1).applyTweak(t2);
          final tacc = ctx.tweakAcc();
          try {
            expect(tacc.toBytes(), equals(_le56Int(7)));
          } finally {
            tacc.close();
          }

          final parentXpub = ExtendedPublicKey.fromParts(
            ctx.aggregatePublicKey(),
            ChainCode.fromBytes(Uint8List(32)..fillRange(0, 32, 0x5a)),
          );
          final (childXpub, childTweak) = deriveChildPublicRawWithTweak(
            parentXpub,
            0x01020304,
          );
          try {
            expect(childTweak.toBytes(), equals(fixture(56, 'child_tweak')));
            expect(
              childXpub.chainCode().toBytes(),
              equals(fixture(32, 'child_chain')),
            );
            ctx = ctx.applyTweak(childTweak);
          } finally {
            childTweak.close();
          }

          final tacc2 = ctx.tweakAcc();
          try {
            expect(tacc2.toBytes(), equals(fixture(56, 'tweak_sum')));
          } finally {
            tacc2.close();
          }
          expect(
            ctx.aggregatePublicKey().toBytes(),
            equals(fixture(56, 'aggregate')),
          );
          expect(childXpub.publicKey(), equals(ctx.aggregatePublicKey()));

          final digest = _sequenceBytes(32, 0);
          final extra257 = _sequenceBytes(257, 0);
          final extraCtxNul = Uint8List.fromList(const [
            0x63,
            0x74,
            0x78,
            0x00,
          ]);

          final (sn0, pn0) = nonceGen(_sequenceBytes(32, 0), keys[0]);
          final (sn1, pn1) = nonceGen(
            _sequenceBytes(32, 32),
            keys[1],
            NonceGenOptions(
              seckey: signerKeys[1],
              aggPubkey: ctx.aggregatePublicKey(),
              digest: digest,
              extraIn: extra257,
            ),
          );
          final (sn2, pn2) = counterNonceGen(
            0x0102030405060708,
            signerKeys[2],
            keys[2],
            aggPubkey: ctx.aggregatePublicKey(),
            digest: digest,
            extraIn: extraCtxNul,
          );

          try {
            final others = nonceAgg([pn0, pn1, pn2]);
            expect(others.toBytes(), equals(fixture(112, 'others')));

            final t3 = Tweak.fromBytes(fixture(56, 'child_tweak'));
            final (PubNonce pn3, PartialSignature psig3) = (() {
              try {
                return deterministicSign(
                  signerKeys[3],
                  others,
                  keys,
                  tweaks: [t1, t2, t3],
                  digest: digest,
                  auxRand: null,
                );
              } finally {
                t3.close();
              }
            })();

            final nonces = <PubNonce>[pn0, pn1, pn2, pn3];
            for (var i = 0; i < 4; i++) {
              expect(nonces[i].toBytes(), equals(fixture(112, 'pubnonce$i')));
            }

            final agg = nonceAgg(nonces);
            expect(agg.toBytes(), equals(fixture(112, 'aggnonce')));

            final session = sessionInit(ctx, agg, digest);
            expect(
              session.nonceCoeffBytes(),
              equals(fixture(56, 'nonce_coeff')),
            );
            expect(
              session.finalNonce().toBytes(),
              equals(fixture(56, 'final_nonce')),
            );
            expect(session.challengeBytes(), equals(fixture(56, 'challenge')));

            final parts = <PartialSignature>[
              session.partialSign(sn0, signerKeys[0]),
              session.partialSign(sn1, signerKeys[1]),
              session.partialSign(sn2, signerKeys[2]),
              psig3,
            ];
            for (var i = 0; i < 4; i++) {
              expect(parts[i].toBytes(), equals(fixture(56, 'partial$i')));
              session.partialVerify(parts[i], nonces[i], keys[i]);
            }

            final sig = session.aggregatePartialSigs(parts);
            expect(sig.toBytes(), equals(fixture(112, 'aggregate_sig')));
            ctx.aggregatePublicKey().verify(digest, sig);
          } finally {
            sn0.close();
            sn1.close();
            sn2.close();
          }
        } finally {
          t1.close();
          t2.close();
        }
      } finally {
        for (final sk in signerKeys) {
          sk.close();
        }
      }

      expect(verified.length, 33);
    },
  );
}
