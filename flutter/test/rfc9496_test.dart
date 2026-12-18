import 'dart:io';
import 'dart:typed_data';

import 'package:schnorr448/schnorr448.dart';
import 'package:test/test.dart';

File _locateRfcVectors() {
  final sep = Platform.pathSeparator;
  const candidates = [
    'test/fixtures/rfc9496.txt',
    'rust/schnorr448/tests/rfc9496.txt',
    'deps/decaf448.zig/tests/rfc9496.txt',
  ];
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
  throw StateError('Unable to locate rfc9496.txt');
}

List<Uint8List> _vectors(String section, int expectedCount) {
  final rows = <Uint8List>[];
  for (final rawLine in _locateRfcVectors().readAsLinesSync()) {
    final line = rawLine.trim();
    if (line.isEmpty) {
      continue;
    }
    final idx = line.indexOf(' ');
    expect(idx, greaterThan(0));
    final label = line.substring(0, idx);
    final hex = line.substring(idx + 1).trim();
    if (label == section) {
      expect(hex.length, 112);
      rows.add(decodeHex(hex));
    }
  }
  expect(rows.length, expectedCount);
  return rows;
}

List<Uint8List> _nonceEncodings(Uint8List point) {
  final g = Element.generator().toBytes();
  final first = Uint8List(112)
    ..setRange(0, 56, point)
    ..setRange(56, 112, g);
  final second = Uint8List(112)
    ..setRange(0, 56, g)
    ..setRange(56, 112, point);
  return <Uint8List>[first, second];
}

void main() {
  test('RFC 9496 B.1 multiples of generator and identity rules', () {
    final g = Element.generator();
    var sum = Element.identity();

    final vecs = _vectors('B.1', 16);
    for (var i = 0; i < vecs.length; i++) {
      final bytes = vecs[i];
      final point = Element.fromBytes(bytes);
      final scalar = Scalar.fromInt(i);
      final multiple = Element.scalarMulBase(scalar);
      scalar.close();

      expect(point, equals(sum));
      expect(multiple.toBytes(), equals(bytes));
      expect(point.isIdentity, i == 0);

      if (i == 0) {
        expect(
          () => PublicKey.fromBytes(bytes),
          throwsA(isA<Decaf448Exception>()),
        );
      } else {
        expect(PublicKey.fromBytes(bytes).toBytes(), equals(bytes));
      }

      for (final pair in _nonceEncodings(bytes)) {
        expect(AggNonce.fromBytes(pair).toBytes(), equals(pair));
        if (i == 0) {
          expect(
            () => PubNonce.fromBytes(pair),
            throwsA(isA<InvalidNonceException>()),
          );
        } else {
          expect(PubNonce.fromBytes(pair).toBytes(), equals(pair));
        }
      }
      sum = sum + g;
    }
  });

  test('RFC 9496 B.2 invalid encodings in each protocol role', () {
    final zero56 = Uint8List(56);
    for (final bad in _vectors('B.2', 21)) {
      expect(() => Element.fromBytes(bad), throwsA(isA<Decaf448Exception>()));
      expect(() => PublicKey.fromBytes(bad), throwsA(isA<Decaf448Exception>()));
      expect(
        () => Signature.fromComponents(bad, zero56),
        throwsA(isA<InvalidSignatureException>()),
      );
      for (final pair in _nonceEncodings(bad)) {
        expect(
          () => PubNonce.fromBytes(pair),
          throwsA(isA<InvalidNonceException>()),
        );
        expect(
          () => AggNonce.fromBytes(pair),
          throwsA(isA<InvalidNonceException>()),
        );
      }
    }
  });

  test('RFC 9496 B.3 encoded outputs round-trip through group operations', () {
    final g = Element.generator();
    final one = Scalar.one();
    try {
      for (final bytes in _vectors('B.3', 7)) {
        final point = Element.fromBytes(bytes);
        expect(((point + g) - g).toBytes(), equals(bytes));
        expect((point * one).toBytes(), equals(bytes));
        expect(PublicKey.fromBytes(bytes).toBytes(), equals(bytes));
      }
    } finally {
      one.close();
    }
  });

  test('Decaf448 primitives require exactly 56 bytes', () {
    for (final len in const [0, 32, 55, 57, 112]) {
      final input = Uint8List(len);
      expect(
        () => Element.fromBytes(input),
        throwsA(
          isA<InvalidLengthException>()
              .having((e) => e.expected, 'expected', 56)
              .having((e) => e.actual, 'actual', len),
        ),
      );
      expect(
        () => Scalar.fromBytes(input),
        throwsA(
          isA<InvalidLengthException>()
              .having((e) => e.expected, 'expected', 56)
              .having((e) => e.actual, 'actual', len),
        ),
      );
      expect(
        () => PublicKey.fromBytes(input),
        throwsA(
          isA<InvalidLengthException>()
              .having((e) => e.expected, 'expected', 56)
              .having((e) => e.actual, 'actual', len),
        ),
      );
    }
  });
}
