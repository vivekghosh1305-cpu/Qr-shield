import 'package:flutter_test/flutter_test.dart';
import 'package:mobile_scanner/mobile_scanner.dart';
import 'package:qrshield/features/scanner/scanner_service.dart';
import 'package:qrshield/shared/models/decoded_qr.dart';

void main() {
  final fixedTime = DateTime(2026, 12, 19, 10, 0);

  test('returns success for a single valid QR payload', () {
    final service = QrScannerService(clock: () => fixedTime);
    const capture = BarcodeCapture(
      barcodes: <Barcode>[
        Barcode(
          rawValue: 'https://example.com/safe-sample',
          format: BarcodeFormat.qrCode,
        ),
      ],
    );

    final result = service.decodeCapture(capture, source: QrSource.camera);

    expect(result.isSuccess, isTrue);
    expect(result.decodedQr!.rawPayload, 'https://example.com/safe-sample');
    expect(result.decodedQr!.source, QrSource.camera);
    expect(result.decodedQr!.decodedAt, fixedTime);
    expect(result.decodedQr!.hasMultipleCodes, isFalse);
  });

  test('returns noQrFound for null or empty capture', () {
    final service = QrScannerService();

    expect(
      service.decodeCapture(null, source: QrSource.gallery).status,
      QrDecodeStatus.noQrFound,
    );
    expect(
      service
          .decodeCapture(const BarcodeCapture(), source: QrSource.gallery)
          .status,
      QrDecodeStatus.noQrFound,
    );
  });

  test('preserves and deduplicates multiple QR payloads', () {
    final service = QrScannerService(clock: () => fixedTime);
    const capture = BarcodeCapture(
      barcodes: <Barcode>[
        Barcode(rawValue: 'https://example.com/one'),
        Barcode(rawValue: 'https://example.com/one'),
        Barcode(rawValue: 'plain text payload'),
      ],
    );

    final result = service.decodeCapture(capture, source: QrSource.gallery);

    expect(result.isSuccess, isTrue);
    expect(result.decodedQr!.hasMultipleCodes, isTrue);
    expect(result.decodedQr!.allPayloads, <String>[
      'https://example.com/one',
      'plain text payload',
    ]);
  });

  test('returns noQrFound when barcodes contain only empty values', () {
    final service = QrScannerService();
    const capture = BarcodeCapture(
      barcodes: <Barcode>[
        Barcode(rawValue: ''),
        Barcode(rawValue: null),
      ],
    );

    final result = service.decodeCapture(capture, source: QrSource.camera);
    expect(result.status, QrDecodeStatus.noQrFound);
  });

  test('returns unsupportedPlatform when analyzer throws UnsupportedError', () async {
    final service = QrScannerService(
      analyzeImageFn: (_) => throw UnsupportedError('simulator'),
    );

    final result = await service.decodeImagePath('/tmp/sample.png');
    expect(result.status, QrDecodeStatus.unsupportedPlatform);
  });

  test('returns unreadableImage when analyzer throws barcode exception', () async {
    final service = QrScannerService(
      analyzeImageFn: (_) => throw MobileScannerBarcodeException('bad image'),
    );

    final result = await service.decodeImagePath('/tmp/bad.png');
    expect(result.status, QrDecodeStatus.unreadableImage);
  });
}
