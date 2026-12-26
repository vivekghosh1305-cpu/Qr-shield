import 'package:image_picker/image_picker.dart';
import 'package:mobile_scanner/mobile_scanner.dart';

import '../../shared/models/decoded_qr.dart';

/// Isolated QR decoding service.
///
/// Responsibility: extract raw QR payloads only. It must never navigate to,
/// fetch, or execute any decoded content.
class QrScannerService {
  QrScannerService({
    ImagePicker? imagePicker,
    this._analyzeImageFn,
    DateTime Function()? clock,
  }) : _imagePicker = imagePicker ?? ImagePicker(),
       _clock = clock ?? DateTime.now;

  final ImagePicker _imagePicker;
  final Future<BarcodeCapture?> Function(String path)? _analyzeImageFn;
  final DateTime Function() _clock;

  /// Extracts unique non-empty raw QR payloads from a [BarcodeCapture].
  ///
  /// Returns [QrDecodeStatus.noQrFound] if no valid raw payload is present.
  QrDecodeResult decodeCapture(
    BarcodeCapture? capture, {
    required QrSource source,
  }) {
    if (capture == null || capture.barcodes.isEmpty) {
      return const QrDecodeResult.noQrFound();
    }

    final payloads = extractRawPayloads(capture.barcodes);
    if (payloads.isEmpty) {
      return const QrDecodeResult.noQrFound(
        'A barcode was detected, but it contained no readable QR text.',
      );
    }

    return QrDecodeResult.success(
      DecodedQr(
        rawPayload: payloads.first,
        source: source,
        decodedAt: _clock(),
        allPayloads: payloads,
      ),
    );
  }

  /// Deduplicates and trims empty values while preserving the exact raw text.
  List<String> extractRawPayloads(List<Barcode> barcodes) {
    final seen = <String>{};
    final result = <String>[];

    for (final barcode in barcodes) {
      final raw = barcode.rawValue;
      if (raw == null || raw.isEmpty) {
        continue;
      }
      if (seen.add(raw)) {
        result.add(raw);
      }
    }
    return result;
  }

  /// Opens the photo library and decodes QR code(s) from the selected image.
  Future<QrDecodeResult> pickAndDecodeImage({
    MobileScannerController? controller,
  }) async {
    final XFile? image;
    try {
      image = await _imagePicker.pickImage(source: ImageSource.gallery);
    } on Exception {
      return const QrDecodeResult.unreadableImage(
        'Could not open the photo library. Please check Photos permission in '
        'Settings and try again.',
      );
    }

    if (image == null) {
      return const QrDecodeResult.cancelled();
    }

    return decodeImagePath(image.path, controller: controller);
  }

  /// Decodes QR code(s) from an image file path using [controller] or a
  /// temporary QR-only [MobileScannerController].
  Future<QrDecodeResult> decodeImagePath(
    String path, {
    MobileScannerController? controller,
  }) async {
    final ownsController = _analyzeImageFn == null && controller == null;
    final activeController =
        _analyzeImageFn == null
            ? (controller ??
                MobileScannerController(
                  formats: const <BarcodeFormat>[BarcodeFormat.qrCode],
                  autoStart: false,
                ))
            : null;

    try {
      final capture =
          _analyzeImageFn != null
              ? await _analyzeImageFn(path)
              : await activeController!.analyzeImage(
                  path,
                  formats: const <BarcodeFormat>[BarcodeFormat.qrCode],
                );
      return decodeCapture(capture, source: QrSource.gallery);
    } on UnsupportedError {
      return const QrDecodeResult.unsupportedPlatform();
    } on MobileScannerBarcodeException {
      return const QrDecodeResult.unreadableImage();
    } on Exception {
      return const QrDecodeResult.unreadableImage();
    } finally {
      if (ownsController && activeController != null) {
        await activeController.dispose();
      }
    }
  }
}
