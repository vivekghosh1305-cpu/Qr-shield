/// Source from which a QR code payload was obtained.
enum QrSource {
  camera('camera'),
  gallery('gallery');

  const QrSource(this.apiValue);

  final String apiValue;

  String get displayLabel => switch (this) {
    QrSource.camera => 'Camera Scan',
    QrSource.gallery => 'Gallery Image',
  };
}

/// Immutable representation of a decoded QR payload.
///
/// Always preserve [rawPayload] verbatim for display before any user action.
/// Never auto-open or execute its contents.
class DecodedQr {
  const DecodedQr({
    required this.rawPayload,
    required this.source,
    required this.decodedAt,
    this.allPayloads = const <String>[],
  });

  final String rawPayload;
  final QrSource source;
  final DateTime decodedAt;
  final List<String> allPayloads;

  bool get hasMultipleCodes => allPayloads.length > 1;
}

/// Outcome returned by [QrScannerService] without throwing on expected cases.
enum QrDecodeStatus {
  success,
  cancelled,
  noQrFound,
  unreadableImage,
  unsupportedPlatform,
}

class QrDecodeResult {
  const QrDecodeResult({
    required this.status,
    this.decodedQr,
    this.message,
  });

  const QrDecodeResult.success(DecodedQr qr)
    : this(status: QrDecodeStatus.success, decodedQr: qr);

  const QrDecodeResult.cancelled() : this(status: QrDecodeStatus.cancelled);

  const QrDecodeResult.noQrFound([String? message])
    : this(
        status: QrDecodeStatus.noQrFound,
        message: message ?? 'No QR code was detected in the selected image.',
      );

  const QrDecodeResult.unreadableImage([String? message])
    : this(
        status: QrDecodeStatus.unreadableImage,
        message:
            message ??
            'The selected image could not be read. Try a clearer photo.',
      );

  const QrDecodeResult.unsupportedPlatform([String? message])
    : this(
        status: QrDecodeStatus.unsupportedPlatform,
        message:
            message ??
            'Image QR decoding is not supported on this device/simulator. '
                'Test on a physical iPhone or Android device.',
      );

  final QrDecodeStatus status;
  final DecodedQr? decodedQr;
  final String? message;

  bool get isSuccess => status == QrDecodeStatus.success && decodedQr != null;
}
