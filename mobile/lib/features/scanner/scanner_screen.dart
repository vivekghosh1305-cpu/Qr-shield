import 'package:material_ui/material_ui.dart';
import 'package:mobile_scanner/mobile_scanner.dart';

import '../../core/networking/analysis_api_client.dart';
import '../../shared/models/decoded_qr.dart';
import '../history/scan_history_repository.dart';
import '../preview/payload_preview_screen.dart';
import 'scanner_service.dart';

/// Live camera QR scanner screen with gallery import fallback.
///
/// Decoded payloads are always routed to [PayloadPreviewScreen] and never
/// opened automatically.
class ScannerScreen extends StatefulWidget {
  const ScannerScreen({
    super.key,
    this.scannerService,
    this.apiClient,
    this.historyRepository,
  });

  final QrScannerService? scannerService;
  final AnalysisApiClient? apiClient;
  final ScanHistoryRepository? historyRepository;

  @override
  State<ScannerScreen> createState() => _ScannerScreenState();
}

class _ScannerScreenState extends State<ScannerScreen> {
  late final QrScannerService _scannerService;
  late final MobileScannerController _controller;

  bool _isHandlingResult = false;
  bool _isImportingImage = false;

  @override
  void initState() {
    super.initState();
    _scannerService = widget.scannerService ?? QrScannerService();
    _controller = MobileScannerController(
      formats: const <BarcodeFormat>[BarcodeFormat.qrCode],
      detectionSpeed: DetectionSpeed.noDuplicates,
    );
  }

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  Future<void> _openPreview(DecodedQr decodedQr) async {
    await _controller.stop();
    if (!mounted) {
      return;
    }
    await Navigator.of(context).push(
      MaterialPageRoute<void>(
        builder:
            (_) => PayloadPreviewScreen(
              decodedQr: decodedQr,
              apiClient: widget.apiClient,
              historyRepository: widget.historyRepository,
            ),
      ),
    );
    if (mounted) {
      await _controller.start();
    }
  }

  Future<void> _onDetect(BarcodeCapture capture) async {
    if (_isHandlingResult || _isImportingImage) {
      return;
    }

    final result = _scannerService.decodeCapture(
      capture,
      source: QrSource.camera,
    );
    if (!result.isSuccess) {
      return;
    }

    _isHandlingResult = true;
    try {
      await _openPreview(result.decodedQr!);
    } finally {
      _isHandlingResult = false;
    }
  }

  Future<void> _importFromGallery() async {
    if (_isImportingImage || _isHandlingResult) {
      return;
    }

    setState(() => _isImportingImage = true);
    try {
      final result = await _scannerService.pickAndDecodeImage(
        controller: _controller,
      );
      if (!mounted) {
        return;
      }

      if (result.isSuccess) {
        _isHandlingResult = true;
        try {
          await _openPreview(result.decodedQr!);
        } finally {
          _isHandlingResult = false;
        }
        return;
      }

      if (result.status != QrDecodeStatus.cancelled && result.message != null) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(result.message!)),
        );
      }
    } finally {
      if (mounted) {
        setState(() => _isImportingImage = false);
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('Scan QR Code'),
        actions: [
          ValueListenableBuilder<MobileScannerState>(
            valueListenable: _controller,
            builder: (context, state, _) {
              final isOn = state.torchState == TorchState.on;
              final unavailable = state.torchState == TorchState.unavailable;
              return IconButton(
                tooltip: 'Toggle flashlight',
                onPressed: unavailable ? null : _controller.toggleTorch,
                icon: Icon(
                  isOn ? Icons.flash_on_rounded : Icons.flash_off_rounded,
                ),
              );
            },
          ),
          IconButton(
            tooltip: 'Switch camera',
            onPressed: _controller.switchCamera,
            icon: const Icon(Icons.cameraswitch_rounded),
          ),
        ],
      ),
      body: Stack(
        fit: StackFit.expand,
        children: [
          MobileScanner(
            controller: _controller,
            onDetect: _onDetect,
            errorBuilder: (context, error) {
              return _ScannerErrorView(
                error: error,
                onImportGallery: _importFromGallery,
              );
            },
          ),
          const _ScanFrameOverlay(),
          Positioned(
            left: 20,
            right: 20,
            bottom: 28,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                Container(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 14,
                    vertical: 10,
                  ),
                  decoration: BoxDecoration(
                    color: Colors.black.withValues(alpha: 0.65),
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: const Text(
                    'Point at a QR code. QRShield will preview its contents '
                    'safely without opening links.',
                    textAlign: TextAlign.center,
                    style: TextStyle(color: Colors.white),
                  ),
                ),
                const SizedBox(height: 12),
                FilledButton.tonalIcon(
                  onPressed: _isImportingImage ? null : _importFromGallery,
                  icon:
                      _isImportingImage
                          ? const SizedBox(
                              width: 18,
                              height: 18,
                              child: CircularProgressIndicator(strokeWidth: 2),
                            )
                          : const Icon(Icons.photo_library_outlined),
                  label: const Text('Import QR from Gallery'),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class _ScanFrameOverlay extends StatelessWidget {
  const _ScanFrameOverlay();

  @override
  Widget build(BuildContext context) {
    return IgnorePointer(
      child: Center(
        child: Container(
          width: 240,
          height: 240,
          decoration: BoxDecoration(
            border: Border.all(color: Colors.white, width: 3),
            borderRadius: BorderRadius.circular(20),
          ),
        ),
      ),
    );
  }
}

class _ScannerErrorView extends StatelessWidget {
  const _ScannerErrorView({
    required this.error,
    required this.onImportGallery,
  });

  final MobileScannerException error;
  final VoidCallback onImportGallery;

  @override
  Widget build(BuildContext context) {
    final isPermissionError =
        error.errorCode == MobileScannerErrorCode.permissionDenied;
    final message =
        isPermissionError
            ? 'Camera permission is denied. Enable Camera access for QRShield '
                'in iPhone Settings, or import a QR image from your gallery.'
            : 'Camera could not start (${error.errorCode.name}). '
                'You can still import a QR image from your gallery on a '
                'supported device.';

    return Center(
      child: Padding(
        padding: const EdgeInsets.all(24),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            const Icon(Icons.videocam_off_outlined, size: 52),
            const SizedBox(height: 12),
            Text(
              message,
              textAlign: TextAlign.center,
              style: Theme.of(context).textTheme.bodyLarge,
            ),
            const SizedBox(height: 20),
            FilledButton.icon(
              onPressed: onImportGallery,
              icon: const Icon(Icons.photo_library_outlined),
              label: const Text('Import from Gallery'),
            ),
          ],
        ),
      ),
    );
  }
}
