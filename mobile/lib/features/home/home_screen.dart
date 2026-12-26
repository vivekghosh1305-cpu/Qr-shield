import 'package:material_ui/material_ui.dart';

import '../../core/config/app_config.dart';
import '../../core/networking/analysis_api_client.dart';
import '../../shared/models/decoded_qr.dart';
import '../../shared/widgets/safety_notice_banner.dart';
import '../history/history_screen.dart';
import '../history/scan_history_repository.dart';
import '../preview/payload_preview_screen.dart';
import '../scanner/scanner_screen.dart';
import '../scanner/scanner_service.dart';

/// Landing screen providing explicit camera scan, gallery import, and server settings.
class HomeScreen extends StatefulWidget {
  const HomeScreen({
    super.key,
    this.scannerService,
    this.appConfig,
    this.apiClient,
    this.historyRepository,
  });

  final QrScannerService? scannerService;
  final AppConfig? appConfig;
  final AnalysisApiClient? apiClient;
  final ScanHistoryRepository? historyRepository;

  @override
  State<HomeScreen> createState() => _HomeScreenState();
}

class _HomeScreenState extends State<HomeScreen> {
  late final QrScannerService _scannerService;
  bool _isImporting = false;

  @override
  void initState() {
    super.initState();
    _scannerService = widget.scannerService ?? QrScannerService();
  }

  void _openScanner() {
    Navigator.of(context).push(
      MaterialPageRoute<void>(
        builder:
            (_) => ScannerScreen(
              scannerService: _scannerService,
              apiClient: widget.apiClient,
              historyRepository: widget.historyRepository,
            ),
      ),
    );
  }

  void _openHistory() {
    final repo = widget.historyRepository;
    if (repo == null) {
      return;
    }
    Navigator.of(context).push(
      MaterialPageRoute<void>(
        builder:
            (_) => HistoryScreen(
              repository: repo,
              apiClient: widget.apiClient,
            ),
      ),
    );
  }

  Future<void> _importFromGallery() async {
    if (_isImporting) {
      return;
    }

    setState(() => _isImporting = true);
    try {
      final result = await _scannerService.pickAndDecodeImage();
      if (!mounted) {
        return;
      }

      if (result.isSuccess) {
        await Navigator.of(context).push(
          MaterialPageRoute<void>(
            builder:
                (_) => PayloadPreviewScreen(
                  decodedQr: result.decodedQr!,
                  apiClient: widget.apiClient,
                  historyRepository: widget.historyRepository,
                ),
          ),
        );
        return;
      }

      if (result.status != QrDecodeStatus.cancelled && result.message != null) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(result.message!)),
        );
      }
    } finally {
      if (mounted) {
        setState(() => _isImporting = false);
      }
    }
  }

  Future<void> _openServerSettings() async {
    final config = widget.appConfig;
    final client = widget.apiClient;
    if (config == null || client == null) {
      return;
    }

    final controller = TextEditingController(text: config.apiBaseUrl);
    String? healthMessage;
    bool checking = false;

    await showDialog<void>(
      context: context,
      builder: (dialogContext) {
        return StatefulBuilder(
          builder: (context, setDialogState) {
            return AlertDialog(
              title: const Text('Backend Server'),
              content: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  TextField(
                    controller: controller,
                    keyboardType: TextInputType.url,
                    autocorrect: false,
                    decoration: const InputDecoration(
                      labelText: 'FastAPI Base URL',
                      hintText: 'http://Viveks-MacBook-Air.local:8000',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  const SizedBox(height: 12),
                  OutlinedButton.icon(
                    onPressed:
                        checking
                            ? null
                            : () async {
                              final previous = config.apiBaseUrl;
                              config.updateApiBaseUrl(controller.text);
                              setDialogState(() {
                                checking = true;
                                healthMessage = null;
                              });
                              final ok = await client.checkHealth();
                              if (!context.mounted) {
                                return;
                              }
                              setDialogState(() {
                                checking = false;
                                healthMessage =
                                    ok
                                        ? 'Connected! FastAPI /health returned OK.'
                                        : 'Could not reach server. Make sure '
                                            'FastAPI is running on port 8000.';
                              });
                              if (!ok) {
                                config.updateApiBaseUrl(previous);
                              }
                            },
                    icon:
                        checking
                            ? const SizedBox(
                              width: 16,
                              height: 16,
                              child: CircularProgressIndicator(strokeWidth: 2),
                            )
                            : const Icon(Icons.wifi_find_rounded),
                    label: const Text('Test Connection'),
                  ),
                  if (healthMessage != null) ...[
                    const SizedBox(height: 10),
                    Text(
                      healthMessage!,
                      style: Theme.of(context).textTheme.bodySmall,
                    ),
                  ],
                ],
              ),
              actions: [
                TextButton(
                  onPressed: () => Navigator.of(dialogContext).pop(),
                  child: const Text('Cancel'),
                ),
                FilledButton(
                  onPressed: () {
                    config.updateApiBaseUrl(controller.text);
                    Navigator.of(dialogContext).pop();
                  },
                  child: const Text('Save'),
                ),
              ],
            );
          },
        );
      },
    );
    controller.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colorScheme = theme.colorScheme;

    return Scaffold(
      appBar: AppBar(
        title: const Text('QRShield'),
        actions: [
          if (widget.historyRepository != null)
            IconButton(
              tooltip: 'Scan history',
              onPressed: _openHistory,
              icon: const Icon(Icons.history_rounded),
            ),
          if (widget.appConfig != null && widget.apiClient != null)
            IconButton(
              tooltip: 'Backend server settings',
              onPressed: _openServerSettings,
              icon: const Icon(Icons.settings_outlined),
            ),
        ],
      ),
      body: SafeArea(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              const Spacer(),
              Icon(
                Icons.qr_code_scanner_rounded,
                size: 84,
                color: colorScheme.primary,
              ),
              const SizedBox(height: 16),
              Text(
                'Inspect before you act',
                textAlign: TextAlign.center,
                style: theme.textTheme.headlineSmall?.copyWith(
                  fontWeight: FontWeight.w700,
                ),
              ),
              const SizedBox(height: 8),
              Text(
                'Scan or import a QR code to see a plain-English risk and '
                'payment breakdown before opening links or paying.',
                textAlign: TextAlign.center,
                style: theme.textTheme.bodyMedium?.copyWith(
                  color: colorScheme.onSurfaceVariant,
                ),
              ),
              const SizedBox(height: 28),
              const SafetyNoticeBanner(
                message:
                    'QRShield never opens scanned links or starts payments '
                    'automatically. Tap the gear icon above if you need to '
                    'change your FastAPI server address.',
              ),
              const Spacer(),
              FilledButton.icon(
                onPressed: _openScanner,
                style: FilledButton.styleFrom(
                  padding: const EdgeInsets.symmetric(vertical: 16),
                ),
                icon: const Icon(Icons.camera_alt_outlined),
                label: const Text('Scan QR Code'),
              ),
              const SizedBox(height: 12),
              OutlinedButton.icon(
                onPressed: _isImporting ? null : _importFromGallery,
                style: OutlinedButton.styleFrom(
                  padding: const EdgeInsets.symmetric(vertical: 16),
                ),
                icon:
                    _isImporting
                        ? const SizedBox(
                            width: 18,
                            height: 18,
                            child: CircularProgressIndicator(strokeWidth: 2),
                          )
                        : const Icon(Icons.photo_library_outlined),
                label: const Text('Import from Gallery'),
              ),
              const SizedBox(height: 12),
            ],
          ),
        ),
      ),
    );
  }
}
