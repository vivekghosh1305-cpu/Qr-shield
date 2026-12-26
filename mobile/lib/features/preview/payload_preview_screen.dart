import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:url_launcher/url_launcher.dart';

import '../../core/networking/analysis_api_client.dart';
import '../../shared/models/analysis_result.dart';
import '../../shared/models/decoded_qr.dart';
import '../../shared/models/scan_history_entry.dart';
import '../../shared/widgets/safety_notice_banner.dart';
import '../history/scan_history_repository.dart';
import '../results/risk_result_panel.dart';

/// Displays the exact decoded raw payload alongside backend analysis results.
///
/// The raw payload is shown immediately and never opened automatically.
/// External navigation for `web_url` payloads requires explicit user confirmation.
class PayloadPreviewScreen extends StatefulWidget {
  const PayloadPreviewScreen({
    super.key,
    required this.decodedQr,
    this.apiClient,
    this.historyRepository,
    this.autoAnalyze = true,
    this.saveToHistory = true,
  });

  final DecodedQr decodedQr;
  final AnalysisApiClient? apiClient;
  final ScanHistoryRepository? historyRepository;
  final bool autoAnalyze;
  final bool saveToHistory;

  @override
  State<PayloadPreviewScreen> createState() => _PayloadPreviewScreenState();
}

class _PayloadPreviewScreenState extends State<PayloadPreviewScreen> {
  AnalysisResult? _analysis;
  String? _errorMessage;
  bool _isLoading = false;
  bool _hasSaved = false;

  @override
  void initState() {
    super.initState();
    if (widget.autoAnalyze && widget.apiClient != null) {
      _runAnalysis();
    }
  }

  Future<void> _runAnalysis() async {
    final client = widget.apiClient;
    if (client == null) {
      return;
    }

    setState(() {
      _isLoading = true;
      _errorMessage = null;
    });

    try {
      final result = await client.analyzePayload(
        payload: widget.decodedQr.rawPayload,
        source: widget.decodedQr.source.apiValue,
      );
      if (!mounted) {
        return;
      }
      setState(() => _analysis = result);
      await _maybeSaveHistory(result);
    } on AnalysisApiException catch (error) {
      if (!mounted) {
        return;
      }
      setState(() => _errorMessage = error.message);
    } finally {
      if (mounted) {
        setState(() => _isLoading = false);
      }
    }
  }

  Future<void> _maybeSaveHistory(AnalysisResult result) async {
    final repo = widget.historyRepository;
    if (!widget.saveToHistory || repo == null || _hasSaved) {
      return;
    }
    if (!await repo.isHistoryEnabled()) {
      return;
    }
    _hasSaved = true;
    await repo.saveEntry(
      ScanHistoryEntry(
        rawPayload: widget.decodedQr.rawPayload,
        payloadType: result.payloadType,
        typeLabel: result.typeLabel,
        riskLevel: result.riskLevel,
        riskLabel: result.riskLabel,
        source: widget.decodedQr.source.apiValue,
        scannedAt: widget.decodedQr.decodedAt,
      ),
    );
  }

  Future<void> _copyPayload(BuildContext context, String value) async {
    await Clipboard.setData(ClipboardData(text: value));
    if (!context.mounted) {
      return;
    }
    ScaffoldMessenger.of(context).showSnackBar(
      const SnackBar(
        content: Text('Raw payload copied to clipboard.'),
        duration: Duration(seconds: 2),
      ),
    );
  }

  Future<void> _confirmAndOpenUrl(AnalysisResult analysis) async {
    final urlString = analysis.urlFeatures?.normalizedUrl;
    if (urlString == null) {
      return;
    }
    final uri = Uri.tryParse(urlString);
    if (uri == null || (uri.scheme != 'http' && uri.scheme != 'https')) {
      return;
    }

    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogContext) {
        final isDangerous = analysis.riskLevel == 'dangerous';
        return AlertDialog(
          title: Text(
            isDangerous ? 'Warning: Dangerous Link' : 'Open External Website?',
          ),
          content: Text(
            isDangerous
                ? 'QRShield flagged this link as dangerous. Are you sure you '
                    'want to open:\n\n$urlString'
                : 'You are leaving QRShield to open:\n\n$urlString\n\n'
                    'Only continue if you trust this destination.',
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(dialogContext).pop(false),
              child: const Text('Cancel'),
            ),
            FilledButton(
              onPressed: () => Navigator.of(dialogContext).pop(true),
              style:
                  isDangerous
                      ? FilledButton.styleFrom(
                          backgroundColor: const Color(0xFFDC2626),
                        )
                      : null,
              child: const Text('Open Anyway'),
            ),
          ],
        );
      },
    );

    if (confirmed != true || !mounted) {
      return;
    }

    final launched = await launchUrl(uri, mode: LaunchMode.externalApplication);
    if (!launched && mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('Could not open the browser for this URL.')),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colorScheme = theme.colorScheme;
    final analysis = _analysis;

    return Scaffold(
      appBar: AppBar(
        title: const Text('Scan Result'),
        actions: [
          if (widget.apiClient != null)
            IconButton(
              tooltip: 'Re-analyze',
              onPressed: _isLoading ? null : _runAnalysis,
              icon: const Icon(Icons.refresh_rounded),
            ),
        ],
      ),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.all(20),
          children: [
            if (_isLoading) ...[
              const Card(
                elevation: 0,
                child: Padding(
                  padding: EdgeInsets.all(16),
                  child: Row(
                    children: [
                      SizedBox(
                        width: 22,
                        height: 22,
                        child: CircularProgressIndicator(strokeWidth: 2.5),
                      ),
                      SizedBox(width: 14),
                      Expanded(
                        child: Text('Analyzing QR payload with QRShield API...'),
                      ),
                    ],
                  ),
                ),
              ),
              const SizedBox(height: 16),
            ] else if (analysis != null) ...[
              RiskResultPanel(result: analysis),
              const SizedBox(height: 20),
            ] else if (_errorMessage != null) ...[
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(14),
                decoration: BoxDecoration(
                  color: colorScheme.errorContainer.withValues(alpha: 0.45),
                  borderRadius: BorderRadius.circular(12),
                  border: Border.all(
                    color: colorScheme.error.withValues(alpha: 0.35),
                  ),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Icon(Icons.cloud_off_rounded, color: colorScheme.error),
                        const SizedBox(width: 10),
                        Expanded(
                          child: Text(
                            _errorMessage!,
                            style: theme.textTheme.bodyMedium,
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 10),
                    TextButton.icon(
                      onPressed: _runAnalysis,
                      icon: const Icon(Icons.refresh_rounded),
                      label: const Text('Retry Analysis'),
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 16),
            ] else ...[
              const SafetyNoticeBanner(
                message:
                    'Nothing has been opened automatically. Inspect the raw '
                    'content carefully before taking any action.',
              ),
              const SizedBox(height: 16),
            ],
            if (widget.decodedQr.hasMultipleCodes) ...[
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(14),
                decoration: BoxDecoration(
                  color: colorScheme.errorContainer.withValues(alpha: 0.45),
                  borderRadius: BorderRadius.circular(12),
                  border: Border.all(
                    color: colorScheme.error.withValues(alpha: 0.35),
                  ),
                ),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Icon(
                      Icons.warning_amber_rounded,
                      color: colorScheme.error,
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Text(
                        '${widget.decodedQr.allPayloads.length} QR codes were '
                        'found. Review all decoded values below before deciding.',
                        style: theme.textTheme.bodyMedium,
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 16),
            ],
            _MetadataRow(
              label: 'Source',
              value: widget.decodedQr.source.displayLabel,
            ),
            const SizedBox(height: 6),
            _MetadataRow(
              label: 'Characters',
              value: '${widget.decodedQr.rawPayload.length}',
            ),
            const SizedBox(height: 16),
            Text(
              'Raw Payload (exact decoded text)',
              style: theme.textTheme.titleMedium?.copyWith(
                fontWeight: FontWeight.w600,
              ),
            ),
            const SizedBox(height: 8),
            _PayloadBox(
              value: widget.decodedQr.rawPayload,
              onCopy: () => _copyPayload(context, widget.decodedQr.rawPayload),
            ),
            if (widget.decodedQr.hasMultipleCodes) ...[
              const SizedBox(height: 16),
              Text(
                'Other Detected QR Codes',
                style: theme.textTheme.titleMedium?.copyWith(
                  fontWeight: FontWeight.w600,
                ),
              ),
              const SizedBox(height: 8),
              for (var i = 1; i < widget.decodedQr.allPayloads.length; i++) ...[
                _PayloadBox(
                  value: widget.decodedQr.allPayloads[i],
                  onCopy:
                      () => _copyPayload(
                        context,
                        widget.decodedQr.allPayloads[i],
                      ),
                ),
                const SizedBox(height: 10),
              ],
            ],
            const SizedBox(height: 22),
            if (analysis != null && analysis.isWebUrl) ...[
              FilledButton.icon(
                onPressed: () => _confirmAndOpenUrl(analysis),
                style: FilledButton.styleFrom(
                  backgroundColor:
                      analysis.riskLevel == 'dangerous'
                          ? const Color(0xFFDC2626)
                          : null,
                ),
                icon: const Icon(Icons.open_in_new_rounded),
                label: Text(
                  analysis.riskLevel == 'dangerous'
                      ? 'Open Anyway (Not Recommended)'
                      : 'Open Link in Browser',
                ),
              ),
              const SizedBox(height: 10),
            ],
            FilledButton.tonalIcon(
              onPressed: () => _copyPayload(context, widget.decodedQr.rawPayload),
              icon: const Icon(Icons.copy_rounded),
              label: const Text('Copy Raw Payload'),
            ),
            const SizedBox(height: 10),
            OutlinedButton.icon(
              onPressed: () => Navigator.of(context).pop(),
              icon: const Icon(Icons.qr_code_scanner_rounded),
              label: const Text('Back / Scan Another'),
            ),
          ],
        ),
      ),
    );
  }
}

class _MetadataRow extends StatelessWidget {
  const _MetadataRow({required this.label, required this.value});

  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Row(
      mainAxisAlignment: MainAxisAlignment.spaceBetween,
      children: [
        Text(
          label,
          style: theme.textTheme.bodyMedium?.copyWith(
            color: theme.colorScheme.onSurfaceVariant,
          ),
        ),
        Text(
          value,
          style: theme.textTheme.bodyMedium?.copyWith(
            fontWeight: FontWeight.w600,
          ),
        ),
      ],
    );
  }
}

class _PayloadBox extends StatelessWidget {
  const _PayloadBox({required this.value, required this.onCopy});

  final String value;
  final VoidCallback onCopy;

  @override
  Widget build(BuildContext context) {
    final colorScheme = Theme.of(context).colorScheme;
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: colorScheme.surfaceContainerHighest,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: colorScheme.outlineVariant),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          SelectableText(
            value,
            style: const TextStyle(
              fontFamily: 'monospace',
              fontSize: 13.5,
              height: 1.4,
            ),
          ),
          const SizedBox(height: 6),
          Align(
            alignment: Alignment.centerRight,
            child: TextButton.icon(
              onPressed: onCopy,
              icon: const Icon(Icons.copy_rounded, size: 18),
              label: const Text('Copy'),
            ),
          ),
        ],
      ),
    );
  }
}
