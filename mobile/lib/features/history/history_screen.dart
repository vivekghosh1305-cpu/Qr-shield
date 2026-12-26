import 'package:material_ui/material_ui.dart';

import '../../core/networking/analysis_api_client.dart';
import '../../shared/models/decoded_qr.dart';
import '../../shared/models/scan_history_entry.dart';
import '../preview/payload_preview_screen.dart';
import 'scan_history_repository.dart';

/// Displays local on-device scan history with privacy & retention controls (Block 11).
class HistoryScreen extends StatefulWidget {
  const HistoryScreen({
    super.key,
    required this.repository,
    this.apiClient,
  });

  final ScanHistoryRepository repository;
  final AnalysisApiClient? apiClient;

  @override
  State<HistoryScreen> createState() => _HistoryScreenState();
}

class _HistoryScreenState extends State<HistoryScreen> {
  List<ScanHistoryEntry> _entries = const <ScanHistoryEntry>[];
  bool _historyEnabled = true;
  bool _isLoading = true;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    final enabled = await widget.repository.isHistoryEnabled();
    final entries = await widget.repository.listEntries();
    if (!mounted) {
      return;
    }
    setState(() {
      _historyEnabled = enabled;
      _entries = entries;
      _isLoading = false;
    });
  }

  Future<void> _toggleEnabled(bool value) async {
    await widget.repository.setHistoryEnabled(value);
    if (!mounted) {
      return;
    }
    setState(() => _historyEnabled = value);
  }

  Future<void> _deleteEntry(ScanHistoryEntry entry) async {
    final id = entry.id;
    if (id == null) {
      return;
    }
    await widget.repository.deleteEntry(id);
    await _load();
  }

  Future<void> _confirmClearAll() async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogContext) {
        return AlertDialog(
          title: const Text('Clear Scan History?'),
          content: const Text(
            'This permanently deletes all saved QR scans from this device.',
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(dialogContext).pop(false),
              child: const Text('Cancel'),
            ),
            FilledButton(
              onPressed: () => Navigator.of(dialogContext).pop(true),
              style: FilledButton.styleFrom(
                backgroundColor: const Color(0xFFDC2626),
              ),
              child: const Text('Clear All'),
            ),
          ],
        );
      },
    );

    if (confirmed != true) {
      return;
    }
    await widget.repository.clearAll();
    await _load();
  }

  void _openEntry(ScanHistoryEntry entry) {
    final source =
        entry.source == QrSource.gallery.apiValue
            ? QrSource.gallery
            : QrSource.camera;
    final qr = DecodedQr(
      rawPayload: entry.rawPayload,
      source: source,
      decodedAt: entry.scannedAt,
    );
    Navigator.of(context).push(
      MaterialPageRoute<void>(
        builder:
            (_) => PayloadPreviewScreen(
              decodedQr: qr,
              apiClient: widget.apiClient,
              historyRepository: widget.repository,
              saveToHistory: false,
            ),
      ),
    );
  }

  Color _badgeColor(String riskLevel) => switch (riskLevel) {
    'dangerous' => const Color(0xFFDC2626),
    'suspicious' => const Color(0xFFD97706),
    'no_known_threat' => const Color(0xFF0F766E),
    _ => const Color(0xFF0369A1),
  };

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Scan History'),
        actions: [
          if (_entries.isNotEmpty)
            IconButton(
              tooltip: 'Clear all history',
              onPressed: _confirmClearAll,
              icon: const Icon(Icons.delete_sweep_outlined),
            ),
        ],
      ),
      body: Column(
        children: [
          SwitchListTile(
            title: const Text('Save scans locally'),
            subtitle: const Text(
              'Stored only on this device in SQLite — never uploaded.',
            ),
            value: _historyEnabled,
            onChanged: _toggleEnabled,
          ),
          const Divider(height: 1),
          Expanded(
            child:
                _isLoading
                    ? const Center(child: CircularProgressIndicator())
                    : _entries.isEmpty
                    ? Center(
                      child: Padding(
                        padding: const EdgeInsets.all(24),
                        child: Text(
                          _historyEnabled
                              ? 'No scans saved yet. Scanned QR codes will '
                                  'appear here for review.'
                              : 'Local history saving is turned off.',
                          textAlign: TextAlign.center,
                          style: theme.textTheme.bodyMedium?.copyWith(
                            color: theme.colorScheme.onSurfaceVariant,
                          ),
                        ),
                      ),
                    )
                    : ListView.separated(
                      itemCount: _entries.length,
                      separatorBuilder: (_, _) => const Divider(height: 1),
                      itemBuilder: (context, index) {
                        final entry = _entries[index];
                        final badgeColor = _badgeColor(entry.riskLevel);
                        return ListTile(
                          onTap: () => _openEntry(entry),
                          leading: CircleAvatar(
                            backgroundColor: badgeColor.withValues(alpha: 0.14),
                            child: Icon(
                              Icons.qr_code_2_rounded,
                              color: badgeColor,
                            ),
                          ),
                          title: Text(
                            entry.typeLabel,
                            style: const TextStyle(fontWeight: FontWeight.w600),
                          ),
                          subtitle: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(
                                entry.riskLabel,
                                style: TextStyle(
                                  color: badgeColor,
                                  fontWeight: FontWeight.w600,
                                  fontSize: 12,
                                ),
                              ),
                              Text(
                                entry.previewText,
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                              ),
                            ],
                          ),
                          trailing: IconButton(
                            tooltip: 'Delete scan',
                            onPressed: () => _deleteEntry(entry),
                            icon: const Icon(Icons.delete_outline_rounded),
                          ),
                        );
                      },
                    ),
          ),
        ],
      ),
    );
  }
}
