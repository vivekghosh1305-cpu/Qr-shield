/// Minimal privacy-conscious local scan history record (Block 11).
///
/// Stored strictly on-device in SQLite. Never synced to a remote server.
class ScanHistoryEntry {
  const ScanHistoryEntry({
    this.id,
    required this.rawPayload,
    required this.payloadType,
    required this.typeLabel,
    required this.riskLevel,
    required this.riskLabel,
    required this.source,
    required this.scannedAt,
  });

  factory ScanHistoryEntry.fromMap(Map<String, Object?> map) {
    return ScanHistoryEntry(
      id: map['id'] as int?,
      rawPayload: (map['raw_payload'] as String?) ?? '',
      payloadType: (map['payload_type'] as String?) ?? 'plain_text',
      typeLabel: (map['type_label'] as String?) ?? 'Unknown',
      riskLevel: (map['risk_level'] as String?) ?? 'unknown',
      riskLabel: (map['risk_label'] as String?) ?? 'Review required',
      source: (map['source'] as String?) ?? 'camera',
      scannedAt:
          DateTime.tryParse((map['scanned_at'] as String?) ?? '') ??
          DateTime.fromMillisecondsSinceEpoch(0),
    );
  }

  final int? id;
  final String rawPayload;
  final String payloadType;
  final String typeLabel;
  final String riskLevel;
  final String riskLabel;
  final String source;
  final DateTime scannedAt;

  Map<String, Object?> toMap() => <String, Object?>{
    if (id != null) 'id': id,
    'raw_payload': rawPayload,
    'payload_type': payloadType,
    'type_label': typeLabel,
    'risk_level': riskLevel,
    'risk_label': riskLabel,
    'source': source,
    'scanned_at': scannedAt.toIso8601String(),
  };

  /// Short preview string suitable for list tiles without overflowing.
  String get previewText =>
      rawPayload.length > 90 ? '${rawPayload.substring(0, 90)}…' : rawPayload;
}
