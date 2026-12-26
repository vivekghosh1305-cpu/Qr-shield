import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:qrshield/features/history/history_screen.dart';
import 'package:qrshield/features/history/scan_history_repository.dart';
import 'package:qrshield/shared/models/scan_history_entry.dart';

void main() {
  test('repository saves, lists newest-first, deletes, and clears entries', () async {
    final repo = InMemoryScanHistoryRepository();

    final first = await repo.saveEntry(
      ScanHistoryEntry(
        rawPayload: 'https://example.com/one',
        payloadType: 'web_url',
        typeLabel: 'Web URL',
        riskLevel: 'no_known_threat',
        riskLabel: 'No known threat detected',
        source: 'camera',
        scannedAt: DateTime(2026, 12, 22, 9, 0),
      ),
    );
    await repo.saveEntry(
      ScanHistoryEntry(
        rawPayload: 'upi://pay?pa=demo@example&am=100',
        payloadType: 'payment_uri',
        typeLabel: 'Payment Request (UPI)',
        riskLevel: 'unknown',
        riskLabel: 'Verify Recipient',
        source: 'gallery',
        scannedAt: DateTime(2026, 12, 22, 9, 5),
      ),
    );

    final list1 = await repo.listEntries();
    expect(list1.length, 2);
    expect(list1.first.payloadType, 'payment_uri');

    await repo.deleteEntry(first.id!);
    final list2 = await repo.listEntries();
    expect(list2.length, 1);

    await repo.clearAll();
    expect(await repo.listEntries(), isEmpty);
  });

  test('repository respects disabled history retention toggle', () async {
    final repo = InMemoryScanHistoryRepository();
    expect(await repo.isHistoryEnabled(), isTrue);
    await repo.setHistoryEnabled(false);
    expect(await repo.isHistoryEnabled(), isFalse);
  });

  testWidgets('HistoryScreen renders entries and supports delete', (tester) async {
    final repo = InMemoryScanHistoryRepository();
    await repo.saveEntry(
      ScanHistoryEntry(
        rawPayload: 'https://example.com/demo',
        payloadType: 'web_url',
        typeLabel: 'Web URL',
        riskLevel: 'no_known_threat',
        riskLabel: 'No known threat detected',
        source: 'camera',
        scannedAt: DateTime(2026, 12, 22, 9, 10),
      ),
    );

    await tester.pumpWidget(MaterialApp(home: HistoryScreen(repository: repo)));
    await tester.pumpAndSettle();

    expect(find.text('Scan History'), findsOneWidget);
    expect(find.text('Web URL'), findsOneWidget);
    expect(find.text('No known threat detected'), findsOneWidget);

    await tester.tap(find.byTooltip('Delete scan'));
    await tester.pumpAndSettle();

    expect(find.textContaining('No scans saved yet'), findsOneWidget);
  });
}
