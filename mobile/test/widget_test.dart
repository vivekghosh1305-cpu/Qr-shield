import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:material_ui/material_ui.dart';
import 'package:qrshield/app.dart';
import 'package:qrshield/core/config/app_config.dart';
import 'package:qrshield/core/networking/analysis_api_client.dart';
import 'package:qrshield/features/preview/payload_preview_screen.dart';
import 'package:qrshield/shared/models/decoded_qr.dart';

void main() {
  testWidgets('Home screen displays scan, gallery, and server settings actions', (
    tester,
  ) async {
    await tester.pumpWidget(const QrShieldApp());

    expect(find.text('QRShield'), findsOneWidget);
    expect(find.text('Scan QR Code'), findsOneWidget);
    expect(find.text('Import from Gallery'), findsOneWidget);
    expect(find.byIcon(Icons.settings_outlined), findsOneWidget);
  });

  testWidgets('Payload preview displays raw text and multiple-QR warning', (
    tester,
  ) async {
    final qr = DecodedQr(
      rawPayload: 'https://example.invalid/phish-test',
      source: QrSource.gallery,
      decodedAt: DateTime(2026, 12, 19, 10, 0),
      allPayloads: const <String>[
        'https://example.invalid/phish-test',
        'upi://pay?pa=demo@example&am=100.00',
      ],
    );

    await tester.pumpWidget(
      MaterialApp(
        home: PayloadPreviewScreen(decodedQr: qr, autoAnalyze: false),
      ),
    );

    expect(find.text('https://example.invalid/phish-test'), findsOneWidget);
    expect(find.text('upi://pay?pa=demo@example&am=100.00'), findsOneWidget);
    expect(find.textContaining('2 QR codes were found'), findsOneWidget);
    expect(
      find.textContaining('Nothing has been opened automatically'),
      findsOneWidget,
    );
  });

  testWidgets('Payload preview renders plain-English payment breakdown from API', (
    tester,
  ) async {
    final config = AppConfig(initialBaseUrl: 'http://127.0.0.1:8000');
    final mockApi = AnalysisApiClient(
      config: config,
      httpClient: MockClient((_) async {
        return http.Response(
          jsonEncode({
            'api_version': 'v1',
            'raw_payload': 'upi://pay?pa=demo@example&pn=Demo%20Shop&am=100&cu=INR',
            'payload_type': 'payment_uri',
            'type_label': 'Payment Request (UPI)',
            'risk_level': 'unknown',
            'risk_label': 'Verify Recipient',
            'reasons': ['Parsing does NOT verify recipient identity.'],
            'reputation': {'status': 'not_checked'},
            'payment_details': {
              'scheme': 'upi',
              'action': 'pay',
              'payee_address': 'demo@example',
              'payee_name_encoded': 'Demo%20Shop',
              'payee_name_display': 'Demo Shop',
              'amount': '100',
              'currency': 'INR',
              'is_valid': true,
              'identity_verified': false,
              'warnings': [],
              'identity_notice': 'Identity not verified.',
            },
            'recommended_action': 'Verify recipient before paying.',
            'disclaimer': 'Identity not verified.',
          }),
          200,
        );
      }),
    );

    final qr = DecodedQr(
      rawPayload: 'upi://pay?pa=demo@example&pn=Demo%20Shop&am=100&cu=INR',
      source: QrSource.camera,
      decodedAt: DateTime(2026, 12, 19, 10, 0),
    );

    await tester.pumpWidget(
      MaterialApp(
        home: PayloadPreviewScreen(decodedQr: qr, apiClient: mockApi),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('Verify Recipient'), findsOneWidget);
    expect(find.text('Demo Shop'), findsOneWidget);
    expect(find.text('demo@example'), findsOneWidget);
    expect(find.text('INR 100'), findsOneWidget);
    expect(find.textContaining('Identity NOT verified'), findsOneWidget);
  });
}
