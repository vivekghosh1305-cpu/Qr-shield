import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:qrshield/core/config/app_config.dart';
import 'package:qrshield/core/networking/analysis_api_client.dart';

void main() {
  test('checkHealth returns true when backend reports status ok', () async {
    final config = AppConfig(initialBaseUrl: 'http://127.0.0.1:8000/');
    final client = AnalysisApiClient(
      config: config,
      httpClient: MockClient((request) async {
        expect(request.url.toString(), 'http://127.0.0.1:8000/health');
        return http.Response(jsonEncode({'status': 'ok'}), 200);
      }),
    );

    expect(await client.checkHealth(), isTrue);
  });

  test('analyzePayload parses UPI payment response cleanly', () async {
    final config = AppConfig(initialBaseUrl: 'http://127.0.0.1:8000');
    final client = AnalysisApiClient(
      config: config,
      httpClient: MockClient((request) async {
        expect(request.method, 'POST');
        expect(request.url.toString(), 'http://127.0.0.1:8000/api/v1/analyze');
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
            'recommended_action': 'Verify recipient inside your UPI app.',
            'disclaimer': 'Identity not verified.',
          }),
          200,
        );
      }),
    );

    final result = await client.analyzePayload(
      payload: 'upi://pay?pa=demo@example&pn=Demo%20Shop&am=100&cu=INR',
      source: 'camera',
    );

    expect(result.isPaymentUri, isTrue);
    expect(result.paymentDetails!.payeeAddress, 'demo@example');
    expect(result.paymentDetails!.payeeNameDisplay, 'Demo Shop');
    expect(result.paymentDetails!.amount, '100');
    expect(result.paymentDetails!.identityVerified, isFalse);
  });

  test('analyzePayload throws AnalysisApiException on HTTP error', () async {
    final config = AppConfig(initialBaseUrl: 'http://127.0.0.1:8000');
    final client = AnalysisApiClient(
      config: config,
      httpClient: MockClient((_) async => http.Response('fail', 500)),
    );

    await expectLater(
      () => client.analyzePayload(payload: 'https://example.com', source: 'camera'),
      throwsA(isA<AnalysisApiException>()),
    );
  });
}
