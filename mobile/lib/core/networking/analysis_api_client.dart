import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;

import '../../shared/models/analysis_result.dart';
import '../config/app_config.dart';

/// User-friendly error thrown when the FastAPI backend cannot complete a call.
class AnalysisApiException implements Exception {
  const AnalysisApiException(this.message);

  final String message;

  @override
  String toString() => message;
}

/// Typed HTTP client for communicating with the QRShield FastAPI backend.
class AnalysisApiClient {
  AnalysisApiClient({
    required this._config,
    http.Client? httpClient,
    this._timeout = const Duration(seconds: 8),
  }) : _httpClient = httpClient ?? http.Client();

  final AppConfig _config;
  final http.Client _httpClient;
  final Duration _timeout;

  Uri _buildUri(String path) => Uri.parse('${_config.apiBaseUrl}$path');

  /// Checks `GET /health` and returns true if the backend reports `status: ok`.
  Future<bool> checkHealth() async {
    try {
      final response = await _httpClient
          .get(_buildUri('/health'))
          .timeout(_timeout);
      if (response.statusCode != 200) {
        return false;
      }
      final body = jsonDecode(response.body);
      return body is Map<String, dynamic> && body['status'] == 'ok';
    } on Exception {
      return false;
    }
  }

  /// Sends a raw decoded QR payload to `POST /api/v1/analyze`.
  Future<AnalysisResult> analyzePayload({
    required String payload,
    required String source,
  }) async {
    final Uri uri;
    try {
      uri = _buildUri('/api/v1/analyze');
    } on FormatException {
      throw const AnalysisApiException(
        'Backend server URL is invalid. Update it in Server Settings.',
      );
    }

    final http.Response response;
    try {
      response = await _httpClient
          .post(
            uri,
            headers: const <String, String>{
              'Content-Type': 'application/json',
            },
            body: jsonEncode(<String, String>{
              'payload': payload,
              'source': source,
            }),
          )
          .timeout(_timeout);
    } on TimeoutException {
      throw const AnalysisApiException(
        'Backend request timed out. Make sure FastAPI is running on your Mac '
        'and both devices are on the same network.',
      );
    } on SocketException {
      throw AnalysisApiException(
        'Could not reach backend at ${_config.apiBaseUrl}. '
        'Start FastAPI on your Mac or update the server URL in Settings.',
      );
    } on http.ClientException {
      throw AnalysisApiException(
        'Network error while contacting ${_config.apiBaseUrl}.',
      );
    }

    if (response.statusCode != 200) {
      throw AnalysisApiException(
        'Backend returned HTTP ${response.statusCode} while analyzing this QR.',
      );
    }

    try {
      final decoded = jsonDecode(response.body);
      if (decoded is! Map<String, dynamic>) {
        throw const AnalysisApiException(
          'Backend returned an unexpected response format.',
        );
      }
      return AnalysisResult.fromJson(decoded);
    } on FormatException {
      throw const AnalysisApiException(
        'Backend returned invalid JSON data.',
      );
    }
  }

  void dispose() {
    _httpClient.close();
  }
}
