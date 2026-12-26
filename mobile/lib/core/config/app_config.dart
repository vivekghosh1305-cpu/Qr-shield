import 'package:flutter/foundation.dart';

/// Runtime configuration for reaching the QRShield FastAPI backend.
///
/// Defaults to the Mac's Bonjour hostname so it works across Wi-Fi and hotspot
/// without hardcoding a changing LAN IP. Override at build time with:
/// `--dart-define=API_BASE_URL=http://<host>:8000`
class AppConfig extends ChangeNotifier {
  AppConfig({String? initialBaseUrl})
    : _apiBaseUrl = _normalizeBaseUrl(
        initialBaseUrl ??
            const String.fromEnvironment(
              'API_BASE_URL',
              defaultValue: 'http://Viveks-MacBook-Air.local:8000',
            ),
      );

  String _apiBaseUrl;

  String get apiBaseUrl => _apiBaseUrl;

  void updateApiBaseUrl(String newUrl) {
    final normalized = _normalizeBaseUrl(newUrl);
    if (normalized == _apiBaseUrl) {
      return;
    }
    _apiBaseUrl = normalized;
    notifyListeners();
  }

  static String _normalizeBaseUrl(String url) {
    final trimmed = url.trim();
    if (trimmed.endsWith('/')) {
      return trimmed.substring(0, trimmed.length - 1);
    }
    return trimmed;
  }
}
