import 'package:material_ui/material_ui.dart';

import 'core/config/app_config.dart';
import 'core/networking/analysis_api_client.dart';
import 'features/history/scan_history_repository.dart';
import 'features/home/home_screen.dart';

/// Root widget for QRShield.
class QrShieldApp extends StatefulWidget {
  const QrShieldApp({
    super.key,
    this.appConfig,
    this.apiClient,
    this.historyRepository,
  });

  final AppConfig? appConfig;
  final AnalysisApiClient? apiClient;
  final ScanHistoryRepository? historyRepository;

  @override
  State<QrShieldApp> createState() => _QrShieldAppState();
}

class _QrShieldAppState extends State<QrShieldApp> {
  late final AppConfig _appConfig;
  late final AnalysisApiClient _apiClient;
  late final ScanHistoryRepository _historyRepository;
  late final bool _ownsApiClient;

  @override
  void initState() {
    super.initState();
    _appConfig = widget.appConfig ?? AppConfig();
    _ownsApiClient = widget.apiClient == null;
    _apiClient = widget.apiClient ?? AnalysisApiClient(config: _appConfig);
    _historyRepository =
        widget.historyRepository ?? SqliteScanHistoryRepository();
  }

  @override
  void dispose() {
    if (_ownsApiClient) {
      _apiClient.dispose();
    }
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'QRShield',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(
        colorScheme: ColorScheme.fromSeed(
          seedColor: const Color(0xFF0F766E),
        ),
        useMaterial3: true,
      ),
      home: HomeScreen(
        appConfig: _appConfig,
        apiClient: _apiClient,
        historyRepository: _historyRepository,
      ),
    );
  }
}
