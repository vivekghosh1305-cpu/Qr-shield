import 'package:material_ui/material_ui.dart';

import '../../shared/models/analysis_result.dart';
import '../payment/payment_details_card.dart';

/// Plain-English risk summary, evidence reasons, and structured payload details.
class RiskResultPanel extends StatelessWidget {
  const RiskResultPanel({super.key, required this.result});

  final AnalysisResult result;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final style = _riskStyle(result.riskLevel);

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Container(
          padding: const EdgeInsets.all(16),
          decoration: BoxDecoration(
            color: style.background,
            borderRadius: BorderRadius.circular(14),
            border: Border.all(color: style.border),
          ),
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Icon(style.icon, color: style.foreground, size: 30),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      result.typeLabel,
                      style: theme.textTheme.labelLarge?.copyWith(
                        color: style.foreground.withValues(alpha: 0.85),
                      ),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      result.riskLabel,
                      style: theme.textTheme.titleLarge?.copyWith(
                        color: style.foreground,
                        fontWeight: FontWeight.w800,
                      ),
                    ),
                    if (result.recommendedAction.isNotEmpty) ...[
                      const SizedBox(height: 6),
                      Text(
                        result.recommendedAction,
                        style: theme.textTheme.bodyMedium?.copyWith(
                          color: style.foreground,
                        ),
                      ),
                    ],
                  ],
                ),
              ),
            ],
          ),
        ),
        if (result.isPaymentUri) ...[
          const SizedBox(height: 14),
          PaymentDetailsCard(details: result.paymentDetails!),
        ],
        if (result.isWebUrl) ...[
          const SizedBox(height: 14),
          _UrlSummaryCard(
            features: result.urlFeatures!,
            reputationStatus: result.reputationStatus,
            riskScore: result.riskScore,
            mlStatus: result.mlStatus,
          ),
        ],
        if (result.isWifiConfig) ...[
          const SizedBox(height: 14),
          _WifiSummaryCard(metadata: result.parsedMetadata),
        ],
        if (result.reasons.isNotEmpty) ...[
          const SizedBox(height: 14),
          Text(
            'Why QRShield flagged / noted this',
            style: theme.textTheme.titleMedium?.copyWith(
              fontWeight: FontWeight.w700,
            ),
          ),
          const SizedBox(height: 8),
          for (final reason in result.reasons)
            Padding(
              padding: const EdgeInsets.only(bottom: 6),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Text('•  ', style: TextStyle(fontSize: 16)),
                  Expanded(
                    child: Text(reason, style: theme.textTheme.bodyMedium),
                  ),
                ],
              ),
            ),
        ],
        if (result.disclaimer.isNotEmpty) ...[
          const SizedBox(height: 8),
          Text(
            result.disclaimer,
            style: theme.textTheme.bodySmall?.copyWith(
              color: theme.colorScheme.onSurfaceVariant,
              fontStyle: FontStyle.italic,
            ),
          ),
        ],
      ],
    );
  }

  _RiskVisualStyle _riskStyle(String level) => switch (level) {
    'dangerous' => const _RiskVisualStyle(
      background: Color(0xFFFEE2E2),
      border: Color(0xFFEF4444),
      foreground: Color(0xFF991B1B),
      icon: Icons.gpp_bad_rounded,
    ),
    'suspicious' => const _RiskVisualStyle(
      background: Color(0xFFFEF3C7),
      border: Color(0xFFF59E0B),
      foreground: Color(0xFF92400E),
      icon: Icons.warning_amber_rounded,
    ),
    'no_known_threat' => const _RiskVisualStyle(
      background: Color(0xFFCCFBF1),
      border: Color(0xFF14B8A6),
      foreground: Color(0xFF115E59),
      icon: Icons.shield_outlined,
    ),
    _ => const _RiskVisualStyle(
      background: Color(0xFFE0F2FE),
      border: Color(0xFF38BDF8),
      foreground: Color(0xFF075985),
      icon: Icons.info_outline_rounded,
    ),
  };
}

class _RiskVisualStyle {
  const _RiskVisualStyle({
    required this.background,
    required this.border,
    required this.foreground,
    required this.icon,
  });

  final Color background;
  final Color border;
  final Color foreground;
  final IconData icon;
}

class _UrlSummaryCard extends StatelessWidget {
  const _UrlSummaryCard({
    required this.features,
    required this.reputationStatus,
    this.riskScore,
    this.mlStatus = 'not_checked',
  });

  final UrlFeaturesModel features;
  final String reputationStatus;
  final double? riskScore;
  final String mlStatus;

  String get _reputationLabel => switch (reputationStatus) {
    'malicious' => 'Flagged malicious',
    'no_match' => 'No threat match',
    'partial' => 'Partial check',
    'not_configured' => 'Not configured (offline rules only)',
    'unavailable' => 'Provider unavailable',
    _ => 'Not checked',
  };

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colorScheme = theme.colorScheme;
    return Card(
      elevation: 0,
      color: colorScheme.surfaceContainerLow,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(14),
        side: BorderSide(color: colorScheme.outlineVariant),
      ),
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              'Destination Summary',
              style: theme.textTheme.titleMedium?.copyWith(
                fontWeight: FontWeight.w700,
              ),
            ),
            const SizedBox(height: 8),
            _SummaryLine(label: 'Domain', value: features.hostname),
            _SummaryLine(
              label: 'Connection',
              value: features.isHttps ? 'HTTPS (encrypted)' : 'HTTP (unencrypted)',
            ),
            _SummaryLine(label: 'Reputation Check', value: _reputationLabel),
            if (mlStatus == 'scored' && riskScore != null)
              _SummaryLine(
                label: 'ML Estimate',
                value:
                    '${(riskScore! * 100).toStringAsFixed(0)}% (advisory estimate only)',
              ),
            if (features.suspiciousTokens.isNotEmpty)
              _SummaryLine(
                label: 'Keywords',
                value: features.suspiciousTokens.join(', '),
              ),
          ],
        ),
      ),
    );
  }
}

class _WifiSummaryCard extends StatelessWidget {
  const _WifiSummaryCard({required this.metadata});

  final Map<String, dynamic> metadata;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colorScheme = theme.colorScheme;
    return Card(
      elevation: 0,
      color: colorScheme.surfaceContainerLow,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(14),
        side: BorderSide(color: colorScheme.outlineVariant),
      ),
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              'Wi-Fi Details',
              style: theme.textTheme.titleMedium?.copyWith(
                fontWeight: FontWeight.w700,
              ),
            ),
            const SizedBox(height: 8),
            _SummaryLine(
              label: 'Network (SSID)',
              value: (metadata['ssid'] ?? 'Unknown').toString(),
            ),
            _SummaryLine(
              label: 'Security',
              value: (metadata['auth_type'] ?? 'Unknown').toString(),
            ),
          ],
        ),
      ),
    );
  }
}

class _SummaryLine extends StatelessWidget {
  const _SummaryLine({required this.label, required this.value});

  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Padding(
      padding: const EdgeInsets.only(bottom: 6),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: 120,
            child: Text(
              label,
              style: theme.textTheme.bodySmall?.copyWith(
                color: theme.colorScheme.onSurfaceVariant,
              ),
            ),
          ),
          Expanded(
            child: SelectableText(
              value,
              style: theme.textTheme.bodyMedium?.copyWith(
                fontWeight: FontWeight.w600,
              ),
            ),
          ),
        ],
      ),
    );
  }
}
