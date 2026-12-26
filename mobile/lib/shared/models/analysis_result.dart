/// Typed models mirroring the FastAPI `POST /api/v1/analyze` contract.
class AnalysisResult {
  const AnalysisResult({
    required this.apiVersion,
    required this.rawPayload,
    required this.payloadType,
    required this.typeLabel,
    required this.riskLevel,
    required this.riskLabel,
    required this.reasons,
    required this.reputationStatus,
    required this.reputationNote,
    required this.recommendedAction,
    required this.disclaimer,
    this.riskScore,
    this.mlStatus = 'not_checked',
    this.mlNote = '',
    this.urlFeatures,
    this.paymentDetails,
    this.parsedMetadata = const <String, dynamic>{},
  });

  factory AnalysisResult.fromJson(Map<String, dynamic> json) {
    final reputationMap =
        json['reputation'] is Map<String, dynamic>
            ? json['reputation'] as Map<String, dynamic>
            : const <String, dynamic>{};
    final mlMap =
        json['ml_assessment'] is Map<String, dynamic>
            ? json['ml_assessment'] as Map<String, dynamic>
            : const <String, dynamic>{};

    return AnalysisResult(
      apiVersion: (json['api_version'] as String?) ?? 'v1',
      rawPayload: (json['raw_payload'] as String?) ?? '',
      payloadType: (json['payload_type'] as String?) ?? 'plain_text',
      typeLabel: (json['type_label'] as String?) ?? 'Unknown',
      riskLevel: (json['risk_level'] as String?) ?? 'unknown',
      riskLabel: (json['risk_label'] as String?) ?? 'Review required',
      riskScore:
          json['risk_score'] is num
              ? (json['risk_score'] as num).toDouble()
              : null,
      mlStatus: (mlMap['status'] as String?) ?? 'not_checked',
      mlNote: (mlMap['note'] as String?) ?? '',
      reasons:
          (json['reasons'] as List<dynamic>? ?? const <dynamic>[])
              .map((item) => item.toString())
              .toList(),
      reputationStatus: (reputationMap['status'] as String?) ?? 'not_checked',
      reputationNote: (reputationMap['note'] as String?) ?? '',
      recommendedAction: (json['recommended_action'] as String?) ?? '',
      disclaimer: (json['disclaimer'] as String?) ?? '',
      urlFeatures:
          json['url_features'] is Map<String, dynamic>
              ? UrlFeaturesModel.fromJson(
                  json['url_features'] as Map<String, dynamic>,
                )
              : null,
      paymentDetails:
          json['payment_details'] is Map<String, dynamic>
              ? PaymentDetailsModel.fromJson(
                  json['payment_details'] as Map<String, dynamic>,
                )
              : null,
      parsedMetadata:
          json['parsed_metadata'] is Map<String, dynamic>
              ? json['parsed_metadata'] as Map<String, dynamic>
              : const <String, dynamic>{},
    );
  }

  final String apiVersion;
  final String rawPayload;
  final String payloadType;
  final String typeLabel;
  final String riskLevel;
  final String riskLabel;
  final List<String> reasons;
  final String reputationStatus;
  final String reputationNote;
  final String recommendedAction;
  final String disclaimer;
  final double? riskScore;
  final String mlStatus;
  final String mlNote;
  final UrlFeaturesModel? urlFeatures;
  final PaymentDetailsModel? paymentDetails;
  final Map<String, dynamic> parsedMetadata;

  bool get isWebUrl => payloadType == 'web_url' && urlFeatures != null;
  bool get isPaymentUri =>
      payloadType == 'payment_uri' && paymentDetails != null;
  bool get isWifiConfig => payloadType == 'wifi_config';
}

class UrlFeaturesModel {
  const UrlFeaturesModel({
    required this.normalizedUrl,
    required this.scheme,
    required this.hostname,
    required this.isHttps,
    required this.hasIpLiteral,
    required this.hasPunycode,
    required this.hasUserinfo,
    required this.isKnownShortener,
    required this.suspiciousTokens,
  });

  factory UrlFeaturesModel.fromJson(Map<String, dynamic> json) {
    return UrlFeaturesModel(
      normalizedUrl: (json['normalized_url'] as String?) ?? '',
      scheme: (json['scheme'] as String?) ?? '',
      hostname: (json['hostname'] as String?) ?? '',
      isHttps: (json['is_https'] as bool?) ?? false,
      hasIpLiteral: (json['has_ip_literal'] as bool?) ?? false,
      hasPunycode: (json['has_punycode'] as bool?) ?? false,
      hasUserinfo: (json['has_userinfo'] as bool?) ?? false,
      isKnownShortener: (json['is_known_shortener'] as bool?) ?? false,
      suspiciousTokens:
          (json['suspicious_tokens'] as List<dynamic>? ?? const <dynamic>[])
              .map((item) => item.toString())
              .toList(),
    );
  }

  final String normalizedUrl;
  final String scheme;
  final String hostname;
  final bool isHttps;
  final bool hasIpLiteral;
  final bool hasPunycode;
  final bool hasUserinfo;
  final bool isKnownShortener;
  final List<String> suspiciousTokens;
}

class PaymentDetailsModel {
  const PaymentDetailsModel({
    required this.scheme,
    required this.action,
    required this.isValid,
    required this.identityVerified,
    required this.identityNotice,
    required this.warnings,
    this.payeeAddress,
    this.payeeNameEncoded,
    this.payeeNameDisplay,
    this.amount,
    this.currency,
    this.transactionNote,
    this.transactionRef,
    this.merchantCode,
  });

  factory PaymentDetailsModel.fromJson(Map<String, dynamic> json) {
    return PaymentDetailsModel(
      scheme: (json['scheme'] as String?) ?? 'upi',
      action: (json['action'] as String?) ?? 'pay',
      payeeAddress: json['payee_address'] as String?,
      payeeNameEncoded: json['payee_name_encoded'] as String?,
      payeeNameDisplay: json['payee_name_display'] as String?,
      amount: json['amount'] as String?,
      currency: json['currency'] as String?,
      transactionNote: json['transaction_note'] as String?,
      transactionRef: json['transaction_ref'] as String?,
      merchantCode: json['merchant_code'] as String?,
      isValid: (json['is_valid'] as bool?) ?? false,
      identityVerified: (json['identity_verified'] as bool?) ?? false,
      identityNotice:
          (json['identity_notice'] as String?) ??
          'Parsing does NOT verify recipient identity.',
      warnings:
          (json['warnings'] as List<dynamic>? ?? const <dynamic>[])
              .map((item) => item.toString())
              .toList(),
    );
  }

  final String scheme;
  final String action;
  final String? payeeAddress;
  final String? payeeNameEncoded;
  final String? payeeNameDisplay;
  final String? amount;
  final String? currency;
  final String? transactionNote;
  final String? transactionRef;
  final String? merchantCode;
  final bool isValid;
  final bool identityVerified;
  final String identityNotice;
  final List<String> warnings;
}
