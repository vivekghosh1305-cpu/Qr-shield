import 'package:material_ui/material_ui.dart';

import '../../shared/models/analysis_result.dart';

/// Displays parsed UPI payment URI details without claiming identity verification.
class PaymentDetailsCard extends StatelessWidget {
  const PaymentDetailsCard({super.key, required this.details});

  final PaymentDetailsModel details;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colorScheme = theme.colorScheme;
    final amountDisplay =
        details.amount != null
            ? '${details.currency ?? ''} ${details.amount}'.trim()
            : 'Not specified (you enter it)';

    return Card(
      elevation: 0,
      color: colorScheme.surfaceContainerLow,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(14),
        side: BorderSide(color: colorScheme.outlineVariant),
      ),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(
                  Icons.account_balance_wallet_outlined,
                  color: colorScheme.primary,
                ),
                const SizedBox(width: 8),
                Text(
                  'Payment Details (Unverified)',
                  style: theme.textTheme.titleMedium?.copyWith(
                    fontWeight: FontWeight.w700,
                  ),
                ),
              ],
            ),
            const SizedBox(height: 12),
            _FieldRow(
              label: 'Payee Name (encoded)',
              value: details.payeeNameDisplay ?? 'Not provided',
            ),
            _FieldRow(
              label: 'UPI ID (VPA)',
              value: details.payeeAddress ?? 'Missing',
              monospace: true,
            ),
            _FieldRow(label: 'Amount', value: amountDisplay),
            if (details.transactionNote != null &&
                details.transactionNote!.isNotEmpty)
              _FieldRow(label: 'Note', value: details.transactionNote!),
            if (details.merchantCode != null &&
                details.merchantCode!.isNotEmpty)
              _FieldRow(label: 'Merchant Code', value: details.merchantCode!),
            if (details.transactionRef != null &&
                details.transactionRef!.isNotEmpty)
              _FieldRow(
                label: 'Reference',
                value: details.transactionRef!,
                monospace: true,
              ),
            const SizedBox(height: 10),
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: const Color(0xFFFEF3C7),
                borderRadius: BorderRadius.circular(8),
                border: Border.all(color: const Color(0xFFF59E0B)),
              ),
              child: const Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Icon(
                    Icons.verified_user_outlined,
                    size: 18,
                    color: Color(0xFF92400E),
                  ),
                  SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      'Identity NOT verified. Confirm the recipient name '
                      'inside your UPI/bank app before paying.',
                      style: TextStyle(
                        fontSize: 13,
                        color: Color(0xFF78350F),
                        fontWeight: FontWeight.w500,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _FieldRow extends StatelessWidget {
  const _FieldRow({
    required this.label,
    required this.value,
    this.monospace = false,
  });

  final String label;
  final String value;
  final bool monospace;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Padding(
      padding: const EdgeInsets.only(bottom: 8),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            label,
            style: theme.textTheme.labelMedium?.copyWith(
              color: theme.colorScheme.onSurfaceVariant,
            ),
          ),
          const SizedBox(height: 2),
          SelectableText(
            value,
            style: theme.textTheme.bodyLarge?.copyWith(
              fontWeight: FontWeight.w600,
              fontFamily: monospace ? 'monospace' : null,
            ),
          ),
        ],
      ),
    );
  }
}
