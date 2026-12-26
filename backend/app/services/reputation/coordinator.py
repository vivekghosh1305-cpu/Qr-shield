"""Coordinator aggregating independent reputation providers (Block 6)."""

from __future__ import annotations

from app.services.reputation.base import (
    ProviderResult,
    ReputationProvider,
    ReputationSummary,
    ReputationVerdict,
)
from app.services.reputation.phishtank import PhishTankAdapter
from app.services.reputation.urlhaus import UrlHausAdapter


class ReputationCoordinator:
    """Runs configured reputation adapters and summarizes results honestly."""

    def __init__(self, providers: list[ReputationProvider] | None = None) -> None:
        self._providers: list[ReputationProvider] = (
            providers
            if providers is not None
            else [PhishTankAdapter(), UrlHausAdapter()]
        )

    def check_url(self, normalized_url: str) -> ReputationSummary:
        results: list[ProviderResult] = []
        for provider in self._providers:
            try:
                results.append(provider.lookup(normalized_url))
            except Exception:
                # Isolate provider failures so one adapter never breaks analysis.
                results.append(
                    ProviderResult(
                        provider=provider.name,
                        verdict=ReputationVerdict.ERROR,
                        detail="Unexpected error while querying provider.",
                    )
                )

        if any(r.verdict == ReputationVerdict.MALICIOUS for r in results):
            return ReputationSummary(
                status="malicious",
                has_malicious_hit=True,
                providers=results,
                note="One or more reputation providers flagged this URL as malicious.",
            )

        verdicts = {r.verdict for r in results}
        if not results or verdicts == {ReputationVerdict.NOT_CONFIGURED}:
            return ReputationSummary(
                status="not_configured",
                has_malicious_hit=False,
                providers=results,
                note=(
                    "External reputation providers are not configured. "
                    "Only local static URL checks were run."
                ),
            )

        if ReputationVerdict.NO_MATCH in verdicts:
            if verdicts - {ReputationVerdict.NO_MATCH}:
                return ReputationSummary(
                    status="partial",
                    has_malicious_hit=False,
                    providers=results,
                    note="At least one reputation source could not be checked; results are partial.",
                )
            return ReputationSummary(
                status="no_match",
                has_malicious_hit=False,
                providers=results,
                note="No threat match was found in configured reputation providers. This is not a guarantee of safety.",
            )

        return ReputationSummary(
            status="unavailable",
            has_malicious_hit=False,
            providers=results,
            note="Configured reputation providers were unavailable or rate-limited.",
        )
