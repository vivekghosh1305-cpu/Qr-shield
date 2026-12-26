"""Versioned QR payload analysis API endpoint (Block 10)."""

from __future__ import annotations

from fastapi import APIRouter

from app.core.config import get_settings
from app.schemas.analysis import AnalysisResponse, AnalyzeRequest
from app.services.risk_engine import RiskEngine

router = APIRouter(prefix="/api/v1", tags=["analysis"])


def get_risk_engine() -> RiskEngine:
    """Create a `RiskEngine` configured with runtime payload limits."""
    settings = get_settings()
    return RiskEngine(max_payload_length=settings.max_payload_length)


@router.post("/analyze", response_model=AnalysisResponse)
def analyze_qr_payload(request: AnalyzeRequest) -> AnalysisResponse:
    """Classify and inspect a decoded QR payload without opening or fetching it."""
    engine = get_risk_engine()
    return engine.analyze(request.payload)
