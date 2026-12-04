"""Sanitization for persisted correlation rationale and evidence."""

from typing import Any, Dict

from app.core.vulnerability_sanitization import (
    sanitize_evidence_text,
    sanitize_evidence_url,
)
from app.correlation.models import CorrelationRecord


def sanitize_correlation_record(
    correlation: CorrelationRecord,
) -> CorrelationRecord:
    data = correlation.model_dump(mode="python")
    data["rationale"] = sanitize_evidence_text(
        correlation.rationale, max_length=2048
    )
    sanitized_evidence = []
    for evidence in correlation.evidence:
        evidence_data: Dict[str, Any] = evidence.model_dump(mode="python")
        for field, value in tuple(evidence_data.items()):
            if not isinstance(value, str):
                continue
            if field == "source_snapshot_digest":
                continue
            if field in ("endpoint_url", "observed_origin"):
                evidence_data[field] = sanitize_evidence_url(value)
            elif field in ("source_path", "handler_name", "call_path"):
                if isinstance(value, str):
                    evidence_data[field] = sanitize_evidence_text(
                        value, max_length=512
                    )
            else:
                evidence_data[field] = sanitize_evidence_text(
                    value, max_length=2048
                )
        if isinstance(evidence_data.get("call_path"), list):
            evidence_data["call_path"] = [
                sanitize_evidence_text(item, max_length=256)
                for item in evidence_data["call_path"]
            ]
        sanitized_evidence.append(evidence_data)
    data["evidence"] = sanitized_evidence
    return CorrelationRecord.model_validate(data)
