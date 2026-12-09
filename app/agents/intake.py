"""Intake Agent: validates, normalizes, categorizes, and fingerprints incoming reports."""

from __future__ import annotations

import hashlib
import re
import uuid

from app.repositories.store import utc_now_iso
from app.schemas.models import PublicUser, ReportCreateMetadata, WorkflowStage

_WHITESPACE_RE = re.compile(r"\s+")


def _clean_text(value: str) -> str:
    return _WHITESPACE_RE.sub(" ", value).strip()


class IntakeAgent:
    """Normalizes and validates incoming lost and found item reports."""

    name = "Intake Agent"

    def prepare_report(
        self,
        metadata: ReportCreateMetadata,
        owner: PublicUser,
        image_bytes: bytes | None,
    ) -> dict:
        item_name = _clean_text(metadata.item_name)
        description = _clean_text(metadata.description)
        location = _clean_text(metadata.location)
        private_evidence = _clean_text(metadata.private_evidence)
        handover_point = _clean_text(metadata.suggested_handover_point) or "Central Campus Security Desk"

        if metadata.report_type.value == "found" and len(private_evidence) < 6:
            raise ValueError(
                "Found-item reports must include protected ownership evidence (at least 6 characters)."
            )

        digest = hashlib.sha256()
        digest.update(f"{metadata.report_type.value}|{metadata.category.value}|{item_name}|{description}|{location}".encode())
        if image_bytes:
            digest.update(hashlib.sha256(image_bytes).digest())

        report_id = f"rep_{uuid.uuid4().hex[:12]}"
        now = utc_now_iso()
        return {
            "report_id": report_id,
            "report_type": metadata.report_type.value,
            "item_name": item_name,
            "category": metadata.category.value,
            "description": description,
            "location": location,
            "incident_at": metadata.incident_at.isoformat(),
            "has_image": bool(image_bytes),
            "image_protected": metadata.report_type.value == "found",
            "private_evidence": private_evidence if metadata.report_type.value == "found" else "",
            "suggested_handover_point": handover_point,
            "workflow_stage": WorkflowStage.REPORT_SUBMITTED.value,
            "status": "open",
            "owner_user_id": owner.user_id,
            "owner_display_name": owner.full_name,
            "namespace": owner.namespace,
            "content_hash": digest.hexdigest()[:16],
            "created_at": now,
            "recovered_at": None,
        }
