"""Recovery Agent: custodian authorization, cryptographic collection codes, and atomic handover."""

from __future__ import annotations

import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

from app.config import get_settings
from app.repositories.store import BaseStore, utc_now_iso
from app.schemas.models import ClaimStatus, WorkflowStage
from app.security.auth import hash_collection_code, verify_collection_code

_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def generate_collection_code() -> str:
    """Generate a high-entropy 8-character single-use collection code."""
    raw = "".join(secrets.choice(_ALPHABET) for _ in range(8))
    return f"{raw[:4]}-{raw[4:]}"


class RecoveryAgent:
    """Enforces deterministic security rules for custodian approval and physical handover."""

    name = "Recovery Agent"

    def issue_code_on_claim(self, claim: dict[str, Any], collection_location: str | None = None) -> str:
        settings = get_settings()
        raw_code = generate_collection_code()
        expires_at = (
            datetime.now(UTC) + timedelta(hours=settings.collection_code_ttl_hours)
        ).isoformat()
        claim["collection_code_hash"] = hash_collection_code(raw_code)
        claim["collection_code_expires_at"] = expires_at
        claim["collection_attempts"] = 0
        claim["collection_used"] = False
        if collection_location:
            claim["collection_location"] = collection_location.strip()
        return raw_code

    def decide_claim(
        self,
        store: BaseStore,
        claim: dict[str, Any],
        decision: str,
        note: str,
        collection_location: str,
        custodian_user_id: str,
    ) -> tuple[dict[str, Any], str | None]:
        if claim["status"] in {ClaimStatus.RECOVERED.value, ClaimStatus.LOCKED.value}:
            raise ValueError("This claim can no longer be modified.")

        if decision == "reject":
            claim["status"] = ClaimStatus.REJECTED.value
            claim["custodian_note"] = note.strip() or "Claim declined by authorized custodian."
            claim["custodian_user_id"] = custodian_user_id
            claim["updated_at"] = utc_now_iso()
            store.save_claim(claim)
            return claim, None

        # Approve claim and reject any competing open claims on the same found item
        raw_code = self.issue_code_on_claim(claim, collection_location=collection_location)
        claim["status"] = ClaimStatus.APPROVED_FOR_COLLECTION.value
        claim["workflow_stage"] = WorkflowStage.COLLECTION_AUTHORIZED.value
        claim["custodian_note"] = note.strip() or "Approved after ownership verification review."
        claim["custodian_user_id"] = custodian_user_id
        claim["approved_at"] = utc_now_iso()
        claim["updated_at"] = utc_now_iso()
        store.save_claim(claim)

        # Update linked reports' workflow stage
        for rid in (claim["found_report_id"], claim["lost_report_id"]):
            rep = store.get_report(rid)
            if rep:
                rep["workflow_stage"] = WorkflowStage.COLLECTION_AUTHORIZED.value
                rep["status"] = "awaiting_collection"
                store.save_report(rep)

        # Close competing claims cleanly
        for other in store.list_claims(claim["namespace"], found_report_id=claim["found_report_id"]):
            if other["claim_id"] != claim["claim_id"] and other["status"] not in {
                ClaimStatus.REJECTED.value,
                ClaimStatus.RECOVERED.value,
            }:
                other["status"] = ClaimStatus.REJECTED.value
                other["custodian_note"] = "Superseded by another verified and approved claim."
                other["updated_at"] = utc_now_iso()
                store.save_claim(other)

        return claim, raw_code

    def confirm_handover(
        self,
        store: BaseStore,
        claim: dict[str, Any],
        submitted_code: str,
        custodian_user_id: str,
        custodian_note: str,
    ) -> tuple[bool, dict[str, Any], str]:
        settings = get_settings()

        def _verify_tx(current: dict[str, Any]) -> tuple[bool, dict[str, Any], str]:
            if current.get("collection_used") or current.get("status") == ClaimStatus.RECOVERED.value:
                return False, current, "Handover already completed; collection code is single-use."
            if current.get("status") != ClaimStatus.APPROVED_FOR_COLLECTION.value:
                return False, current, "Claim is not approved for collection."
            attempts = int(current.get("collection_attempts", 0))
            if attempts >= settings.max_handover_attempts:
                current["status"] = ClaimStatus.LOCKED.value
                current["updated_at"] = utc_now_iso()
                return False, current, "Collection code attempt limit exceeded; claim locked."

            expires_raw = current.get("collection_code_expires_at", "")
            try:
                expires_dt = datetime.fromisoformat(expires_raw.replace("Z", "+00:00"))
            except Exception:
                return False, current, "Invalid collection code expiry state."
            if datetime.now(UTC) > expires_dt:
                return False, current, "Collection code has expired."

            stored_hash = current.get("collection_code_hash", "")
            if not stored_hash or not verify_collection_code(submitted_code, stored_hash):
                current["collection_attempts"] = attempts + 1
                if current["collection_attempts"] >= settings.max_handover_attempts:
                    current["status"] = ClaimStatus.LOCKED.value
                current["updated_at"] = utc_now_iso()
                return False, current, "Invalid collection code."

            now = utc_now_iso()
            current["collection_used"] = True
            current["status"] = ClaimStatus.RECOVERED.value
            current["workflow_stage"] = WorkflowStage.RECOVERED.value
            current["handover_custodian_id"] = custodian_user_id
            current["handover_note"] = custodian_note.strip()
            current["recovered_at"] = now
            current["updated_at"] = now
            return True, current, "Physical handover confirmed. Item marked as recovered."

        return store.atomic_confirm_handover(
            claim_id=claim["claim_id"],
            found_report_id=claim["found_report_id"],
            lost_report_id=claim["lost_report_id"],
            verify_fn=_verify_tx,
        )
