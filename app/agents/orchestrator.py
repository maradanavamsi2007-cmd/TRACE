"""Agent Orchestrator: coordinates TRACE's 5 specialized agents across the recovery state machine."""

from __future__ import annotations

import uuid
from datetime import UTC
from typing import Any

from app.agents.intake import IntakeAgent
from app.agents.matching import MatchingAgent
from app.agents.notification import NotificationAgent
from app.agents.recovery import RecoveryAgent
from app.agents.verification import VerificationAgent
from app.config import get_settings
from app.repositories.store import BaseStore, utc_now_iso
from app.schemas.models import (
    ClaimStatus,
    PublicUser,
    ReportCreateMetadata,
    UserRole,
    WorkflowStage,
)
from app.security.auth import hash_password


class RecoveryOrchestrator:
    """Explicit workflow state machine coordinating Intake, Matching, Verification, Notification, and Recovery agents."""

    def __init__(self, store: BaseStore) -> None:
        self.store = store
        self.intake = IntakeAgent()
        self.matching = MatchingAgent()
        self.verification = VerificationAgent()
        self.notification = NotificationAgent()
        self.recovery = RecoveryAgent()
        self._ensure_seed_accounts()

    def _ensure_seed_accounts(self) -> None:
        settings = get_settings()
        # Ensure at least one production custodian account exists if none seeded via env
        if not self.store.get_user_by_email("custodian@campus.trace"):
            salt, digest = hash_password("TraceCustodian#2026")
            self.store.save_user(
                {
                    "user_id": "usr_prod_custodian",
                    "full_name": "Campus Security Custodian",
                    "email": "custodian@campus.trace",
                    "role": UserRole.CUSTODIAN.value,
                    "campus_unit": "Central Security Desk",
                    "password_salt": salt,
                    "password_hash": digest,
                    "is_demo": False,
                    "namespace": "prod",
                }
            )

        if settings.enable_demo:
            demo_users = [
                ("usr_demo_loser", "Aarav Mehta (Demo Claimant)", "demo_loser@trace.demo", UserRole.MEMBER.value, "Hostel Block C"),
                ("usr_demo_finder", "Diya Nair (Demo Finder)", "demo_finder@trace.demo", UserRole.MEMBER.value, "Main Library"),
                ("usr_demo_custodian", "R. Kulkarni (Demo Custodian)", "demo_custodian@trace.demo", UserRole.CUSTODIAN.value, "Central Security Desk"),
            ]
            for uid, name, email, role, unit in demo_users:
                if not self.store.get_user(uid):
                    salt, digest = hash_password("DemoSandboxOnly#2026")
                    self.store.save_user(
                        {
                            "user_id": uid,
                            "full_name": name,
                            "email": email,
                            "role": role,
                            "campus_unit": unit,
                            "password_salt": salt,
                            "password_hash": digest,
                            "is_demo": True,
                            "namespace": "demo",
                        }
                    )

    def _record_event(
        self,
        namespace: str,
        agent_name: str,
        action: str,
        safe_summary: str,
        workflow_stage: WorkflowStage,
        report_id: str = "",
        claim_id: str = "",
    ) -> None:
        self.store.add_timeline_event(
            {
                "event_id": f"evt_{uuid.uuid4().hex[:12]}",
                "namespace": namespace,
                "agent_name": agent_name,
                "action": action,
                "safe_summary": safe_summary,
                "workflow_stage": workflow_stage.value,
                "report_id": report_id,
                "claim_id": claim_id,
                "created_at": utc_now_iso(),
            }
        )

    def submit_report(
        self,
        metadata: ReportCreateMetadata,
        owner: PublicUser,
        image_payload: tuple[bytes, str] | None,
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        raw_bytes = image_payload[0] if image_payload else None
        report = self.intake.prepare_report(metadata, owner, raw_bytes)
        self.store.save_report(report)
        if image_payload:
            self.store.save_image(report["report_id"], image_payload[0], image_payload[1])

        self._record_event(
            namespace=owner.namespace,
            agent_name=self.intake.name,
            action=f"{report['report_type'].title()} report registered",
            safe_summary=f"Normalized {report['category']} report '{report['item_name']}' near {report['location']}.",
            workflow_stage=WorkflowStage.REPORT_SUBMITTED,
            report_id=report["report_id"],
        )

        matches = self.matching.match_for_report(self.store, report)
        if matches:
            report["workflow_stage"] = WorkflowStage.MATCH_ANALYSED.value
            self.store.save_report(report)
            self._record_event(
                namespace=owner.namespace,
                agent_name=self.matching.name,
                action="Candidate matches evaluated",
                safe_summary=f"Evaluated {len(matches)} compatible candidate(s) (mode: {matches[0]['analysis_mode']}).",
                workflow_stage=WorkflowStage.MATCH_ANALYSED,
                report_id=report["report_id"],
            )
            for m in matches:
                lost_rep = self.store.get_report(m["lost_report_id"])
                found_rep = self.store.get_report(m["found_report_id"])
                if lost_rep and lost_rep.get("workflow_stage") == WorkflowStage.REPORT_SUBMITTED.value:
                    lost_rep["workflow_stage"] = WorkflowStage.MATCH_ANALYSED.value
                    self.store.save_report(lost_rep)
                if found_rep and found_rep.get("workflow_stage") == WorkflowStage.REPORT_SUBMITTED.value:
                    found_rep["workflow_stage"] = WorkflowStage.MATCH_ANALYSED.value
                    self.store.save_report(found_rep)
                if lost_rep:
                    self.notification.notify(
                        store=self.store,
                        user_id=m["lost_owner_id"],
                        namespace=owner.namespace,
                        kind="potential_match",
                        title="Potential match identified",
                        message=f"A found {lost_rep['category']} item matches attributes of '{lost_rep['item_name']}'. Complete ownership verification to claim.",
                        dedupe_key=f"match:{m['match_id']}",
                        related_id=m["match_id"],
                    )

        return report, matches

    def initiate_claim(self, match_id: str, claimant: PublicUser) -> dict[str, Any]:
        match = self.store.get_match(match_id)
        if not match or match.get("namespace") != claimant.namespace:
            raise ValueError("Match not found.")
        if match.get("lost_owner_id") != claimant.user_id:
            raise PermissionError("Only the owner of the lost-item report can initiate a claim for this match.")

        found_rep = self.store.get_report(match["found_report_id"])
        lost_rep = self.store.get_report(match["lost_report_id"])
        if not found_rep or not lost_rep:
            raise ValueError("Linked report no longer exists.")
        if found_rep.get("status") == "recovered":
            raise ValueError("This item has already been recovered.")

        # Reuse active claim for same match if not rejected/recovered
        for existing in self.store.list_claims(claimant.namespace, found_report_id=found_rep["report_id"]):
            if existing.get("match_id") == match_id and existing.get("claimant_user_id") == claimant.user_id:
                return existing

        questions, q_mode = self.verification.generate_questions(found_rep)
        claim = {
            "claim_id": f"clm_{uuid.uuid4().hex[:12]}",
            "namespace": claimant.namespace,
            "match_id": match_id,
            "lost_report_id": lost_rep["report_id"],
            "found_report_id": found_rep["report_id"],
            "claimant_user_id": claimant.user_id,
            "claimant_name": claimant.full_name,
            "questions": questions,
            "question_mode": q_mode,
            "answers": [],
            "attempts_used": 0,
            "max_attempts": get_settings().max_verification_attempts,
            "evaluation": None,
            "evaluation_mode": None,
            "status": ClaimStatus.PENDING_ANSWERS.value,
            "workflow_stage": WorkflowStage.CLAIM_INITIATED.value,
            "collection_location": found_rep.get("suggested_handover_point", "Central Campus Security Desk"),
            "collection_code_hash": None,
            "collection_code_expires_at": None,
            "collection_attempts": 0,
            "collection_used": False,
            "custodian_note": "",
            "created_at": utc_now_iso(),
            "updated_at": utc_now_iso(),
            "recovered_at": None,
        }
        self.store.save_claim(claim)

        self._record_event(
            namespace=claimant.namespace,
            agent_name=self.verification.name,
            action="Ownership challenge issued",
            safe_summary=f"Generated {len(questions)} non-disclosing ownership questions for match {match_id}.",
            workflow_stage=WorkflowStage.CLAIM_INITIATED,
            report_id=found_rep["report_id"],
            claim_id=claim["claim_id"],
        )
        self.notification.notify(
            store=self.store,
            user_id=claimant.user_id,
            namespace=claimant.namespace,
            kind="verification_requested",
            title="Verification questions ready",
            message=f"Answer the ownership verification questions for '{found_rep['item_name']}' before possession can be reviewed.",
            dedupe_key=f"verify_req:{claim['claim_id']}",
            related_id=claim["claim_id"],
        )
        return claim

    def submit_claim_answers(
        self,
        claim_id: str,
        claimant: PublicUser,
        answers: list[str],
    ) -> dict[str, Any]:
        claim = self.store.get_claim(claim_id)
        if not claim or claim.get("namespace") != claimant.namespace:
            raise ValueError("Claim not found.")
        if claim.get("claimant_user_id") != claimant.user_id:
            raise PermissionError("You do not have permission to answer this claim.")
        if claim["status"] == ClaimStatus.LOCKED.value:
            raise PermissionError("Verification attempt limit reached. Claim is locked for custodian review.")
        if claim["status"] in {ClaimStatus.APPROVED_FOR_COLLECTION.value, ClaimStatus.RECOVERED.value}:
            raise ValueError("Claim is already approved or recovered.")

        attempts_used = int(claim.get("attempts_used", 0))
        max_attempts = int(claim.get("max_attempts", get_settings().max_verification_attempts))
        if attempts_used >= max_attempts:
            claim["status"] = ClaimStatus.LOCKED.value
            self.store.save_claim(claim)
            raise PermissionError("Verification attempt limit reached.")

        found_rep = self.store.get_report(claim["found_report_id"])
        if not found_rep:
            raise ValueError("Found report no longer exists.")

        evaluation, eval_mode = self.verification.evaluate_answers(
            found_rep, claim["questions"], answers
        )
        attempts_used += 1

        # Detect conflicting active claims on the same found item
        other_claims = [
            c
            for c in self.store.list_claims(claimant.namespace, found_report_id=found_rep["report_id"])
            if c["claim_id"] != claim_id
            and c["status"] not in {ClaimStatus.REJECTED.value, ClaimStatus.LOCKED.value}
        ]
        has_conflict = len(other_claims) > 0

        new_status = self.verification.resolve_claim_status(
            evaluation.recommendation, attempts_used, max_attempts, has_conflict
        )
        claim["answers"] = [a.strip() for a in answers]
        claim["attempts_used"] = attempts_used
        claim["evaluation"] = evaluation.model_dump()
        claim["evaluation_mode"] = eval_mode
        claim["status"] = new_status.value
        claim["workflow_stage"] = (
            WorkflowStage.CUSTODIAN_APPROVAL.value
            if new_status in {ClaimStatus.UNDER_CUSTODIAN_REVIEW, ClaimStatus.CONFLICT_REVIEW}
            else WorkflowStage.OWNERSHIP_EVALUATED.value
        )
        claim["updated_at"] = utc_now_iso()
        self.store.save_claim(claim)

        if has_conflict and new_status == ClaimStatus.CONFLICT_REVIEW:
            for oc in other_claims:
                if oc["status"] == ClaimStatus.UNDER_CUSTODIAN_REVIEW.value:
                    oc["status"] = ClaimStatus.CONFLICT_REVIEW.value
                    self.store.save_claim(oc)

        self._record_event(
            namespace=claimant.namespace,
            agent_name=self.verification.name,
            action="Ownership answers evaluated",
            safe_summary=f"Attempt {attempts_used}/{max_attempts}: recommendation '{evaluation.recommendation}' -> status '{new_status.value}'.",
            workflow_stage=WorkflowStage.OWNERSHIP_EVALUATED,
            report_id=found_rep["report_id"],
            claim_id=claim_id,
        )

        self.notification.notify(
            store=self.store,
            user_id=claimant.user_id,
            namespace=claimant.namespace,
            kind="verification_outcome",
            title="Ownership verification updated",
            message=f"Claim status: {new_status.value.replace('_', ' ')}. {evaluation.safe_summary}",
            dedupe_key=f"verify_out:{claim_id}:{attempts_used}",
            related_id=claim_id,
        )

        # Notify custodians in the same namespace when manual/conflict review or lockout occurs
        if new_status in {
            ClaimStatus.UNDER_CUSTODIAN_REVIEW,
            ClaimStatus.CONFLICT_REVIEW,
            ClaimStatus.LOCKED,
        }:
            custodian_id = "usr_demo_custodian" if claimant.namespace == "demo" else "usr_prod_custodian"
            self.notification.notify(
                store=self.store,
                user_id=custodian_id,
                namespace=claimant.namespace,
                kind="custodian_review",
                title="Custodian review required",
                message=f"Claim {claim_id} on '{found_rep['item_name']}' requires custodian decision ({new_status.value}).",
                dedupe_key=f"cust_rev:{claim_id}:{new_status.value}",
                related_id=claim_id,
            )

        return claim

    def decide_claim(
        self,
        claim_id: str,
        custodian: PublicUser,
        decision: str,
        note: str,
        collection_location: str,
    ) -> tuple[dict[str, Any], str | None]:
        claim = self.store.get_claim(claim_id)
        if not claim or claim.get("namespace") != custodian.namespace:
            raise ValueError("Claim not found.")

        updated, raw_code = self.recovery.decide_claim(
            store=self.store,
            claim=claim,
            decision=decision,
            note=note,
            collection_location=collection_location,
            custodian_user_id=custodian.user_id,
        )

        if decision == "approve":
            self._record_event(
                namespace=custodian.namespace,
                agent_name=self.recovery.name,
                action="Collection authorized by custodian",
                safe_summary=f"Claim {claim_id} approved. Single-use timed collection hash issued for {updated['collection_location']}.",
                workflow_stage=WorkflowStage.COLLECTION_AUTHORIZED,
                report_id=updated["found_report_id"],
                claim_id=claim_id,
            )
            self.notification.notify(
                store=self.store,
                user_id=updated["claimant_user_id"],
                namespace=custodian.namespace,
                kind="collection_approved",
                title="Collection approved",
                message=f"Your claim is approved. Generate your single-use collection pass and visit {updated['collection_location']}.",
                dedupe_key=f"approved:{claim_id}",
                related_id=claim_id,
            )
        else:
            self._record_event(
                namespace=custodian.namespace,
                agent_name=self.recovery.name,
                action="Claim declined by custodian",
                safe_summary=f"Claim {claim_id} declined during custodian review.",
                workflow_stage=WorkflowStage.CUSTODIAN_APPROVAL,
                report_id=updated["found_report_id"],
                claim_id=claim_id,
            )
            self.notification.notify(
                store=self.store,
                user_id=updated["claimant_user_id"],
                namespace=custodian.namespace,
                kind="verification_outcome",
                title="Claim declined",
                message=f"Custodian declined claim {claim_id}: {updated['custodian_note']}",
                dedupe_key=f"declined:{claim_id}",
                related_id=claim_id,
            )

        return updated, raw_code

    def issue_claimant_code(self, claim_id: str, claimant: PublicUser) -> tuple[dict[str, Any], str]:
        claim = self.store.get_claim(claim_id)
        if not claim or claim.get("namespace") != claimant.namespace:
            raise ValueError("Claim not found.")
        if claim.get("claimant_user_id") != claimant.user_id:
            raise PermissionError("Only the verified claimant can issue their collection code.")
        if claim.get("status") != ClaimStatus.APPROVED_FOR_COLLECTION.value or claim.get("collection_used"):
            raise ValueError("Claim is not eligible for collection code issuance.")

        raw_code = self.recovery.issue_code_on_claim(claim)
        claim["updated_at"] = utc_now_iso()
        self.store.save_claim(claim)
        self._record_event(
            namespace=claimant.namespace,
            agent_name=self.recovery.name,
            action="Collection pass rotated by claimant",
            safe_summary=f"Fresh single-use collection pass hash issued for claim {claim_id}.",
            workflow_stage=WorkflowStage.COLLECTION_AUTHORIZED,
            report_id=claim["found_report_id"],
            claim_id=claim_id,
        )
        return claim, raw_code

    def confirm_handover(
        self,
        claim_id: str,
        custodian: PublicUser,
        collection_code: str,
        custodian_note: str,
    ) -> tuple[bool, dict[str, Any], str]:
        claim = self.store.get_claim(claim_id)
        if not claim or claim.get("namespace") != custodian.namespace:
            raise ValueError("Claim not found.")

        ok, updated, msg = self.recovery.confirm_handover(
            store=self.store,
            claim=claim,
            submitted_code=collection_code,
            custodian_user_id=custodian.user_id,
            custodian_note=custodian_note,
        )
        if ok:
            self._record_event(
                namespace=custodian.namespace,
                agent_name=self.recovery.name,
                action="Physical handover confirmed",
                safe_summary=f"Atomic handover completed for claim {claim_id}. Item marked recovered.",
                workflow_stage=WorkflowStage.RECOVERED,
                report_id=claim["found_report_id"],
                claim_id=claim_id,
            )
            for uid in {claim["claimant_user_id"], (self.store.get_report(claim["found_report_id"]) or {}).get("owner_user_id", "")}:
                if uid:
                    self.notification.notify(
                        store=self.store,
                        user_id=uid,
                        namespace=custodian.namespace,
                        kind="handover_confirmed",
                        title="Item recovered",
                        message=f"Physical handover confirmed for claim {claim_id}. Recovery complete.",
                        dedupe_key=f"recovered:{claim_id}:{uid}",
                        related_id=claim_id,
                    )
        return ok, updated, msg

    def seed_demo_scenario(self) -> dict[str, Any]:
        """Populate an isolated demonstration dataset in namespace='demo' using real workflow logic."""
        self.store.reset_namespace("demo")
        self._ensure_seed_accounts()

        loser = PublicUser(
            user_id="usr_demo_loser",
            full_name="Aarav Mehta (Demo Claimant)",
            email="demo_loser@trace.demo",
            role=UserRole.MEMBER,
            campus_unit="Hostel Block C",
            is_demo=True,
            namespace="demo",
        )
        finder = PublicUser(
            user_id="usr_demo_finder",
            full_name="Diya Nair (Demo Finder)",
            email="demo_finder@trace.demo",
            role=UserRole.MEMBER,
            campus_unit="Main Library",
            is_demo=True,
            namespace="demo",
        )

        from datetime import datetime, timedelta

        lost_time = datetime.now(UTC) - timedelta(hours=5)
        found_time = datetime.now(UTC) - timedelta(hours=3)

        lost_report, _ = self.submit_report(
            ReportCreateMetadata(
                report_type="lost",
                item_name="Matte Black Wireless Earbuds Case",
                category="electronics",
                description="Sony matte black wireless earbuds charging case lost on the second floor reading table near the window.",
                location="Central Library 2nd Floor",
                incident_at=lost_time,
                suggested_handover_point="Main Library Circulation Desk",
            ),
            owner=loser,
            image_payload=None,
        )
        found_report, matches = self.submit_report(
            ReportCreateMetadata(
                report_type="found",
                item_name="Black Wireless Earbuds Charging Case",
                category="electronics",
                description="Found matte black wireless earbuds case left beside a power outlet on the 2nd floor of Central Library.",
                location="Central Library 2nd Floor Reading Wing",
                incident_at=found_time,
                private_evidence="Small gold star sticker inside lid, custom Bluetooth name AaravPods, light diagonal scratch near USB-C port",
                suggested_handover_point="Central Campus Security Desk, Block A",
            ),
            owner=finder,
            image_payload=None,
        )

        return {
            "lost_report_id": lost_report["report_id"],
            "found_report_id": found_report["report_id"],
            "matches_created": len(matches),
            "top_match_id": matches[0]["match_id"] if matches else None,
        }
