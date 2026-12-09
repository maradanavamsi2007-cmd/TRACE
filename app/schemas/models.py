"""Pydantic schemas for TRACE domain models, API payloads, and structured AI outputs."""

from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, Field, field_validator


class UserRole(StrEnum):
    MEMBER = "member"
    CUSTODIAN = "custodian"


class ReportType(StrEnum):
    LOST = "lost"
    FOUND = "found"


class ItemCategory(StrEnum):
    ELECTRONICS = "electronics"
    WALLET_ID = "wallet_id"
    KEYS = "keys"
    BAGS = "bags"
    DOCUMENTS = "documents"
    ACCESSORIES = "accessories"
    BOOKS_STATIONERY = "books_stationery"
    OTHER = "other"


class WorkflowStage(StrEnum):
    REPORT_SUBMITTED = "report_submitted"
    CANDIDATE_IDENTIFIED = "candidate_identified"
    MATCH_ANALYSED = "match_analysed"
    CLAIM_INITIATED = "claim_initiated"
    OWNERSHIP_EVALUATED = "ownership_evaluated"
    CUSTODIAN_APPROVAL = "custodian_approval"
    COLLECTION_AUTHORIZED = "collection_authorized"
    HANDOVER_CONFIRMED = "handover_confirmed"
    RECOVERED = "recovered"


class ClaimStatus(StrEnum):
    PENDING_ANSWERS = "pending_answers"
    UNDER_CUSTODIAN_REVIEW = "under_custodian_review"
    CONFLICT_REVIEW = "conflict_review"
    REJECTED = "rejected"
    LOCKED = "locked"
    APPROVED_FOR_COLLECTION = "approved_for_collection"
    RECOVERED = "recovered"


# --- Auth Schemas ---
class RegisterRequest(BaseModel):
    full_name: str = Field(min_length=2, max_length=80)
    email: str = Field(min_length=5, max_length=120)
    password: str = Field(min_length=8, max_length=128)
    campus_unit: str = Field(default="Main Campus", min_length=2, max_length=80)

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        cleaned = v.strip().lower()
        if "@" not in cleaned or "." not in cleaned.split("@")[-1]:
            raise ValueError("Invalid email address")
        return cleaned


class LoginRequest(BaseModel):
    email: str = Field(min_length=5, max_length=120)
    password: str = Field(min_length=1, max_length=128)


class DemoSwitchRequest(BaseModel):
    persona: Literal["loser", "finder", "custodian"]


class PublicUser(BaseModel):
    user_id: str
    full_name: str
    email: str
    role: UserRole
    campus_unit: str
    is_demo: bool = False
    namespace: str = "prod"


# --- Report Schemas ---
class ReportCreateMetadata(BaseModel):
    report_type: ReportType
    item_name: str = Field(min_length=2, max_length=100)
    category: ItemCategory
    description: str = Field(min_length=8, max_length=1000)
    location: str = Field(min_length=2, max_length=150)
    incident_at: datetime
    private_evidence: str = Field(default="", max_length=600)
    suggested_handover_point: str = Field(default="Central Campus Security Desk", max_length=140)


class PublicReportView(BaseModel):
    report_id: str
    report_type: ReportType
    item_name: str
    category: ItemCategory
    description: str
    location: str
    incident_at: str
    has_image: bool
    image_protected: bool
    workflow_stage: WorkflowStage
    status: str
    owner_user_id: str
    owner_display_name: str
    is_owner: bool = False
    has_private_evidence: bool = False
    private_evidence: str | None = None
    suggested_handover_point: str
    created_at: str
    namespace: str = "prod"


# --- AI Structured Output Schemas ---
class GeminiMatchAssessment(BaseModel):
    visual_similarity: float = Field(ge=0.0, le=1.0)
    description_similarity: float = Field(ge=0.0, le=1.0)
    location_compatibility: float = Field(ge=0.0, le=1.0)
    time_compatibility: float = Field(ge=0.0, le=1.0)
    overall_assessment: Literal["strong_candidate", "moderate_candidate", "weak_candidate"]
    safe_explanation: str = Field(min_length=5, max_length=400)
    red_flags: list[str] = Field(default_factory=list)


class GeminiQuestionSet(BaseModel):
    questions: list[str] = Field(min_length=2, max_length=3)


class GeminiAnswerEvaluation(BaseModel):
    recommendation: Literal["eligible_for_custodian_approval", "ambiguous_review", "likely_mismatch"]
    alignment_score: float = Field(ge=0.0, le=1.0)
    safe_summary: str = Field(min_length=5, max_length=350)


# --- Claim / Verification / Handover ---
class ClaimInitiateRequest(BaseModel):
    match_id: str = Field(min_length=4, max_length=64)


class ClaimAnswersRequest(BaseModel):
    answers: list[str] = Field(min_length=2, max_length=3)


class CustodianDecisionRequest(BaseModel):
    decision: Literal["approve", "reject"]
    note: str = Field(default="", max_length=300)
    collection_location: str = Field(default="Central Campus Security Desk, Block A", max_length=140)


class HandoverConfirmRequest(BaseModel):
    collection_code: str = Field(min_length=4, max_length=32)
    custodian_note: str = Field(default="Verified student ID and physical item.", max_length=300)
