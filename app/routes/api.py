"""FastAPI routes for authentication, reporting, matching, verification, custodian handover, and dashboard."""

from __future__ import annotations

import base64
import uuid
from datetime import datetime
from io import BytesIO
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import Response as RawResponse
from PIL import Image, ImageOps, UnidentifiedImageError
from pydantic import BaseModel, Field

from app.agents.orchestrator import RecoveryOrchestrator
from app.config import get_settings
from app.repositories.store import BaseStore
from app.schemas.models import (
    ClaimAnswersRequest,
    ClaimInitiateRequest,
    CustodianDecisionRequest,
    DemoSwitchRequest,
    HandoverConfirmRequest,
    ItemCategory,
    LoginRequest,
    PublicUser,
    RegisterRequest,
    ReportCreateMetadata,
    ReportType,
    UserRole,
)
from app.security.auth import (
    create_session_token,
    decode_session_token,
    enforce_rate_limit,
    hash_password,
    require_csrf,
    require_custodian,
    verify_password,
)
from app.security.uploads import ALLOWED_PIL_FORMATS, MAX_PROCESSED_SIDE

router = APIRouter(prefix="/api")
SESSION_COOKIE = "trace_session"


class JsonReportPayload(BaseModel):
    report_type: ReportType
    item_name: str = Field(min_length=2, max_length=100)
    category: ItemCategory
    description: str = Field(min_length=8, max_length=1000)
    location: str = Field(min_length=2, max_length=150)
    incident_at: datetime
    private_evidence: str = Field(default="", max_length=600)
    suggested_handover_point: str = Field(default="Central Campus Security Desk", max_length=140)
    image_base64: str | None = Field(default=None, max_length=6_000_000)


def get_orchestrator(request: Request) -> RecoveryOrchestrator:
    return request.app.state.orchestrator


def get_store(request: Request) -> BaseStore:
    return request.app.state.store


def _user_to_public(user_doc: dict[str, Any]) -> PublicUser:
    return PublicUser(
        user_id=user_doc["user_id"],
        full_name=user_doc["full_name"],
        email=user_doc["email"],
        role=UserRole(user_doc["role"]),
        campus_unit=user_doc.get("campus_unit", "Main Campus"),
        is_demo=bool(user_doc.get("is_demo", False)),
        namespace=user_doc.get("namespace", "prod"),
    )


def get_current_user(
    request: Request,
    store: BaseStore = Depends(get_store),
) -> PublicUser:
    token = request.cookies.get(SESSION_COOKIE, "")
    payload = decode_session_token(token)
    if not payload:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")
    require_csrf(request, payload)
    user_doc = store.get_user(str(payload["uid"]))
    if not user_doc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session invalid.")
    return _user_to_public(user_doc)


def _set_session_cookie(response: Response, user: PublicUser) -> str:
    settings = get_settings()
    token, csrf_token = create_session_token(user)
    response.set_cookie(
        key=SESSION_COOKIE,
        value=token,
        httponly=True,
        samesite="lax",
        secure=settings.app_env == "production",
        max_age=settings.session_ttl_hours * 3600,
        path="/",
    )
    return csrf_token


def _sanitize_base64_image(image_base64: str | None) -> tuple[bytes, str] | None:
    if not image_base64:
        return None
    settings = get_settings()
    encoded = image_base64.split(",", 1)[-1].strip()
    if not encoded:
        return None
    try:
        raw = base64.b64decode(encoded, validate=True)
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid base64 image encoding.") from exc
    if len(raw) > settings.max_upload_bytes:
        raise HTTPException(status_code=413, detail="Image exceeds the 4 MB upload limit.")
    try:
        with Image.open(BytesIO(raw)) as probe:
            probe.verify()
        with Image.open(BytesIO(raw)) as img:
            fmt = (img.format or "").upper()
            if fmt not in ALLOWED_PIL_FORMATS:
                raise HTTPException(status_code=400, detail="Unsupported image format. Use JPEG, PNG, or WebP.")
            w, h = img.size
            if w <= 0 or h <= 0 or w > settings.max_image_dimension or h > settings.max_image_dimension:
                raise HTTPException(status_code=400, detail="Image dimensions exceed safe limits.")
            img = ImageOps.exif_transpose(img)
            img.thumbnail((MAX_PROCESSED_SIDE, MAX_PROCESSED_SIDE))
            if fmt == "JPEG" and img.mode not in ("RGB", "L"):
                img = img.convert("RGB")
            elif fmt in ("PNG", "WEBP") and img.mode not in ("RGB", "RGBA"):
                img = img.convert("RGBA")
            out = BytesIO()
            save_kwargs = {"quality": 85} if fmt in ("JPEG", "WEBP") else {"optimize": True}
            img.save(out, format=fmt, **save_kwargs)
            return out.getvalue(), ALLOWED_PIL_FORMATS[fmt]
    except HTTPException:
        raise
    except (UnidentifiedImageError, OSError, ValueError) as exc:
        raise HTTPException(status_code=400, detail="Invalid or corrupted image file.") from exc


def _public_report_view(rep: dict[str, Any], viewer: PublicUser) -> dict[str, Any]:
    is_owner = rep.get("owner_user_id") == viewer.user_id
    can_see_evidence = is_owner or viewer.role == UserRole.CUSTODIAN
    return {
        "report_id": rep["report_id"],
        "report_type": rep["report_type"],
        "item_name": rep["item_name"],
        "category": rep["category"],
        "description": rep["description"],
        "location": rep["location"],
        "incident_at": rep["incident_at"],
        "has_image": bool(rep.get("has_image")),
        "image_protected": bool(rep.get("image_protected")),
        "workflow_stage": rep["workflow_stage"],
        "status": rep["status"],
        "owner_user_id": rep["owner_user_id"],
        "owner_display_name": rep["owner_display_name"] if can_see_evidence else "Verified Campus Member",
        "is_owner": is_owner,
        "has_private_evidence": bool(rep.get("private_evidence")),
        "private_evidence": rep.get("private_evidence") if can_see_evidence else None,
        "suggested_handover_point": rep.get("suggested_handover_point", "Central Campus Security Desk"),
        "created_at": rep["created_at"],
        "recovered_at": rep.get("recovered_at"),
        "namespace": rep["namespace"],
    }


def _safe_claim_view(claim: dict[str, Any], viewer: PublicUser) -> dict[str, Any]:
    return {
        "claim_id": claim["claim_id"],
        "match_id": claim["match_id"],
        "lost_report_id": claim["lost_report_id"],
        "found_report_id": claim["found_report_id"],
        "claimant_user_id": claim["claimant_user_id"],
        "claimant_name": claim["claimant_name"] if (viewer.role == UserRole.CUSTODIAN or claim["claimant_user_id"] == viewer.user_id) else "Claimant",
        "questions": claim["questions"],
        "question_mode": claim.get("question_mode"),
        "answers": claim["answers"] if (viewer.role == UserRole.CUSTODIAN or claim["claimant_user_id"] == viewer.user_id) else [],
        "attempts_used": claim["attempts_used"],
        "max_attempts": claim["max_attempts"],
        "evaluation": claim.get("evaluation"),
        "evaluation_mode": claim.get("evaluation_mode"),
        "status": claim["status"],
        "workflow_stage": claim["workflow_stage"],
        "collection_location": claim.get("collection_location"),
        "has_collection_code": bool(claim.get("collection_code_hash")),
        "collection_code_expires_at": claim.get("collection_code_expires_at"),
        "collection_used": bool(claim.get("collection_used", False)),
        "custodian_note": claim.get("custodian_note", ""),
        "created_at": claim["created_at"],
        "updated_at": claim["updated_at"],
        "recovered_at": claim.get("recovered_at"),
        "namespace": claim["namespace"],
    }


@router.get("/health")
def health(store: BaseStore = Depends(get_store)) -> dict[str, Any]:
    settings = get_settings()
    return {
        "status": "ok",
        "service": settings.app_name,
        "storage_backend": store.backend_name,
        "gemini_configured": bool(settings.gemini_api_key),
        "gemini_model": settings.gemini_model if settings.gemini_api_key else None,
        "demo_enabled": settings.enable_demo,
    }


@router.post("/auth/register")
def register(
    payload: RegisterRequest,
    request: Request,
    response: Response,
    store: BaseStore = Depends(get_store),
) -> dict[str, Any]:
    enforce_rate_limit(request, "auth", limit=20, window_seconds=60)
    if store.get_user_by_email(payload.email):
        raise HTTPException(status_code=409, detail="An account with this email already exists.")
    salt, digest = hash_password(payload.password)
    # Role is strictly server-assigned as member; client input cannot grant custodian privileges
    user_doc = {
        "user_id": f"usr_{uuid.uuid4().hex[:12]}",
        "full_name": payload.full_name.strip(),
        "email": payload.email,
        "role": UserRole.MEMBER.value,
        "campus_unit": payload.campus_unit.strip(),
        "password_salt": salt,
        "password_hash": digest,
        "is_demo": False,
        "namespace": "prod",
    }
    store.save_user(user_doc)
    pub = _user_to_public(user_doc)
    csrf = _set_session_cookie(response, pub)
    return {"user": pub.model_dump(), "csrf_token": csrf}


@router.post("/auth/login")
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    store: BaseStore = Depends(get_store),
) -> dict[str, Any]:
    enforce_rate_limit(request, "auth", limit=25, window_seconds=60)
    user_doc = store.get_user_by_email(payload.email)
    if not user_doc or user_doc.get("is_demo"):
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    if not verify_password(payload.password, user_doc["password_salt"], user_doc["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    pub = _user_to_public(user_doc)
    csrf = _set_session_cookie(response, pub)
    return {"user": pub.model_dump(), "csrf_token": csrf}


@router.post("/auth/logout")
def logout(response: Response) -> dict[str, str]:
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"status": "signed_out"}


@router.get("/auth/me")
def me(request: Request, store: BaseStore = Depends(get_store)) -> dict[str, Any]:
    token = request.cookies.get(SESSION_COOKIE, "")
    payload = decode_session_token(token)
    if not payload:
        return {"authenticated": False, "user": None, "csrf_token": None}
    user_doc = store.get_user(str(payload["uid"]))
    if not user_doc:
        return {"authenticated": False, "user": None, "csrf_token": None}
    return {
        "authenticated": True,
        "user": _user_to_public(user_doc).model_dump(),
        "csrf_token": payload.get("csrf"),
    }


@router.post("/demo/session")
def demo_session(
    payload: DemoSwitchRequest,
    response: Response,
    orch: RecoveryOrchestrator = Depends(get_orchestrator),
    store: BaseStore = Depends(get_store),
) -> dict[str, Any]:
    settings = get_settings()
    if not settings.enable_demo:
        raise HTTPException(status_code=404, detail="Demonstration mode is disabled.")
    uid_map = {
        "loser": "usr_demo_loser",
        "finder": "usr_demo_finder",
        "custodian": "usr_demo_custodian",
    }
    user_doc = store.get_user(uid_map[payload.persona])
    if not user_doc:
        raise HTTPException(status_code=500, detail="Demo persona unavailable.")
    if not store.list_reports("demo"):
        orch.seed_demo_scenario()
    pub = _user_to_public(user_doc)
    csrf = _set_session_cookie(response, pub)
    return {"user": pub.model_dump(), "csrf_token": csrf}


@router.post("/demo/reset")
def demo_reset(
    user: PublicUser = Depends(get_current_user),
    orch: RecoveryOrchestrator = Depends(get_orchestrator),
) -> dict[str, Any]:
    if not user.is_demo:
        raise HTTPException(status_code=403, detail="Only demo sandbox sessions can reset demo data.")
    summary = orch.seed_demo_scenario()
    return {"status": "reset", "summary": summary}


@router.post("/reports", status_code=201)
def create_report(
    payload: JsonReportPayload,
    request: Request,
    user: PublicUser = Depends(get_current_user),
    orch: RecoveryOrchestrator = Depends(get_orchestrator),
) -> dict[str, Any]:
    enforce_rate_limit(request, "report", limit=20, window_seconds=60)
    image_payload = _sanitize_base64_image(payload.image_base64)
    meta = ReportCreateMetadata(
        report_type=payload.report_type,
        item_name=payload.item_name,
        category=payload.category,
        description=payload.description,
        location=payload.location,
        incident_at=payload.incident_at,
        private_evidence=payload.private_evidence,
        suggested_handover_point=payload.suggested_handover_point,
    )
    try:
        report, matches = orch.submit_report(meta, user, image_payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "report": _public_report_view(report, user),
        "matches_found": len(matches),
        "matches": matches,
    }


@router.get("/reports")
def list_reports(
    report_type: str | None = None,
    user: PublicUser = Depends(get_current_user),
    store: BaseStore = Depends(get_store),
) -> dict[str, Any]:
    reports = store.list_reports(namespace=user.namespace, report_type=report_type)
    # Members see their own reports plus open/awaiting public found listings (without private evidence)
    visible = [
        _public_report_view(r, user)
        for r in reports
        if user.role == UserRole.CUSTODIAN or r["owner_user_id"] == user.user_id
    ]
    return {"reports": visible}


@router.get("/reports/{report_id}/image")
def get_report_image(
    report_id: str,
    user: PublicUser = Depends(get_current_user),
    store: BaseStore = Depends(get_store),
) -> RawResponse:
    rep = store.get_report(report_id)
    if not rep or rep.get("namespace") != user.namespace:
        raise HTTPException(status_code=404, detail="Report not found.")
    # Found-item images stay protected to owner and custodian so hidden clues don't leak
    if rep.get("image_protected") and rep.get("owner_user_id") != user.user_id and user.role != UserRole.CUSTODIAN:
        raise HTTPException(status_code=403, detail="Protected found-item images are restricted to the finder and custodian.")
    if not rep.get("image_protected") and rep.get("owner_user_id") != user.user_id and user.role != UserRole.CUSTODIAN:
        raise HTTPException(status_code=403, detail="Access denied.")
    img = store.get_image(report_id)
    if not img:
        raise HTTPException(status_code=404, detail="No image stored for this report.")
    return RawResponse(content=img[0], media_type=img[1], headers={"Cache-Control": "private, no-store"})


@router.get("/matches")
def list_matches(
    user: PublicUser = Depends(get_current_user),
    store: BaseStore = Depends(get_store),
) -> dict[str, Any]:
    all_matches = store.list_matches(user.namespace)
    enriched: list[dict[str, Any]] = []
    for m in all_matches:
        if user.role != UserRole.CUSTODIAN and user.user_id not in {m["lost_owner_id"], m["found_owner_id"]}:
            continue
        lost_rep = store.get_report(m["lost_report_id"])
        found_rep = store.get_report(m["found_report_id"])
        if not lost_rep or not found_rep:
            continue
        item = dict(m)
        item["lost_item"] = _public_report_view(lost_rep, user)
        item["found_item"] = _public_report_view(found_rep, user)
        enriched.append(item)
    return {"matches": enriched}


@router.post("/claims", status_code=201)
def create_claim(
    payload: ClaimInitiateRequest,
    request: Request,
    user: PublicUser = Depends(get_current_user),
    orch: RecoveryOrchestrator = Depends(get_orchestrator),
) -> dict[str, Any]:
    enforce_rate_limit(request, "claim", limit=20, window_seconds=60)
    try:
        claim = orch.initiate_claim(payload.match_id, user)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"claim": _safe_claim_view(claim, user)}


@router.post("/claims/{claim_id}/verify")
def submit_verification_answers(
    claim_id: str,
    payload: ClaimAnswersRequest,
    request: Request,
    user: PublicUser = Depends(get_current_user),
    orch: RecoveryOrchestrator = Depends(get_orchestrator),
) -> dict[str, Any]:
    enforce_rate_limit(request, "verify", limit=15, window_seconds=60)
    try:
        claim = orch.submit_claim_answers(claim_id, user, payload.answers)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"claim": _safe_claim_view(claim, user)}


@router.get("/claims")
def list_claims(
    user: PublicUser = Depends(get_current_user),
    store: BaseStore = Depends(get_store),
) -> dict[str, Any]:
    claims = store.list_claims(user.namespace)
    visible = []
    for c in claims:
        if user.role == UserRole.CUSTODIAN or c["claimant_user_id"] == user.user_id:
            view = _safe_claim_view(c, user)
            found_rep = store.get_report(c["found_report_id"])
            if found_rep:
                view["found_item"] = _public_report_view(found_rep, user)
            visible.append(view)
    return {"claims": visible}


@router.post("/claims/{claim_id}/decision")
def custodian_decision(
    claim_id: str,
    payload: CustodianDecisionRequest,
    user: PublicUser = Depends(get_current_user),
    orch: RecoveryOrchestrator = Depends(get_orchestrator),
) -> dict[str, Any]:
    require_custodian(user)
    try:
        claim, raw_code = orch.decide_claim(
            claim_id=claim_id,
            custodian=user,
            decision=payload.decision,
            note=payload.note,
            collection_location=payload.collection_location,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "claim": _safe_claim_view(claim, user),
        "collection_code": raw_code,
    }


@router.post("/claims/{claim_id}/issue-code")
def issue_claimant_collection_code(
    claim_id: str,
    request: Request,
    user: PublicUser = Depends(get_current_user),
    orch: RecoveryOrchestrator = Depends(get_orchestrator),
) -> dict[str, Any]:
    enforce_rate_limit(request, "issue_code", limit=10, window_seconds=60)
    try:
        claim, raw_code = orch.issue_claimant_code(claim_id, user)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "claim": _safe_claim_view(claim, user),
        "collection_code": raw_code,
        "notice": "Store this single-use code safely. It is never persisted in plain text.",
    }


@router.post("/claims/{claim_id}/handover")
def confirm_handover(
    claim_id: str,
    payload: HandoverConfirmRequest,
    request: Request,
    user: PublicUser = Depends(get_current_user),
    orch: RecoveryOrchestrator = Depends(get_orchestrator),
) -> dict[str, Any]:
    enforce_rate_limit(request, "handover", limit=15, window_seconds=60)
    require_custodian(user)
    try:
        ok, updated, msg = orch.confirm_handover(
            claim_id=claim_id,
            custodian=user,
            collection_code=payload.collection_code,
            custodian_note=payload.custodian_note,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    return {"status": "recovered", "message": msg, "claim": _safe_claim_view(updated, user)}


@router.get("/notifications")
def list_notifications(
    user: PublicUser = Depends(get_current_user),
    store: BaseStore = Depends(get_store),
) -> dict[str, Any]:
    return {"notifications": store.list_notifications(user.user_id, user.namespace)}


@router.post("/notifications/{notification_id}/read")
def mark_notification_read(
    notification_id: str,
    user: PublicUser = Depends(get_current_user),
    store: BaseStore = Depends(get_store),
) -> dict[str, Any]:
    ok = store.mark_notification_read(notification_id, user.user_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Notification not found.")
    return {"status": "read"}


@router.get("/timeline")
def get_timeline(
    user: PublicUser = Depends(get_current_user),
    store: BaseStore = Depends(get_store),
) -> dict[str, Any]:
    return {"events": store.list_timeline_events(user.namespace, limit=60)}


@router.get("/dashboard")
def get_dashboard(
    user: PublicUser = Depends(get_current_user),
    store: BaseStore = Depends(get_store),
) -> dict[str, Any]:
    reports = store.list_reports(user.namespace)
    matches = store.list_matches(user.namespace)
    claims = store.list_claims(user.namespace)

    lost_count = sum(1 for r in reports if r["report_type"] == "lost")
    found_count = sum(1 for r in reports if r["report_type"] == "found")
    awaiting_collection = sum(1 for c in claims if c["status"] == "approved_for_collection")
    recovered_claims = [c for c in claims if c["status"] == "recovered"]
    pending_claims = sum(
        1
        for c in claims
        if c["status"] in {"pending_answers", "under_custodian_review", "conflict_review"}
    )

    durations_hours: list[float] = []
    for c in recovered_claims:
        lost_rep = store.get_report(c["lost_report_id"])
        if lost_rep and c.get("recovered_at") and lost_rep.get("created_at"):
            try:
                start = datetime.fromisoformat(lost_rep["created_at"].replace("Z", "+00:00"))
                end = datetime.fromisoformat(c["recovered_at"].replace("Z", "+00:00"))
                durations_hours.append(max(0.0, (end - start).total_seconds() / 3600.0))
            except Exception:
                pass

    avg_hours = round(sum(durations_hours) / len(durations_hours), 2) if durations_hours else None

    return {
        "namespace": user.namespace,
        "is_demo": user.is_demo,
        "storage_backend": store.backend_name,
        "metrics": {
            "lost_reports": lost_count,
            "found_reports": found_count,
            "potential_matches": len(matches),
            "pending_claims": pending_claims,
            "awaiting_collection": awaiting_collection,
            "recovered_items": len(recovered_claims),
            "avg_recovery_hours": avg_hours,
        },
    }
