"""Persistence layer supporting Google Cloud Firestore (Native) and thread-safe in-memory storage."""

from __future__ import annotations

import base64
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from app.config import get_settings


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


class BaseStore:
    """Repository interface for TRACE records, private images, and atomic handover transitions."""

    backend_name: str = "memory"

    def get_user_by_email(self, email: str) -> dict[str, Any] | None:
        raise NotImplementedError

    def get_user(self, user_id: str) -> dict[str, Any] | None:
        raise NotImplementedError

    def save_user(self, user: dict[str, Any]) -> None:
        raise NotImplementedError

    def save_report(self, report: dict[str, Any]) -> None:
        raise NotImplementedError

    def get_report(self, report_id: str) -> dict[str, Any] | None:
        raise NotImplementedError

    def list_reports(
        self,
        namespace: str,
        report_type: str | None = None,
        status: str | None = None,
    ) -> list[dict[str, Any]]:
        raise NotImplementedError

    def save_image(self, report_id: str, image_bytes: bytes, content_type: str) -> None:
        raise NotImplementedError

    def get_image(self, report_id: str) -> tuple[bytes, str] | None:
        raise NotImplementedError

    def save_match(self, match: dict[str, Any]) -> None:
        raise NotImplementedError

    def get_match(self, match_id: str) -> dict[str, Any] | None:
        raise NotImplementedError

    def list_matches(self, namespace: str) -> list[dict[str, Any]]:
        raise NotImplementedError

    def find_match_by_pair(self, lost_id: str, found_id: str) -> dict[str, Any] | None:
        raise NotImplementedError

    def save_claim(self, claim: dict[str, Any]) -> None:
        raise NotImplementedError

    def get_claim(self, claim_id: str) -> dict[str, Any] | None:
        raise NotImplementedError

    def list_claims(self, namespace: str, found_report_id: str | None = None) -> list[dict[str, Any]]:
        raise NotImplementedError

    def atomic_confirm_handover(
        self,
        claim_id: str,
        found_report_id: str,
        lost_report_id: str,
        verify_fn: Callable[[dict[str, Any]], tuple[bool, dict[str, Any], str]],
    ) -> tuple[bool, dict[str, Any], str]:
        raise NotImplementedError

    def save_notification(self, notification: dict[str, Any]) -> bool:
        """Persist notification if dedupe_key not already present. Returns True if newly stored."""
        raise NotImplementedError

    def list_notifications(self, user_id: str, namespace: str) -> list[dict[str, Any]]:
        raise NotImplementedError

    def mark_notification_read(self, notification_id: str, user_id: str) -> bool:
        raise NotImplementedError

    def add_timeline_event(self, event: dict[str, Any]) -> None:
        raise NotImplementedError

    def list_timeline_events(self, namespace: str, limit: int = 80) -> list[dict[str, Any]]:
        raise NotImplementedError

    def reset_namespace(self, namespace: str) -> None:
        raise NotImplementedError


class MemoryStore(BaseStore):
    """Thread-safe in-memory repository for local development and deterministic tests."""

    backend_name = "memory"

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.users: dict[str, dict[str, Any]] = {}
        self.users_by_email: dict[str, str] = {}
        self.reports: dict[str, dict[str, Any]] = {}
        self.images: dict[str, tuple[bytes, str]] = {}
        self.matches: dict[str, dict[str, Any]] = {}
        self.claims: dict[str, dict[str, Any]] = {}
        self.notifications: dict[str, dict[str, Any]] = {}
        self.notif_dedupe: set[str] = set()
        self.timeline: list[dict[str, Any]] = []

    def get_user_by_email(self, email: str) -> dict[str, Any] | None:
        with self._lock:
            uid = self.users_by_email.get(email.strip().lower())
            return dict(self.users[uid]) if uid and uid in self.users else None

    def get_user(self, user_id: str) -> dict[str, Any] | None:
        with self._lock:
            u = self.users.get(user_id)
            return dict(u) if u else None

    def save_user(self, user: dict[str, Any]) -> None:
        with self._lock:
            self.users[user["user_id"]] = dict(user)
            self.users_by_email[user["email"].strip().lower()] = user["user_id"]

    def save_report(self, report: dict[str, Any]) -> None:
        with self._lock:
            self.reports[report["report_id"]] = dict(report)

    def get_report(self, report_id: str) -> dict[str, Any] | None:
        with self._lock:
            r = self.reports.get(report_id)
            return dict(r) if r else None

    def list_reports(
        self,
        namespace: str,
        report_type: str | None = None,
        status: str | None = None,
    ) -> list[dict[str, Any]]:
        with self._lock:
            items = [
                dict(r)
                for r in self.reports.values()
                if r.get("namespace") == namespace
                and (report_type is None or r.get("report_type") == report_type)
                and (status is None or r.get("status") == status)
            ]
            items.sort(key=lambda x: x.get("created_at", ""), reverse=True)
            return items

    def save_image(self, report_id: str, image_bytes: bytes, content_type: str) -> None:
        with self._lock:
            self.images[report_id] = (image_bytes, content_type)

    def get_image(self, report_id: str) -> tuple[bytes, str] | None:
        with self._lock:
            return self.images.get(report_id)

    def save_match(self, match: dict[str, Any]) -> None:
        with self._lock:
            self.matches[match["match_id"]] = dict(match)

    def get_match(self, match_id: str) -> dict[str, Any] | None:
        with self._lock:
            m = self.matches.get(match_id)
            return dict(m) if m else None

    def list_matches(self, namespace: str) -> list[dict[str, Any]]:
        with self._lock:
            items = [dict(m) for m in self.matches.values() if m.get("namespace") == namespace]
            items.sort(key=lambda x: x.get("rank_score", 0.0), reverse=True)
            return items

    def find_match_by_pair(self, lost_id: str, found_id: str) -> dict[str, Any] | None:
        with self._lock:
            for m in self.matches.values():
                if m.get("lost_report_id") == lost_id and m.get("found_report_id") == found_id:
                    return dict(m)
            return None

    def save_claim(self, claim: dict[str, Any]) -> None:
        with self._lock:
            self.claims[claim["claim_id"]] = dict(claim)

    def get_claim(self, claim_id: str) -> dict[str, Any] | None:
        with self._lock:
            c = self.claims.get(claim_id)
            return dict(c) if c else None

    def list_claims(self, namespace: str, found_report_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            items = [
                dict(c)
                for c in self.claims.values()
                if c.get("namespace") == namespace
                and (found_report_id is None or c.get("found_report_id") == found_report_id)
            ]
            items.sort(key=lambda x: x.get("created_at", ""), reverse=True)
            return items

    def atomic_confirm_handover(
        self,
        claim_id: str,
        found_report_id: str,
        lost_report_id: str,
        verify_fn: Callable[[dict[str, Any]], tuple[bool, dict[str, Any], str]],
    ) -> tuple[bool, dict[str, Any], str]:
        with self._lock:
            claim = self.claims.get(claim_id)
            if not claim:
                return False, {}, "Claim not found."
            ok, updated_claim, msg = verify_fn(dict(claim))
            self.claims[claim_id] = dict(updated_claim)
            if ok:
                now = utc_now_iso()
                if found_report_id in self.reports:
                    self.reports[found_report_id]["status"] = "recovered"
                    self.reports[found_report_id]["workflow_stage"] = "recovered"
                    self.reports[found_report_id]["recovered_at"] = now
                if lost_report_id in self.reports:
                    self.reports[lost_report_id]["status"] = "recovered"
                    self.reports[lost_report_id]["workflow_stage"] = "recovered"
                    self.reports[lost_report_id]["recovered_at"] = now
            return ok, dict(updated_claim), msg

    def save_notification(self, notification: dict[str, Any]) -> bool:
        with self._lock:
            dedupe = notification.get("dedupe_key")
            if dedupe and dedupe in self.notif_dedupe:
                return False
            if dedupe:
                self.notif_dedupe.add(dedupe)
            self.notifications[notification["notification_id"]] = dict(notification)
            return True

    def list_notifications(self, user_id: str, namespace: str) -> list[dict[str, Any]]:
        with self._lock:
            items = [
                dict(n)
                for n in self.notifications.values()
                if n.get("user_id") == user_id and n.get("namespace") == namespace
            ]
            items.sort(key=lambda x: x.get("created_at", ""), reverse=True)
            return items

    def mark_notification_read(self, notification_id: str, user_id: str) -> bool:
        with self._lock:
            n = self.notifications.get(notification_id)
            if not n or n.get("user_id") != user_id:
                return False
            n["read"] = True
            return True

    def add_timeline_event(self, event: dict[str, Any]) -> None:
        with self._lock:
            self.timeline.append(dict(event))

    def list_timeline_events(self, namespace: str, limit: int = 80) -> list[dict[str, Any]]:
        with self._lock:
            items = [dict(e) for e in self.timeline if e.get("namespace") == namespace]
            items.sort(key=lambda x: x.get("created_at", ""), reverse=True)
            return items[:limit]

    def reset_namespace(self, namespace: str) -> None:
        with self._lock:
            for k in [k for k, v in self.reports.items() if v.get("namespace") == namespace]:
                self.reports.pop(k, None)
                self.images.pop(k, None)
            for k in [k for k, v in self.matches.items() if v.get("namespace") == namespace]:
                self.matches.pop(k, None)
            for k in [k for k, v in self.claims.items() if v.get("namespace") == namespace]:
                self.claims.pop(k, None)
            for k in [k for k, v in self.notifications.items() if v.get("namespace") == namespace]:
                dk = self.notifications[k].get("dedupe_key")
                if dk:
                    self.notif_dedupe.discard(dk)
                self.notifications.pop(k, None)
            self.timeline = [e for e in self.timeline if e.get("namespace") != namespace]


class FirestoreStore(BaseStore):
    """Google Cloud Firestore (Native mode) repository with targeted queries and atomic transactions."""

    backend_name = "firestore"

    def __init__(self, project_id: str, database: str = "(default)") -> None:
        from google.cloud import firestore

        self._firestore = firestore
        self.client = firestore.Client(project=project_id or None, database=database)

    def get_user_by_email(self, email: str) -> dict[str, Any] | None:
        docs = (
            self.client.collection("users")
            .where("email", "==", email.strip().lower())
            .limit(1)
            .stream()
        )
        for doc in docs:
            return doc.to_dict()
        return None

    def get_user(self, user_id: str) -> dict[str, Any] | None:
        snap = self.client.collection("users").document(user_id).get()
        return snap.to_dict() if snap.exists else None

    def save_user(self, user: dict[str, Any]) -> None:
        self.client.collection("users").document(user["user_id"]).set(user)

    def save_report(self, report: dict[str, Any]) -> None:
        self.client.collection("reports").document(report["report_id"]).set(report)

    def get_report(self, report_id: str) -> dict[str, Any] | None:
        snap = self.client.collection("reports").document(report_id).get()
        return snap.to_dict() if snap.exists else None

    def list_reports(
        self,
        namespace: str,
        report_type: str | None = None,
        status: str | None = None,
    ) -> list[dict[str, Any]]:
        query = self.client.collection("reports").where("namespace", "==", namespace)
        if report_type is not None:
            query = query.where("report_type", "==", report_type)
        if status is not None:
            query = query.where("status", "==", status)
        items = [doc.to_dict() for doc in query.stream()]
        items.sort(key=lambda x: x.get("created_at", ""), reverse=True)
        return items

    def save_image(self, report_id: str, image_bytes: bytes, content_type: str) -> None:
        self.client.collection("report_images").document(report_id).set(
            {
                "report_id": report_id,
                "content_type": content_type,
                "data_b64": base64.b64encode(image_bytes).decode("ascii"),
            }
        )

    def get_image(self, report_id: str) -> tuple[bytes, str] | None:
        snap = self.client.collection("report_images").document(report_id).get()
        if not snap.exists:
            return None
        data = snap.to_dict() or {}
        return base64.b64decode(data["data_b64"]), data["content_type"]

    def save_match(self, match: dict[str, Any]) -> None:
        self.client.collection("matches").document(match["match_id"]).set(match)

    def get_match(self, match_id: str) -> dict[str, Any] | None:
        snap = self.client.collection("matches").document(match_id).get()
        return snap.to_dict() if snap.exists else None

    def list_matches(self, namespace: str) -> list[dict[str, Any]]:
        items = [
            doc.to_dict()
            for doc in self.client.collection("matches")
            .where("namespace", "==", namespace)
            .stream()
        ]
        items.sort(key=lambda x: x.get("rank_score", 0.0), reverse=True)
        return items

    def find_match_by_pair(self, lost_id: str, found_id: str) -> dict[str, Any] | None:
        docs = (
            self.client.collection("matches")
            .where("lost_report_id", "==", lost_id)
            .where("found_report_id", "==", found_id)
            .limit(1)
            .stream()
        )
        for doc in docs:
            return doc.to_dict()
        return None

    def save_claim(self, claim: dict[str, Any]) -> None:
        self.client.collection("claims").document(claim["claim_id"]).set(claim)

    def get_claim(self, claim_id: str) -> dict[str, Any] | None:
        snap = self.client.collection("claims").document(claim_id).get()
        return snap.to_dict() if snap.exists else None

    def list_claims(self, namespace: str, found_report_id: str | None = None) -> list[dict[str, Any]]:
        query = self.client.collection("claims").where("namespace", "==", namespace)
        if found_report_id is not None:
            query = query.where("found_report_id", "==", found_report_id)
        items = [doc.to_dict() for doc in query.stream()]
        items.sort(key=lambda x: x.get("created_at", ""), reverse=True)
        return items

    def atomic_confirm_handover(
        self,
        claim_id: str,
        found_report_id: str,
        lost_report_id: str,
        verify_fn: Callable[[dict[str, Any]], tuple[bool, dict[str, Any], str]],
    ) -> tuple[bool, dict[str, Any], str]:
        claim_ref = self.client.collection("claims").document(claim_id)
        found_ref = self.client.collection("reports").document(found_report_id)
        lost_ref = self.client.collection("reports").document(lost_report_id)
        tx = self.client.transaction()

        @self._firestore.transactional
        def _run_tx(transaction: Any) -> tuple[bool, dict[str, Any], str]:
            snap = claim_ref.get(transaction=transaction)
            if not snap.exists:
                return False, {}, "Claim not found."
            claim = snap.to_dict() or {}
            ok, updated_claim, msg = verify_fn(claim)
            transaction.set(claim_ref, updated_claim)
            if ok:
                now = utc_now_iso()
                transaction.update(
                    found_ref,
                    {"status": "recovered", "workflow_stage": "recovered", "recovered_at": now},
                )
                transaction.update(
                    lost_ref,
                    {"status": "recovered", "workflow_stage": "recovered", "recovered_at": now},
                )
            return ok, updated_claim, msg

        return _run_tx(tx)

    def save_notification(self, notification: dict[str, Any]) -> bool:
        dedupe = notification.get("dedupe_key")
        if dedupe:
            existing = list(
                self.client.collection("notifications")
                .where("dedupe_key", "==", dedupe)
                .limit(1)
                .stream()
            )
            if existing:
                return False
        self.client.collection("notifications").document(notification["notification_id"]).set(
            notification
        )
        return True

    def list_notifications(self, user_id: str, namespace: str) -> list[dict[str, Any]]:
        items = [
            doc.to_dict()
            for doc in self.client.collection("notifications")
            .where("user_id", "==", user_id)
            .where("namespace", "==", namespace)
            .stream()
        ]
        items.sort(key=lambda x: x.get("created_at", ""), reverse=True)
        return items

    def mark_notification_read(self, notification_id: str, user_id: str) -> bool:
        ref = self.client.collection("notifications").document(notification_id)
        snap = ref.get()
        if not snap.exists:
            return False
        data = snap.to_dict() or {}
        if data.get("user_id") != user_id:
            return False
        ref.update({"read": True})
        return True

    def add_timeline_event(self, event: dict[str, Any]) -> None:
        self.client.collection("timeline").document(event["event_id"]).set(event)

    def list_timeline_events(self, namespace: str, limit: int = 80) -> list[dict[str, Any]]:
        items = [
            doc.to_dict()
            for doc in self.client.collection("timeline")
            .where("namespace", "==", namespace)
            .stream()
        ]
        items.sort(key=lambda x: x.get("created_at", ""), reverse=True)
        return items[:limit]

    def reset_namespace(self, namespace: str) -> None:
        for coll in ("reports", "matches", "claims", "notifications", "timeline"):
            for doc in self.client.collection(coll).where("namespace", "==", namespace).stream():
                if coll == "reports":
                    self.client.collection("report_images").document(doc.id).delete()
                doc.reference.delete()


def create_store() -> BaseStore:
    """Create configured store; never claims Firestore when running on MemoryStore."""
    settings = get_settings()
    if settings.storage_backend == "memory":
        return MemoryStore()
    if settings.storage_backend == "firestore" or (
        settings.storage_backend == "auto" and settings.gcp_project_id
    ):
        return FirestoreStore(
            project_id=settings.gcp_project_id,
            database=settings.firestore_database,
        )
    return MemoryStore()
