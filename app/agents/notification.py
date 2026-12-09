"""Notification Agent: persists deduplicated in-app notifications on workflow transitions."""

from __future__ import annotations

import uuid

from app.repositories.store import BaseStore, utc_now_iso


class NotificationAgent:
    """Creates persistent, deduplicated notifications without leaking private evidence."""

    name = "Notification Agent"

    def notify(
        self,
        store: BaseStore,
        user_id: str,
        namespace: str,
        kind: str,
        title: str,
        message: str,
        dedupe_key: str,
        related_id: str = "",
    ) -> bool:
        notification = {
            "notification_id": f"ntf_{uuid.uuid4().hex[:12]}",
            "user_id": user_id,
            "namespace": namespace,
            "kind": kind,
            "title": title,
            "message": message,
            "related_id": related_id,
            "dedupe_key": f"{namespace}:{user_id}:{dedupe_key}",
            "read": False,
            "created_at": utc_now_iso(),
        }
        return store.save_notification(notification)
