"""Persistent runtime settings for ATS alerts: admin subscriptions and extra channels.

Stored in a small JSON file next to settings.yaml (`ats_notify.json`).
Admins are subscribed by default; only explicit opt-outs are stored.
"""

import json
import logging
import os
import threading
from typing import Any, Dict, List, Optional, Tuple

log = logging.getLogger("ats.notify")


def parse_channel(text: str) -> Optional[Tuple[str, Optional[int]]]:
    """Parse '<chat_id> [thread_id]' (also accepts 'chat_id:thread_id')."""
    parts = text.replace(":", " ").replace(",", " ").split()
    if not parts or len(parts) > 2:
        return None
    chat = parts[0]
    if chat.startswith("@"):
        if len(chat) < 2:
            return None
    else:
        try:
            chat = str(int(chat))
        except ValueError:
            return None
    thread: Optional[int] = None
    if len(parts) == 2:
        try:
            thread = int(parts[1])
        except ValueError:
            return None
        if thread <= 0:
            return None
    return chat, thread


class AtsNotifyStore:
    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        self._unsubscribed: List[int] = []
        self._channels: List[Dict[str, Any]] = []
        self._load()

    def _load(self) -> None:
        if not os.path.isfile(self.path):
            return
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                data = json.load(f)
            self._unsubscribed = [int(x) for x in data.get("unsubscribed_admins", [])]
            self._channels = [
                {"chat_id": str(c["chat_id"]), "thread_id": c.get("thread_id")}
                for c in data.get("channels", [])
                if isinstance(c, dict) and c.get("chat_id") not in (None, "")
            ]
        except Exception as exc:
            log.warning("Не удалось прочитать %s: %s", self.path, exc)

    def _save(self) -> None:
        tmp = f"{self.path}.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(
                {"unsubscribed_admins": self._unsubscribed, "channels": self._channels},
                f,
                ensure_ascii=False,
                indent=2,
            )
        os.replace(tmp, self.path)

    # ---- admin subscriptions ----
    def is_subscribed(self, admin_id: int) -> bool:
        with self._lock:
            return int(admin_id) not in self._unsubscribed

    def set_subscribed(self, admin_id: int, subscribed: bool) -> None:
        admin_id = int(admin_id)
        with self._lock:
            if subscribed and admin_id in self._unsubscribed:
                self._unsubscribed.remove(admin_id)
            elif not subscribed and admin_id not in self._unsubscribed:
                self._unsubscribed.append(admin_id)
            self._save()

    # ---- extra channels ----
    def list_channels(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [dict(c) for c in self._channels]

    def add_channel(self, chat_id: str, thread_id: Optional[int]) -> bool:
        with self._lock:
            for c in self._channels:
                if c["chat_id"] == chat_id and c.get("thread_id") == thread_id:
                    return False
            self._channels.append({"chat_id": chat_id, "thread_id": thread_id})
            self._save()
            return True

    def remove_channel_by(self, chat_id: str, thread_id: Optional[int]) -> bool:
        with self._lock:
            for i, c in enumerate(self._channels):
                if c["chat_id"] == chat_id and c.get("thread_id") == thread_id:
                    self._channels.pop(i)
                    self._save()
                    return True
            return False

    def remove_channel(self, index: int) -> bool:
        with self._lock:
            if 0 <= index < len(self._channels):
                self._channels.pop(index)
                self._save()
                return True
            return False
