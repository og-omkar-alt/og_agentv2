"""Local-only approved memory entries. Mutation is gateway-owned."""
from __future__ import annotations
import json
from pathlib import Path
import threading
from datetime import datetime, timezone


class MemoryStore:
    def __init__(self, path: str | Path):
        self._path = Path(path)
        self._lock = threading.Lock()
        self._path.parent.mkdir(parents=True, exist_ok=True)
        if not self._path.exists():
            self._path.write_text("[]", encoding="utf-8")

    def _load(self) -> list[dict[str, str]]:
        value = json.loads(self._path.read_text(encoding="utf-8"))
        if not isinstance(value, list) or any(not isinstance(x, dict) for x in value):
            raise ValueError("invalid memory store")
        return value

    def list(self) -> list[dict[str, str]]:
        with self._lock:
            return [dict(x) for x in self._load()]

    def _append_approved(self, text: str, request: str) -> dict[str, str]:
        with self._lock:
            entries = self._load()
            entry = {"id": __import__("secrets").token_urlsafe(12), "text": text,
                     "approved_from_request": request, "approved_at": datetime.now(timezone.utc).isoformat()}
            entries.append(entry)
            self._path.write_text(json.dumps(entries, ensure_ascii=False, indent=2), encoding="utf-8")
            return dict(entry)

    def _delete_local(self, entry_id: str) -> bool:
        with self._lock:
            entries = self._load()
            kept = [x for x in entries if x.get("id") != entry_id]
            if len(kept) == len(entries):
                return False
            self._path.write_text(json.dumps(kept, ensure_ascii=False, indent=2), encoding="utf-8")
            return True
