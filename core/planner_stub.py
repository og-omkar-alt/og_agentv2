"""Unprivileged, stateless Slice-1 planner process. JSON in/out only."""
from __future__ import annotations
import json
import sys


def plan(request: str) -> dict[str, object]:
    # Intentionally tiny first slice: an explicit operation prefix selects the one
    # available driver; all other input becomes a local response.
    prefix = "find_local_file:"
    if request.startswith(prefix):
        return {"operation": "find_local_file", "params": {"query": request[len(prefix):].strip(), "limit": 8}}
    return {"operation": "respond", "params": {"text": "I can search local files when you provide a find_local_file: query."}}


def main() -> int:
    try:
        msg = json.loads(sys.stdin.readline())
        if not isinstance(msg, dict) or set(msg) != {"request"} or not isinstance(msg["request"], str):
            return 2
        sys.stdout.write(json.dumps(plan(msg["request"]), separators=(",", ":")))
        return 0
    except Exception:
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
