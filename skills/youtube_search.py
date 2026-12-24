from __future__ import annotations

from dataclasses import dataclass
import json
import re
from typing import Any, Callable
from urllib.parse import quote_plus, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener
import webbrowser

from core.config_loader import ConnectedSkillsSettings

YOUTUBE_ALLOWED_HOSTS = frozenset({"www.youtube.com", "youtube.com", "youtu.be"})
YOUTUBE_VIDEO_ID_RE = re.compile(r"^[A-Za-z0-9_-]{11}$")
YOUTUBE_CANONICAL_URL_RE = re.compile(r"^https://www\.youtube\.com/watch\?v=[A-Za-z0-9_-]{11}$")

_YT_INITIAL_DATA_START_RE = re.compile(
    r"""(?:var\s+ytInitialData|window\[["']ytInitialData["']\])\s*=\s*""",
)
_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")


@dataclass(frozen=True)
class YouTubeVideo:
    video_id: str
    title: str
    channel: str
    duration: str
    url: str


def validate_youtube_watch_url(url: str) -> str:
    cleaned = url.strip()
    if not YOUTUBE_CANONICAL_URL_RE.match(cleaned):
        raise ValueError(f"Blocked non-canonical YouTube URL: '{cleaned[:80]}'")
    return cleaned


def _clean_text(text: str, max_len: int = 160) -> str:
    return _CTRL_CHARS_RE.sub(" ", text or "").strip()[:max_len]


def _extract_runs_text(obj: Any) -> str:
    if not isinstance(obj, dict):
        return ""
    if isinstance(obj.get("simpleText"), str):
        return obj["simpleText"]
    runs = obj.get("runs")
    if isinstance(runs, list):
        return "".join(str(r.get("text", "")) for r in runs if isinstance(r, dict))
    return ""


def _walk_video_renderers(node: Any, out: list[dict[str, Any]], max_nodes: int = 60000) -> None:
    """Iterative bounded walk to extract `videoRenderer` dicts safely (no recursion bomb)."""
    stack: list[Any] = [node]
    visited = 0
    while stack and visited < max_nodes:
        cur = stack.pop()
        visited += 1
        if isinstance(cur, dict):
            vr = cur.get("videoRenderer")
            if isinstance(vr, dict):
                out.append(vr)
            else:
                for v in cur.values():
                    if isinstance(v, (dict, list)):
                        stack.append(v)
        elif isinstance(cur, list):
            for item in reversed(cur):
                if isinstance(item, (dict, list)):
                    stack.append(item)


def _extract_yt_initial_data(html: str) -> dict[str, Any] | None:
    """Decode `ytInitialData` via JSONDecoder.raw_decode (works even with trailing JS or large pages)."""
    if not html:
        return None
    decoder = json.JSONDecoder()
    for m in _YT_INITIAL_DATA_START_RE.finditer(html):
        idx = m.end()
        if idx < len(html) and html[idx] == "{":
            try:
                obj, _ = decoder.raw_decode(html, idx)
                if isinstance(obj, dict):
                    return obj
            except Exception:
                continue
    return None


def parse_youtube_search_html(html: str, limit: int = 5) -> list[YouTubeVideo]:
    """Deterministically parse top YouTube search results from ytInitialData JSON."""
    capped = max(1, min(int(limit), 10))
    data = _extract_yt_initial_data(html or "")
    if data is None:
        return []

    renderers: list[dict[str, Any]] = []
    _walk_video_renderers(data, renderers)

    results: list[YouTubeVideo] = []
    seen_ids: set[str] = set()
    for vr in renderers:
        vid = str(vr.get("videoId") or "").strip()
        if not YOUTUBE_VIDEO_ID_RE.match(vid) or vid in seen_ids:
            continue
        title = _clean_text(_extract_runs_text(vr.get("title")), max_len=140)
        if not title:
            continue
        channel = _clean_text(
            _extract_runs_text(vr.get("ownerText"))
            or _extract_runs_text(vr.get("longBylineText")),
            max_len=80,
        )
        duration = _clean_text(_extract_runs_text(vr.get("lengthText")), max_len=24)
        url = f"https://www.youtube.com/watch?v={vid}"
        seen_ids.add(vid)
        results.append(
            YouTubeVideo(
                video_id=vid,
                title=title,
                channel=channel or "YouTube",
                duration=duration or "video",
                url=url,
            )
        )
        if len(results) >= capped:
            break
    return results


class _YouTubeOnlyRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urlparse(newurl)
        host = (parsed.hostname or "").lower()
        if parsed.scheme != "https" or host not in YOUTUBE_ALLOWED_HOSTS:
            raise ValueError(f"Blocked YouTube redirect to non-allowlisted host: '{host}'")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _default_youtube_fetch(url: str, timeout_sec: float, max_bytes: int) -> str:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or host not in YOUTUBE_ALLOWED_HOSTS:
        raise ValueError(f"Blocked non-YouTube URL: '{url}'")
    opener = build_opener(_YouTubeOnlyRedirectHandler())
    req = Request(
        url,
        headers={
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
            ),
            "Accept-Language": "en-US,en;q=0.9",
        },
        method="GET",
    )
    with opener.open(req, timeout=timeout_sec) as resp:
        raw = resp.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raw = raw[:max_bytes]
    return raw.decode("utf-8", errors="replace")


class YouTubeSearchSkill:
    """Deterministic Tier 0 READ_ONLY_WEB YouTube search and safe canonical-URL opener."""

    name = "youtube"

    def __init__(
        self,
        settings: ConnectedSkillsSettings | None = None,
        fetch_fn: Callable[[str, float, int], str] = _default_youtube_fetch,
        open_url_fn: Callable[[str], bool] = webbrowser.open,
    ) -> None:
        self._settings = settings or ConnectedSkillsSettings()
        self._fetch_fn = fetch_fn
        self._open_url_fn = open_url_fn

    @property
    def enabled(self) -> bool:
        return self._settings.youtube_enabled

    def search(self, query: str, limit: int = 5) -> list[YouTubeVideo]:
        if not self._settings.youtube_enabled:
            return []
        cleaned_q = _clean_text(query, max_len=140)
        if not cleaned_q:
            return []
        url = f"https://www.youtube.com/results?search_query={quote_plus(cleaned_q)}"
        html = self._fetch_fn(
            url,
            self._settings.youtube_timeout_sec,
            self._settings.youtube_max_bytes,
        )
        return parse_youtube_search_html(html, limit=limit)

    def select_video(
        self,
        videos: list[YouTubeVideo],
        *,
        channel: str | None = None,
        title_keywords: list[str] | None = None,
        position: int | None = None,
    ) -> tuple[YouTubeVideo | None, list[YouTubeVideo], str]:
        """Select a single canonical watch-URL video by position, channel, or title keywords.

        Returns (selected_or_none, candidates, status_message).
        Never returns a search-results URL and never guesses when multiple matches tie ambiguously.
        """
        valid: list[YouTubeVideo] = []
        for v in videos:
            try:
                validate_youtube_watch_url(v.url)
                valid.append(v)
            except ValueError:
                continue
        if not valid:
            return None, [], "No valid canonical YouTube watch URLs found."

        if position is not None:
            if 1 <= position <= len(valid):
                chosen = valid[position - 1]
                return chosen, [chosen], f"Selected video #{position}: {chosen.title}"
            return None, valid, f"Requested position #{position} is out of range (1..{len(valid)})."

        candidates = list(valid)
        if channel and channel.strip():
            ch_low = channel.strip().lower()
            ch_matches = [v for v in candidates if ch_low in v.channel.lower()]
            if not ch_matches:
                return None, valid, f"No video matched channel '{channel}'."
            candidates = ch_matches

        if title_keywords:
            kws = [k.strip().lower() for k in title_keywords if k.strip()]
            if kws:
                scored = [
                    (sum(1 for k in kws if k in v.title.lower() or k in v.channel.lower()), v)
                    for v in candidates
                ]
                max_score = max(s for s, _ in scored)
                if max_score == 0:
                    return None, candidates, "No video title matched the requested keywords."
                top = [v for s, v in scored if s == max_score]
                if len(top) == 1:
                    return top[0], top, f"Selected video: {top[0].title}"
                return None, top, f"Ambiguous: {len(top)} videos matched equally. Please clarify."

        if len(candidates) == 1:
            return candidates[0], candidates, f"Selected video: {candidates[0].title}"
        return None, candidates, f"Ambiguous: {len(candidates)} candidate videos found. Please specify channel, title, or position."

    def open_video(self, url: str) -> tuple[bool, str]:
        try:
            safe_url = validate_youtube_watch_url(url)
        except ValueError as exc:
            return False, str(exc)
        try:
            ok = bool(self._open_url_fn(safe_url))
            return ok, f"Opened {safe_url}" if ok else f"Browser could not open {safe_url}"
        except Exception as exc:
            return False, f"Failed to open YouTube URL: {exc}"

    def status(self) -> dict[str, Any]:
        return {
            "enabled": self._settings.youtube_enabled,
            "host": "www.youtube.com",
            "timeout_sec": self._settings.youtube_timeout_sec,
        }
