from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
import re
import sqlite3
import threading
from typing import Iterable
import unicodedata

from core.pii_scrubber import SCRUB_VERSION

ALWAYS_REINDEX_STATUSES = frozenset({"ocr_deferred", "dep_missing"})
MAX_EXTRACT_ERROR_RETRIES = 3

_LAST_N_DAYS_RE = re.compile(r"^last_(\d{1,3})_days?$")

_EXT_ALIASES: dict[str, tuple[str, ...]] = {
    "excel": (".xlsx", ".xls", ".csv"),
    "spreadsheet": (".xlsx", ".xls", ".csv"),
    "xlsx": (".xlsx",),
    "xls": (".xls",),
    "csv": (".csv",),
    "pdf": (".pdf",),
    "word": (".docx",),
    "doc": (".docx",),
    "docx": (".docx",),
    "pptx": (".pptx", ".ppt"),
    "ppt": (".pptx", ".ppt"),
    "powerpoint": (".pptx", ".ppt"),
    "presentation": (".pptx", ".ppt"),
    "slides": (".pptx", ".ppt"),
    "image": (".png", ".jpg", ".jpeg", ".webp", ".bmp"),
    "images": (".png", ".jpg", ".jpeg", ".webp", ".bmp"),
    "photo": (".png", ".jpg", ".jpeg", ".webp", ".bmp"),
    "screenshot": (".png", ".jpg", ".jpeg", ".webp", ".bmp"),
    "text": (".txt", ".md", ".log"),
    "cpp": (".cpp", ".cc", ".cxx", ".c", ".h", ".hpp"),
    "c++": (".cpp", ".cc", ".cxx", ".c", ".h", ".hpp"),
    "code": (".cpp", ".cc", ".c", ".h", ".hpp", ".py", ".js", ".ts", ".java"),
    "python": (".py",),
    "py": (".py",),
    "java": (".java",),
}


@dataclass(frozen=True)
class IndexedFileMeta:
    path: str
    source: str
    filename: str
    ext: str
    size_bytes: int
    mtime_ns: int
    doc_tags: tuple[str, ...]
    is_sensitive: bool
    ocr_used: bool
    extract_status: str = "ok"
    scrub_version: int = SCRUB_VERSION
    ctime_ns: int = 0


@dataclass(frozen=True)
class SearchHit:
    path: str
    filename: str
    source: str
    doc_tags: tuple[str, ...]
    is_sensitive: bool
    snippet: str
    score: float
    mtime_ns: int = 0
    ctime_ns: int = 0


@dataclass(frozen=True)
class FolderHit:
    path: str
    name: str
    match_count: int
    sample_files: tuple[str, ...]
    source: str


def normalize_ext_filter(ext: str | Iterable[str] | None) -> tuple[str, ...]:
    """Normalize an extension or friendly alias ('.xlsx', 'excel', 'pdf', 'images') into lowercase dot-exts."""
    if ext is None:
        return ()
    items = [ext] if isinstance(ext, str) else list(ext)
    out: list[str] = []
    seen: set[str] = set()
    for raw in items:
        tok = str(raw).strip().lower()
        if not tok or tok in {"all", "any", "*"}:
            continue
        bare = tok.lstrip(".")
        mapped = _EXT_ALIASES.get(bare)
        candidates = mapped if mapped is not None else (f".{bare}",)
        for c in candidates:
            if c not in seen and re.match(r"^\.[a-z0-9]{1,10}$", c):
                seen.add(c)
                out.append(c)
    return tuple(out)


def resolve_date_filter(
    date_filter: str | None,
    now_dt: datetime | None = None,
) -> tuple[int | None, int | None]:
    """Resolve a deterministic relative date filter into local-time (mtime_after_ns, mtime_before_ns).

    Supported values:
    - `today`: [local midnight today, None)
    - `yesterday`: [local midnight yesterday, local midnight today)
    - `this_week` / `last_7_days`: [now - 7 days, None)
    - `this_month` / `last_30_days`: [now - 30 days, None)
    - `last_<N>_days` (1 <= N <= 365): [now - N days, None)
    """
    if not date_filter:
        return None, None
    key = str(date_filter).strip().lower().replace(" ", "_").replace("-", "_")
    if not key or key in {"any", "all", "any_time"}:
        return None, None

    now = now_dt if now_dt is not None else datetime.now().astimezone()
    start_of_today = now.replace(hour=0, minute=0, second=0, microsecond=0)

    if key == "today":
        return int(start_of_today.timestamp() * 1_000_000_000), None
    if key == "yesterday":
        start_of_yesterday = start_of_today - timedelta(days=1)
        return (
            int(start_of_yesterday.timestamp() * 1_000_000_000),
            int(start_of_today.timestamp() * 1_000_000_000),
        )
    if key in {"this_week", "last_7_days", "past_week"}:
        start = now - timedelta(days=7)
        return int(start.timestamp() * 1_000_000_000), None
    if key in {"this_month", "last_30_days", "past_month"}:
        start = now - timedelta(days=30)
        return int(start.timestamp() * 1_000_000_000), None

    m = _LAST_N_DAYS_RE.match(key)
    if m:
        days = max(1, min(int(m.group(1)), 365))
        start = now - timedelta(days=days)
        return int(start.timestamp() * 1_000_000_000), None

    return None, None


_NATURAL_FILLER_TOKENS = frozenset(
    {
        "find",
        "search",
        "show",
        "get",
        "locate",
        "open",
        "me",
        "my",
        "the",
        "a",
        "an",
        "file",
        "files",
        "doc",
        "docs",
        "document",
        "documents",
        "docx",
        "pdf",
        "xlsx",
        "csv",
        "excel",
        "spreadsheet",
        "with",
        "usn",
        "named",
        "called",
        "for",
        "of",
        "in",
        "to",
        "from",
        "on",
        "about",
        "related",
    }
)


def _extract_unicode_tokens(raw_query: str) -> list[str]:
    tokens: list[str] = []
    buf: list[str] = []
    for ch in raw_query.strip():
        cat = unicodedata.category(ch)
        if cat[0] in ("L", "M", "N") or ch == "_":
            buf.append(ch)
        else:
            if buf:
                tokens.append("".join(buf))
                buf = []
    if buf:
        tokens.append("".join(buf))
    return tokens


def clean_natural_query_tokens(raw_query: str) -> list[str]:
    """Strip conversational filler words when meaningful tokens remain."""
    raw_tokens = _extract_unicode_tokens(raw_query)
    if not raw_tokens:
        return []
    cleaned = [t for t in raw_tokens if t.lower() not in _NATURAL_FILLER_TOKENS]
    return cleaned if cleaned else raw_tokens


def sanitize_fts5_query(raw_query: str) -> str:
    """Unicode-aware safe FTS5 prefix-AND query builder.

    Keeps Unicode letters (L), combining vowel/diacritic marks (M — essential for
    Kannada, Devanagari, Tamil, Telugu words), digits (N), and underscore.
    Prevents FTS5 syntax errors on quotes, C++, hyphens, and boolean keywords.
    """
    tokens = _extract_unicode_tokens(raw_query)
    if not tokens:
        return ""
    return " AND ".join(f'"{tok}"*' for tok in tokens[:12])


class LocalFileIndex:
    """Thread-safe local SQLite FTS5 index (separate DB from agent_state.db)."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        if str(db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._closed = False
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS indexed_files (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    path TEXT NOT NULL UNIQUE,
                    source TEXT NOT NULL,
                    filename TEXT NOT NULL,
                    ext TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    mtime_ns INTEGER NOT NULL,
                    doc_tags TEXT NOT NULL,
                    is_sensitive INTEGER NOT NULL DEFAULT 0,
                    ocr_used INTEGER NOT NULL DEFAULT 0,
                    extract_status TEXT NOT NULL DEFAULT 'ok',
                    scrub_version INTEGER NOT NULL DEFAULT 1,
                    error_count INTEGER NOT NULL DEFAULT 0,
                    indexed_at TEXT NOT NULL
                );
                """
            )
            cols = {
                str(r["name"])
                for r in self._conn.execute("PRAGMA table_info(indexed_files)").fetchall()
            }
            if "extract_status" not in cols:
                self._conn.execute(
                    "ALTER TABLE indexed_files ADD COLUMN extract_status TEXT NOT NULL DEFAULT 'ok';"
                )
            if "scrub_version" not in cols:
                self._conn.execute(
                    "ALTER TABLE indexed_files ADD COLUMN scrub_version INTEGER NOT NULL DEFAULT 1;"
                )
            if "error_count" not in cols:
                self._conn.execute(
                    "ALTER TABLE indexed_files ADD COLUMN error_count INTEGER NOT NULL DEFAULT 0;"
                )
            if "ctime_ns" not in cols:
                self._conn.execute(
                    "ALTER TABLE indexed_files ADD COLUMN ctime_ns INTEGER NOT NULL DEFAULT 0;"
                )

            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_files_source ON indexed_files(source);"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_files_ext ON indexed_files(ext);"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_files_mtime ON indexed_files(mtime_ns DESC);"
            )
            self._conn.execute(
                """
                CREATE VIRTUAL TABLE IF NOT EXISTS files_fts USING fts5(
                    file_id UNINDEXED,
                    filename,
                    doc_tags,
                    body,
                    tokenize='unicode61'
                );
                """
            )
            self._conn.commit()

    def needs_reindex(
        self,
        path: str,
        size_bytes: int,
        mtime_ns: int,
        current_scrub_version: int = SCRUB_VERSION,
    ) -> bool:
        with self._lock:
            if self._closed:
                return False
            row = self._conn.execute(
                "SELECT size_bytes, mtime_ns, extract_status, scrub_version, error_count "
                "FROM indexed_files WHERE path = ?",
                (path,),
            ).fetchone()
            if row is None:
                return True
            if int(row["size_bytes"]) != size_bytes or int(row["mtime_ns"]) != mtime_ns:
                return True
            if int(row["scrub_version"]) != int(current_scrub_version):
                return True
            status = str(row["extract_status"])
            if status in ALWAYS_REINDEX_STATUSES:
                return True
            if status == "error":
                return int(row["error_count"]) < MAX_EXTRACT_ERROR_RETRIES
            return False

    def has_path(self, path: str) -> bool:
        with self._lock:
            if self._closed:
                return False
            row = self._conn.execute(
                "SELECT 1 FROM indexed_files WHERE path = ? LIMIT 1",
                (path,),
            ).fetchone()
            return row is not None

    def upsert(self, meta: IndexedFileMeta, scrubbed_body: str) -> int:
        safe_body = "" if meta.is_sensitive else scrubbed_body
        tags_str = " ".join(meta.doc_tags)
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with self._lock:
            if self._closed:
                return -1
            existing = self._conn.execute(
                "SELECT id, error_count FROM indexed_files WHERE path = ?",
                (meta.path,),
            ).fetchone()
            if existing is not None:
                file_id = int(existing["id"])
                prev_errors = int(existing["error_count"])
                next_errors = (prev_errors + 1) if meta.extract_status == "error" else 0
                self._conn.execute(
                    """
                    UPDATE indexed_files
                    SET source = ?, filename = ?, ext = ?, size_bytes = ?, mtime_ns = ?,
                        ctime_ns = ?, doc_tags = ?, is_sensitive = ?, ocr_used = ?,
                        extract_status = ?, scrub_version = ?, error_count = ?, indexed_at = ?
                    WHERE id = ?
                    """,
                    (
                        meta.source,
                        meta.filename,
                        meta.ext,
                        meta.size_bytes,
                        meta.mtime_ns,
                        int(meta.ctime_ns),
                        tags_str,
                        1 if meta.is_sensitive else 0,
                        1 if meta.ocr_used else 0,
                        meta.extract_status,
                        int(meta.scrub_version),
                        next_errors,
                        now,
                        file_id,
                    ),
                )
                self._conn.execute("DELETE FROM files_fts WHERE rowid = ?", (file_id,))
            else:
                init_errors = 1 if meta.extract_status == "error" else 0
                cur = self._conn.execute(
                    """
                    INSERT INTO indexed_files (
                        path, source, filename, ext, size_bytes, mtime_ns, ctime_ns,
                        doc_tags, is_sensitive, ocr_used, extract_status,
                        scrub_version, error_count, indexed_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        meta.path,
                        meta.source,
                        meta.filename,
                        meta.ext,
                        meta.size_bytes,
                        meta.mtime_ns,
                        int(meta.ctime_ns),
                        tags_str,
                        1 if meta.is_sensitive else 0,
                        1 if meta.ocr_used else 0,
                        meta.extract_status,
                        int(meta.scrub_version),
                        init_errors,
                        now,
                    ),
                )
                file_id = int(cur.lastrowid)

            self._conn.execute(
                "INSERT INTO files_fts (rowid, file_id, filename, doc_tags, body) "
                "VALUES (?, ?, ?, ?, ?)",
                (file_id, file_id, meta.filename, tags_str, safe_body),
            )
            self._conn.commit()
            return file_id

    def prune_missing_for_source(self, source: str, seen_paths: set[str]) -> int:
        with self._lock:
            if self._closed:
                return 0
            rows = self._conn.execute(
                "SELECT id, path FROM indexed_files WHERE source = ?",
                (source,),
            ).fetchall()
            removed = 0
            for row in rows:
                if row["path"] not in seen_paths:
                    fid = int(row["id"])
                    self._conn.execute("DELETE FROM files_fts WHERE rowid = ?", (fid,))
                    self._conn.execute("DELETE FROM indexed_files WHERE id = ?", (fid,))
                    removed += 1
            if removed:
                self._conn.commit()
            return removed

    def search(
        self,
        query: str = "",
        sources: Iterable[str] | None = None,
        limit: int = 10,
        ext: str | Iterable[str] | None = None,
        date_filter: str | None = None,
        now_dt: datetime | None = None,
        date_field: str = "mtime",
    ) -> list[SearchHit]:
        fts_query = sanitize_fts5_query(query)
        ext_list = normalize_ext_filter(ext)
        after_ns, before_ns = resolve_date_filter(date_filter, now_dt=now_dt)
        ts_col = "f.ctime_ns" if date_field == "ctime" else "f.mtime_ns"

        if not fts_query and not ext_list and after_ns is None and before_ns is None:
            return []

        source_list = [s for s in (sources or []) if s]
        clauses: list[str] = []
        filter_params: list[object] = []

        if source_list:
            placeholders = ", ".join("?" for _ in source_list)
            clauses.append(f"f.source IN ({placeholders})")
            filter_params.extend(source_list)
        if ext_list:
            placeholders = ", ".join("?" for _ in ext_list)
            clauses.append(f"f.ext IN ({placeholders})")
            filter_params.extend(ext_list)
        if after_ns is not None:
            clauses.append(f"{ts_col} >= ?")
            filter_params.append(after_ns)
        if before_ns is not None:
            clauses.append(f"{ts_col} < ?")
            filter_params.append(before_ns)

        capped_limit = max(1, min(int(limit), 50))

        with self._lock:
            if self._closed:
                return []

            if fts_query:
                where_extra = ("AND " + " AND ".join(clauses)) if clauses else ""
                sql = f"""
                    SELECT
                        f.path,
                        f.filename,
                        f.source,
                        f.ext,
                        f.mtime_ns,
                        f.ctime_ns,
                        f.doc_tags,
                        f.is_sensitive,
                        snippet(files_fts, 3, '[', ']', '...', 10) AS snip,
                        bm25(files_fts, 0.0, 5.0, 4.0, 1.0) AS rank
                    FROM files_fts
                    JOIN indexed_files f ON f.id = files_fts.rowid
                    WHERE files_fts MATCH ?
                    {where_extra}
                    ORDER BY rank ASC, f.mtime_ns DESC
                    LIMIT ?
                """
                rows = self._conn.execute(sql, [fts_query, *filter_params, capped_limit]).fetchall()

                # Retry FTS5 with conversational filler stripped when strict AND returned 0
                if not rows:
                    cleaned_tokens = clean_natural_query_tokens(query)
                    cleaned_fts = (
                        " AND ".join(f'"{tok}"*' for tok in cleaned_tokens[:12])
                        if cleaned_tokens
                        else ""
                    )
                    if cleaned_fts and cleaned_fts != fts_query:
                        rows = self._conn.execute(
                            sql, [cleaned_fts, *filter_params, capped_limit]
                        ).fetchall()

                    # Parameterized LIKE fallback for underscore-joined filenames/USNs and folder names
                    # HARD INVARIANT: never match against body when is_sensitive = 1
                    if not rows and cleaned_tokens:
                        like_clauses = list(clauses)
                        like_params = list(filter_params)
                        for tok in cleaned_tokens[:6]:
                            pat = f"%{tok.lower()}%"
                            like_clauses.append(
                                "(LOWER(f.filename) LIKE ? OR LOWER(f.path) LIKE ? "
                                "OR LOWER(f.doc_tags) LIKE ? "
                                "OR (f.is_sensitive = 0 AND LOWER(files_fts.body) LIKE ?))"
                            )
                            like_params.extend([pat, pat, pat, pat])
                        where_like = "WHERE " + " AND ".join(like_clauses)
                        like_sql = f"""
                            SELECT
                                f.path,
                                f.filename,
                                f.source,
                                f.ext,
                                f.mtime_ns,
                                f.ctime_ns,
                                f.doc_tags,
                                f.is_sensitive,
                                '' AS snip,
                                0.0 AS rank
                            FROM indexed_files f
                            JOIN files_fts ON files_fts.rowid = f.id
                            {where_like}
                            ORDER BY f.mtime_ns DESC
                            LIMIT ?
                        """
                        rows = self._conn.execute(
                            like_sql, [*like_params, capped_limit]
                        ).fetchall()
            else:
                where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
                sql = f"""
                    SELECT
                        f.path,
                        f.filename,
                        f.source,
                        f.ext,
                        f.mtime_ns,
                        f.ctime_ns,
                        f.doc_tags,
                        f.is_sensitive,
                        '' AS snip,
                        0.0 AS rank
                    FROM indexed_files f
                    {where_sql}
                    ORDER BY {ts_col} DESC
                    LIMIT ?
                """
                rows = self._conn.execute(sql, [*filter_params, capped_limit]).fetchall()

        hits: list[SearchHit] = []
        q_low = query.strip().lower()
        q_tokens = [t.lower() for t in clean_natural_query_tokens(query)]
        for r in rows:
            is_sens = bool(r["is_sensitive"])
            tags = tuple(t for t in str(r["doc_tags"]).split() if t)
            mtime_ns = int(r["mtime_ns"])
            ctime_ns = int(r["ctime_ns"]) if "ctime_ns" in r.keys() else 0
            fname = str(r["filename"])
            fname_low = fname.lower()
            stem_low = Path(fname).stem.lower()
            if is_sens:
                snippet = "[Pointer-only sensitive document]"
            else:
                snip = str(r["snip"] or "")
                if not snip and mtime_ns > 0:
                    dt = datetime.fromtimestamp(mtime_ns / 1_000_000_000).strftime("%Y-%m-%d %H:%M")
                    snip = f"Modified {dt} ({r['ext']})"
                snippet = snip
            # Relevance boost: exact stem > all tokens in filename > partial filename > BM25
            base_score = float(r["rank"])
            if q_low and stem_low == q_low:
                base_score -= 100.0
            elif q_tokens and all(tok in fname_low for tok in q_tokens):
                base_score -= 25.0
            elif q_tokens:
                base_score -= 5.0 * sum(1 for tok in q_tokens if tok in fname_low)
            hits.append(
                SearchHit(
                    path=str(r["path"]),
                    filename=fname,
                    source=str(r["source"]),
                    doc_tags=tags,
                    is_sensitive=is_sens,
                    snippet=snippet,
                    score=base_score,
                    mtime_ns=mtime_ns,
                    ctime_ns=ctime_ns,
                )
            )
        if q_tokens or q_low:
            hits.sort(key=lambda h: (h.score, -h.mtime_ns))
        return hits

    def search_folders(
        self,
        query: str,
        sources: Iterable[str] | None = None,
        ext: str | Iterable[str] | None = None,
        limit: int = 8,
    ) -> list[FolderHit]:
        """Find directories whose path/name or contained files match query keywords."""
        tokens = [t.lower() for t in clean_natural_query_tokens(query)]
        ext_list = normalize_ext_filter(ext)
        if not tokens and not ext_list:
            return []
        source_list = [s for s in (sources or []) if s]
        clauses: list[str] = []
        params: list[object] = []
        if source_list:
            placeholders = ", ".join("?" for _ in source_list)
            clauses.append(f"source IN ({placeholders})")
            params.extend(source_list)
        if ext_list:
            placeholders = ", ".join("?" for _ in ext_list)
            clauses.append(f"ext IN ({placeholders})")
            params.extend(ext_list)
        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        with self._lock:
            if self._closed:
                return []
            rows = self._conn.execute(
                f"SELECT path, filename, source FROM indexed_files {where_sql}",
                params,
            ).fetchall()

        buckets: dict[str, dict[str, object]] = {}
        for r in rows:
            p = Path(str(r["path"]))
            parent = str(p.parent)
            parent_low = parent.lower()
            fname = str(r["filename"])
            combined = f"{parent_low} {fname.lower()}"
            if tokens and not all(tok in combined for tok in tokens):
                continue
            entry = buckets.get(parent)
            if entry is None:
                entry = {"name": p.parent.name, "source": str(r["source"]), "files": [], "count": 0}
                buckets[parent] = entry
            entry["count"] = int(entry["count"]) + 1  # type: ignore[arg-type]
            files_list = entry["files"]
            assert isinstance(files_list, list)
            if len(files_list) < 5:
                files_list.append(fname)

        ranked = sorted(
            buckets.items(),
            key=lambda kv: (
                -sum(1 for tok in tokens if tok in str(kv[1]["name"]).lower()),
                -int(kv[1]["count"]),  # type: ignore[arg-type]
                str(kv[0]).lower(),
            ),
        )
        return [
            FolderHit(
                path=folder_path,
                name=str(info["name"]),
                match_count=int(info["count"]),  # type: ignore[arg-type]
                sample_files=tuple(info["files"]),  # type: ignore[arg-type]
                source=str(info["source"]),
            )
            for folder_path, info in ranked[: max(1, min(int(limit), 20))]
        ]

    def stats(self) -> dict[str, int]:
        with self._lock:
            if self._closed:
                return {"total": 0, "sensitive": 0, "ocr": 0, "deferred": 0}
            row = self._conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    COALESCE(SUM(is_sensitive), 0) AS sensitive,
                    COALESCE(SUM(ocr_used), 0) AS ocr,
                    COALESCE(SUM(CASE WHEN extract_status IN ('ocr_deferred', 'dep_missing', 'error') THEN 1 ELSE 0 END), 0) AS deferred
                FROM indexed_files
                """
            ).fetchone()
            return {
                "total": int(row["total"]),
                "sensitive": int(row["sensitive"]),
                "ocr": int(row["ocr"]),
                "deferred": int(row["deferred"]),
            }

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                self._conn.close()
