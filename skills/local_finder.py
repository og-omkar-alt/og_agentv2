from __future__ import annotations

import ctypes
from dataclasses import dataclass
from datetime import datetime
import importlib.util
import logging
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
import time
from typing import Any, Callable
import zipfile

from core.config_loader import LocalFinderSettings
from core.file_index import FolderHit, IndexedFileMeta, LocalFileIndex, SearchHit, clean_natural_query_tokens, normalize_ext_filter
from core.models import ExecutionTier
from core.pii_scrubber import SCRUB_VERSION, scrub_for_index
from skills.base import BaseSkill, SkillResult

CODE_EXTS = frozenset({".cpp", ".cc", ".cxx", ".c", ".h", ".hpp", ".py", ".js", ".ts", ".java", ".html", ".css"})
TEXT_EXTS = frozenset({".txt", ".md", ".csv", ".json", ".yaml", ".yml", ".log"}) | CODE_EXTS
IMAGE_EXTS = frozenset({".png", ".jpg", ".jpeg", ".webp", ".bmp"})
SUPPORTED_EXTS = TEXT_EXTS | IMAGE_EXTS | {".pdf", ".docx", ".xlsx", ".xls", ".pptx", ".ppt"}
MAX_PPTX_XML_BYTES = 2 * 1024 * 1024
MAX_PPTX_SLIDES = 60

# Sensitive secret file denylist (never index plaintext credential stores or exports)
SENSITIVE_FILENAME_PATTERNS = (
    re.compile(r"(?i)(?:password|passwd|credential|secret|token|apikey|api_key|bitwarden|1password|keepass)"),
    re.compile(r"(?i)(?:^|\.)env(?:\.|$)"),
    re.compile(r"(?i)_export\.json$"),
    re.compile(r"(?i)^id_(?:rsa|ed25519|ecdsa|dsa)(?:\.pub)?$"),
)
DENIED_EXTS = frozenset({".kdbx", ".pfx", ".p12", ".pem", ".key", ".jks", ".keystore", ".ovpn"})

EXCLUDED_DIR_NAMES = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".ssh",
        ".aws",
        ".gnupg",
        "appdata",
    }
)

FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003
IO_REPARSE_TAG_SYMLINK = 0xA000000C
_BLOCKED_REPARSE_TAGS = frozenset({IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_SYMLINK})
MAX_TEXT_READ_BYTES = 256 * 1024
MAX_DOCX_XML_BYTES = 2 * 1024 * 1024
MAX_XLSX_XML_BYTES = 2 * 1024 * 1024
MAX_XLSX_SHEETS = 15


@dataclass(frozen=True)
class IndexSummary:
    scanned: int
    indexed: int
    skipped_unchanged: int
    skipped_secret_file: int
    ocr_processed: int
    ocr_deferred: int
    dep_missing: int
    sensitive_pointer_only: int
    pruned: int
    elapsed_ms: int


def is_secret_filename(path: Path) -> bool:
    """True if filename/extension looks like a credential store, key, or password export."""
    name = path.name.lower()
    if path.suffix.lower() in DENIED_EXTS:
        return True
    if name == ".env" or name.startswith(".env."):
        return True
    return any(pat.search(name) for pat in SENSITIVE_FILENAME_PATTERNS)


def is_symlink_or_reparse_point(path: Path) -> bool:
    """Detect symlinks and Windows NTFS junctions while allowing OneDrive cloud placeholders.

    On Windows (Python 3.8+), os.lstat() populates `st_reparse_tag`:
    - 0xA000000C = IO_REPARSE_TAG_SYMLINK -> skip
    - 0xA0000003 = IO_REPARSE_TAG_MOUNT_POINT (NTFS junction) -> skip
    - 0x9000xxxx = OneDrive / Cloud Files placeholders -> ALLOW (not a symlink/junction)
    """
    try:
        if path.is_symlink():
            return True
        st = os.lstat(path)
        if hasattr(st, "st_reparse_tag"):
            return int(getattr(st, "st_reparse_tag", 0)) in _BLOCKED_REPARSE_TAGS
        attrs = getattr(st, "st_file_attributes", 0)
        if attrs and (attrs & FILE_ATTRIBUTE_REPARSE_POINT):
            return True
    except OSError:
        return True
    return False


def is_unc_path(raw: str) -> bool:
    return raw.startswith("\\\\") or raw.startswith("//")


def detect_missing_optional_deps() -> tuple[str, ...]:
    missing: list[str] = []
    for mod in ("pypdf", "rapidocr_onnxruntime", "psutil"):
        if importlib.util.find_spec(mod) is None:
            missing.append(mod)
    return tuple(missing)


def _decode_text_bytes(raw: bytes) -> str:
    """Decode UTF-16 (LE/BE BOM), UTF-8-SIG, or UTF-8 cleanly without UTF-16 garbage."""
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16", errors="ignore")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig", errors="ignore")
    # Heuristic for BOM-less UTF-16LE text files (common on Windows PowerShell redirects)
    if len(raw) >= 4 and raw[1:2] == b"\x00" and raw[3:4] == b"\x00":
        return raw.decode("utf-16-le", errors="ignore")
    return raw.decode("utf-8", errors="ignore")


def _is_on_battery_windows() -> bool:
    if sys.platform != "win32":
        return False

    class SYSTEM_POWER_STATUS(ctypes.Structure):
        _fields_ = [
            ("ACLineStatus", ctypes.c_ubyte),
            ("BatteryFlag", ctypes.c_ubyte),
            ("BatteryLifePercent", ctypes.c_ubyte),
            ("SystemStatusFlag", ctypes.c_ubyte),
            ("BatteryLifeTime", ctypes.c_ulong),
            ("BatteryFullLifeTime", ctypes.c_ulong),
        ]

    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetSystemPowerStatus.argtypes = [ctypes.POINTER(SYSTEM_POWER_STATUS)]
        kernel32.GetSystemPowerStatus.restype = ctypes.c_int
        status = SYSTEM_POWER_STATUS()
        if kernel32.GetSystemPowerStatus(ctypes.byref(status)):
            return status.ACLineStatus == 0
    except OSError:
        pass
    return False


def _get_cpu_percent() -> float | None:
    try:
        import psutil  # type: ignore

        return float(psutil.cpu_percent(interval=0.05))
    except Exception:
        return None


MAX_XLSX_TOTAL_XML_BYTES = 6 * 1024 * 1024


def _read_zip_member_bounded(zf: zipfile.ZipFile, name: str, max_bytes: int) -> bytes:
    """Decompress at most `max_bytes` bytes from a zip entry (defeats forged-header zip bombs).

    Unlike `zf.read(name)`, `ZipExtFile.read(max_bytes + 1)` only inflates the requested
    number of output bytes, so a zip entry whose header lies about `file_size` stops
    decompressing immediately once `max_bytes + 1` bytes are emitted.
    """
    info = zf.getinfo(name)
    # Fast-path reject for honestly-declared oversized entries
    if info.file_size > max_bytes:
        raise ValueError(f"Zip entry '{name}' declared size exceeds {max_bytes} bytes")
    with zf.open(name, "r") as fh:
        raw = fh.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(f"Zip entry '{name}' decompressed size exceeded {max_bytes} bytes")
    return raw


def _safe_parse_xml(raw: bytes):
    if b"<!DOCTYPE" in raw.upper() or b"<!ENTITY" in raw.upper():
        raise ValueError("Blocked XML with DOCTYPE/ENTITY")
    try:
        from defusedxml import ElementTree as DefusedET  # type: ignore

        return DefusedET.fromstring(raw)
    except ImportError:
        import xml.etree.ElementTree as ET

        return ET.fromstring(raw)


def _extract_docx_paragraphs(raw: bytes) -> list[str]:
    """Concatenate <w:t> runs inside each <w:p> without inserting mid-word spaces."""
    root = _safe_parse_xml(raw)
    paragraphs: list[str] = []
    for elem in root.iter():
        if elem.tag.endswith("}p") or elem.tag == "p":
            runs = [
                t.text for t in elem.iter()
                if (t.tag.endswith("}t") or t.tag == "t") and t.text
            ]
            if runs:
                joined = "".join(runs).strip()
                if joined:
                    paragraphs.append(joined)
    if not paragraphs:
        fallback = [
            t.text for t in root.iter()
            if (t.tag.endswith("}t") or t.tag == "t") and t.text
        ]
        if fallback:
            paragraphs.append("".join(fallback).strip())
    return paragraphs


def _extract_docx_text(path: Path) -> tuple[str, str]:
    """Extract text from .docx (body + headers/footers) with bounded zip read & XXE check."""
    try:
        with zipfile.ZipFile(path, "r") as zf:
            names = set(zf.namelist())
            parts_to_read: list[str] = []
            if "word/document.xml" in names:
                parts_to_read.append("word/document.xml")
            parts_to_read.extend(
                sorted(
                    n for n in names
                    if (n.startswith("word/header") or n.startswith("word/footer")) and n.endswith(".xml")
                )
            )
            if not parts_to_read:
                return "", "ok"
            total_bytes = 0
            all_paragraphs: list[str] = []
            for member in parts_to_read:
                remaining = MAX_DOCX_XML_BYTES - total_bytes
                if remaining <= 0:
                    break
                raw = _read_zip_member_bounded(zf, member, remaining)
                total_bytes += len(raw)
                all_paragraphs.extend(_extract_docx_paragraphs(raw))
        return "\n".join(all_paragraphs), "ok"
    except Exception:
        return "", "error"


def _extract_xlsx_text(path: Path) -> tuple[str, str]:
    """Extract cell text from .xlsx via bounded streaming zip reads + XXE-safe XML."""
    try:
        with zipfile.ZipFile(path, "r") as zf:
            names = set(zf.namelist())
            total_xml_bytes = 0
            shared_strings: list[str] = []
            if "xl/sharedStrings.xml" in names:
                raw_ss = _read_zip_member_bounded(zf, "xl/sharedStrings.xml", MAX_XLSX_XML_BYTES)
                total_xml_bytes += len(raw_ss)
                ss_root = _safe_parse_xml(raw_ss)
                for si in ss_root.iter():
                    if si.tag.endswith("}si") or si.tag == "si":
                        chunks = [
                            t.text for t in si.iter()
                            if (t.tag.endswith("}t") or t.tag == "t") and t.text
                        ]
                        shared_strings.append("".join(chunks))

            sheet_names = sorted(
                n for n in names
                if n.startswith("xl/worksheets/sheet") and n.endswith(".xml")
            )[:MAX_XLSX_SHEETS]
            if not sheet_names:
                return "", "ok"

            cells_out: list[str] = []
            total_chars = 0
            for sname in sheet_names:
                remaining_budget = min(
                    MAX_XLSX_XML_BYTES,
                    MAX_XLSX_TOTAL_XML_BYTES - total_xml_bytes,
                )
                if remaining_budget <= 0:
                    break
                raw_sheet = _read_zip_member_bounded(zf, sname, remaining_budget)
                total_xml_bytes += len(raw_sheet)
                s_root = _safe_parse_xml(raw_sheet)
                for cell in s_root.iter():
                    if not (cell.tag.endswith("}c") or cell.tag == "c"):
                        continue
                    ctype = cell.attrib.get("t", "")
                    val_str = ""
                    if ctype == "s":
                        for child in cell:
                            if (child.tag.endswith("}v") or child.tag == "v") and child.text:
                                try:
                                    idx = int(child.text.strip())
                                    if 0 <= idx < len(shared_strings):
                                        val_str = shared_strings[idx]
                                except ValueError:
                                    pass
                                break
                    elif ctype == "inlineStr":
                        chunks = [
                            t.text for t in cell.iter()
                            if (t.tag.endswith("}t") or t.tag == "t") and t.text
                        ]
                        val_str = "".join(chunks)
                    else:
                        for child in cell:
                            if (child.tag.endswith("}v") or child.tag == "v") and child.text:
                                val_str = child.text.strip()
                                break
                    if val_str:
                        cells_out.append(val_str)
                        total_chars += len(val_str) + 1
                        if total_chars >= 64_000:
                            break
                if total_chars >= 64_000:
                    break
            return " ".join(cells_out), "ok"
    except Exception:
        return "", "error"


def _extract_pptx_text(path: Path) -> tuple[str, str]:
    """Extract slide text from .pptx via bounded zip reads + XXE-safe XML."""
    try:
        with zipfile.ZipFile(path, "r") as zf:
            slide_names = sorted(
                n for n in zf.namelist()
                if n.startswith("ppt/slides/slide") and n.endswith(".xml")
            )[:MAX_PPTX_SLIDES]
            if not slide_names:
                return "", "ok"
            chunks: list[str] = []
            total_bytes = 0
            for sname in slide_names:
                remaining = MAX_PPTX_XML_BYTES - total_bytes
                if remaining <= 0:
                    break
                raw = _read_zip_member_bounded(zf, sname, remaining)
                total_bytes += len(raw)
                root = _safe_parse_xml(raw)
                texts = [
                    t.text.strip()
                    for t in root.iter()
                    if (t.tag.endswith("}t") or t.tag == "t") and t.text and t.text.strip()
                ]
                if texts:
                    chunks.append(" ".join(texts))
            return "\n".join(chunks), "ok"
    except Exception:
        return "", "error"


def _extract_pdf_text(path: Path) -> tuple[str, str]:
    """Extract text from PDF via optional pypdf; returns ('', 'dep_missing') if pypdf absent."""
    try:
        logging.getLogger("pypdf").setLevel(logging.ERROR)
        from pypdf import PdfReader  # type: ignore
    except ImportError:
        return "", "dep_missing"
    try:
        reader = PdfReader(str(path))
        chunks: list[str] = []
        total = 0
        for page in reader.pages[:25]:
            txt = page.extract_text() or ""
            if txt:
                chunks.append(txt)
                total += len(txt)
                if total >= 64_000:
                    break
        return "\n".join(chunks), "ok"
    except Exception:
        return "", "error"


class _LazyRapidOCR:
    """Lazy-loaded CPU-only RapidOCR wrapper distinguishing missing dep vs empty OCR."""

    def __init__(self) -> None:
        self._engine: Any = None
        self._attempted = False
        self._dep_missing = False

    def __call__(self, path: Path) -> tuple[str, str]:
        if not self._attempted:
            self._attempted = True
            try:
                from rapidocr_onnxruntime import RapidOCR  # type: ignore

                self._engine = RapidOCR()
            except ImportError:
                self._dep_missing = True
                self._engine = None
            except Exception:
                self._engine = None
        if self._dep_missing:
            return "", "dep_missing"
        if self._engine is None:
            return "", "error"
        try:
            result, _ = self._engine(str(path))
            if not result:
                return "", "ok"
            lines = [str(item[1]) for item in result if len(item) >= 2 and item[1]]
            return "\n".join(lines), "ok"
        except Exception:
            return "", "error"


def discover_default_source_roots(
    custom_roots: dict[str, list[str]] | None = None,
) -> dict[str, list[Path]]:
    home = Path.home()
    custom = custom_roots or {}

    def _existing(paths: list[Path]) -> list[Path]:
        out: list[Path] = []
        seen: set[Path] = set()
        for p in paths:
            try:
                rp = p.expanduser().resolve()
                if rp.exists() and rp.is_dir() and rp not in seen:
                    seen.add(rp)
                    out.append(rp)
            except OSError:
                pass
        return out

    downloads = [Path(p) for p in custom.get("downloads", [])] or [home / "Downloads"]
    local_files = [Path(p) for p in custom.get("local_files", [])]
    if not local_files:
        local_files = [home / "Documents", home / "Desktop"]
        od_roots: list[Path] = []
        for env_key in ("OneDrive", "OneDriveConsumer", "OneDriveCommercial"):
            val = os.environ.get(env_key)
            if val:
                od_roots.append(Path(val))
        od_roots.append(home / "OneDrive")
        for od in od_roots:
            local_files.append(od / "Documents")
            local_files.append(od / "Desktop")

    wa_candidates: list[Path] = [Path(p) for p in custom.get("whatsapp", [])]
    if not wa_candidates:
        # Best-effort defaults; users may configure exact WhatsApp folder in settings.yaml
        wa_candidates.extend(
            [
                home / "Downloads" / "WhatsApp",
                home / "Pictures" / "WhatsApp",
            ]
        )
        local_app = os.environ.get("LOCALAPPDATA")
        if local_app:
            pkg_root = Path(local_app) / "Packages"
            if pkg_root.exists():
                try:
                    for pkg in pkg_root.glob("5319275A.WhatsAppDesktop_*"):
                        wa_candidates.append(pkg / "LocalState" / "shared" / "transfers")
                except OSError:
                    pass

    return {
        "downloads": _existing(downloads),
        "local_files": _existing(local_files),
        "whatsapp": _existing(wa_candidates),
        "projects": _existing([Path(p) for p in custom.get("projects", [])]),
    }


class LocalFinderSkill(BaseSkill):
    """Offline Local File Finder with OCR-tolerant PII scrubbing & resumable extraction status."""

    name = "local_finder"
    tier = ExecutionTier.TIER_0_OS_API

    def __init__(
        self,
        index: LocalFileIndex,
        settings: LocalFinderSettings | None = None,
        source_roots_provider: Callable[[], dict[str, list[Path]]] | None = None,
        ocr_fn: Callable[[Path], str | tuple[str, str]] | None = None,
        is_on_battery_fn: Callable[[], bool] = _is_on_battery_windows,
        cpu_percent_fn: Callable[[], float | None] = _get_cpu_percent,
        excluded_root: Path | None = None,
        missing_deps_provider: Callable[[], tuple[str, ...]] = detect_missing_optional_deps,
    ) -> None:
        self._index = index
        self._settings = settings or LocalFinderSettings()
        self._roots_provider = source_roots_provider or (
            lambda: discover_default_source_roots(self._settings.custom_roots)
        )
        self._ocr_fn = ocr_fn or _LazyRapidOCR()
        self._is_on_battery = is_on_battery_fn
        self._cpu_percent = cpu_percent_fn
        self._excluded_root = excluded_root.resolve() if excluded_root is not None else None
        self._missing_deps_provider = missing_deps_provider

        self._stop_event = threading.Event()
        self._indexing_lock = threading.Lock()
        self._is_indexing = False
        self._last_summary: IndexSummary | None = None

    def request_stop(self) -> None:
        """Signal an in-progress index run to stop promptly (e.g. Master OFF / Kill Switch)."""
        self._stop_event.set()

    def _should_skip_dir(self, dir_path: Path) -> bool:
        if is_symlink_or_reparse_point(dir_path):
            return True
        if dir_path.name.lower() in EXCLUDED_DIR_NAMES:
            return True
        if self._excluded_root is not None:
            try:
                rp = dir_path.resolve()
                if rp == self._excluded_root or rp.is_relative_to(self._excluded_root):
                    return True
            except OSError:
                return True
        return False

    def _ocr_allowed_now(self) -> bool:
        if not self._settings.ocr_enabled:
            return False
        if self._settings.ocr_pause_on_battery and self._is_on_battery():
            return False
        cpu = self._cpu_percent()
        if cpu is not None and cpu > self._settings.ocr_max_cpu_percent:
            return False
        return True

    def _extract_text(self, path: Path, ext: str) -> tuple[str, bool, bool, str]:
        """Return (raw_text, ocr_used, is_ocr_source, extract_status)."""
        if ext in TEXT_EXTS:
            try:
                with path.open("rb") as fh:
                    raw_bytes = fh.read(MAX_TEXT_READ_BYTES)
                return _decode_text_bytes(raw_bytes), False, False, "ok"
            except OSError:
                return "", False, False, "error"

        if ext == ".docx":
            txt, status = _extract_docx_text(path)
            return txt, False, False, status

        if ext == ".xlsx":
            txt, status = _extract_xlsx_text(path)
            return txt, False, False, status

        if ext == ".pptx":
            txt, status = _extract_pptx_text(path)
            return txt, False, False, status

        if ext == ".pdf":
            txt, status = _extract_pdf_text(path)
            return txt, False, False, status

        if ext in IMAGE_EXTS:
            if not self._settings.ocr_enabled:
                return "", False, True, "ocr_deferred"
            if not self._ocr_allowed_now():
                return "", False, True, "ocr_deferred"
            raw_res = self._ocr_fn(path)
            if isinstance(raw_res, tuple):
                txt, status = raw_res
            else:
                txt, status = str(raw_res), "ok"
            if self._settings.ocr_sleep_sec > 0 and not self._stop_event.is_set():
                self._stop_event.wait(timeout=self._settings.ocr_sleep_sec)
            return txt, bool(txt), True, status

        return "", False, False, "ok"

    def _iter_files(self, root: Path, max_depth: int) -> list[Path]:
        found: list[Path] = []
        root_depth = len(root.parts)
        for cur_dir, dirnames, filenames in os.walk(root, followlinks=False):
            if self._stop_event.is_set():
                break
            cur_path = Path(cur_dir)
            depth = len(cur_path.parts) - root_depth
            if depth >= max_depth:
                dirnames[:] = []
            else:
                dirnames[:] = [
                    d for d in dirnames if not self._should_skip_dir(cur_path / d)
                ]
            for name in filenames:
                if self._stop_event.is_set():
                    break
                fp = cur_path / name
                if is_symlink_or_reparse_point(fp):
                    continue
                if fp.suffix.lower() in SUPPORTED_EXTS:
                    found.append(fp)
        return found

    def index_sources(self, enabled_sources: list[str]) -> IndexSummary:
        t0 = time.perf_counter()
        self._stop_event.clear()
        scanned = indexed = skipped = secret_skipped = 0
        ocr_count = ocr_deferred = dep_missing = sensitive_count = pruned = 0
        max_bytes = self._settings.max_file_size_mb * 1024 * 1024

        with self._indexing_lock:
            self._is_indexing = True
            try:
                roots_by_source = self._roots_provider()
                for source in enabled_sources:
                    if self._stop_event.is_set():
                        break
                    roots = roots_by_source.get(source, [])
                    seen_paths: set[str] = set()
                    for root in roots:
                        if self._stop_event.is_set():
                            break
                        for fp in self._iter_files(root, self._settings.max_depth):
                            if self._stop_event.is_set():
                                break
                            scanned += 1
                            if is_secret_filename(fp):
                                secret_skipped += 1
                                continue
                            try:
                                st = fp.stat()
                            except OSError:
                                continue
                            if st.st_size > max_bytes:
                                continue

                            fp_str = str(fp.resolve())
                            seen_paths.add(fp_str)
                            if not self._index.needs_reindex(
                                fp_str, st.st_size, st.st_mtime_ns, SCRUB_VERSION
                            ):
                                skipped += 1
                                continue

                            ext = fp.suffix.lower()
                            raw_text, ocr_used, is_ocr_src, extract_status = self._extract_text(
                                fp, ext
                            )
                            if extract_status == "ocr_deferred":
                                ocr_deferred += 1
                            elif extract_status == "dep_missing":
                                dep_missing += 1
                            if ocr_used:
                                ocr_count += 1

                            scrubbed = scrub_for_index(
                                raw_text, filename=fp.name, is_ocr=is_ocr_src
                            )
                            if scrubbed.is_sensitive_doc:
                                sensitive_count += 1

                            meta = IndexedFileMeta(
                                path=fp_str,
                                source=source,
                                filename=scrubbed.scrubbed_filename,
                                ext=ext,
                                size_bytes=st.st_size,
                                mtime_ns=st.st_mtime_ns,
                                doc_tags=scrubbed.doc_tags,
                                is_sensitive=scrubbed.is_sensitive_doc,
                                ocr_used=ocr_used,
                                extract_status=extract_status,
                                scrub_version=SCRUB_VERSION,
                                ctime_ns=int(getattr(st, "st_ctime_ns", st.st_mtime_ns)),
                            )
                            self._index.upsert(meta, scrubbed.indexed_body)
                            indexed += 1

                    if roots and not self._stop_event.is_set():
                        pruned += self._index.prune_missing_for_source(source, seen_paths)
            finally:
                self._is_indexing = False

        summary = IndexSummary(
            scanned=scanned,
            indexed=indexed,
            skipped_unchanged=skipped,
            skipped_secret_file=secret_skipped,
            ocr_processed=ocr_count,
            ocr_deferred=ocr_deferred,
            dep_missing=dep_missing,
            sensitive_pointer_only=sensitive_count,
            pruned=pruned,
            elapsed_ms=int((time.perf_counter() - t0) * 1000),
        )
        self._last_summary = summary
        return summary

    def search(
        self,
        query: str = "",
        enabled_sources: list[str] | None = None,
        limit: int = 8,
        ext: str | None = None,
        date_filter: str | None = None,
        now_dt: datetime | None = None,
        date_field: str = "mtime",
    ) -> list[SearchHit]:
        return self._index.search(
            query=query,
            sources=enabled_sources,
            limit=limit,
            ext=ext,
            date_filter=date_filter,
            now_dt=now_dt,
            date_field=date_field,
        )

    def search_folders(
        self,
        query: str,
        enabled_sources: list[str] | None = None,
        ext: str | None = None,
        limit: int = 8,
    ) -> list[FolderHit]:
        """Find directories whose path/name or contained files match the query."""
        return self._index.search_folders(
            query=query,
            sources=enabled_sources,
            ext=ext,
            limit=limit,
        )

    def fallback_search(
        self,
        query: str,
        enabled_sources: list[str] | None = None,
        ext: str | None = None,
        limit: int = 8,
    ) -> list[SearchHit]:
        """Live filename/path fallback scan across approved roots when the index misses."""
        tokens = [t.lower() for t in clean_natural_query_tokens(query)]
        ext_list = set(normalize_ext_filter(ext))
        if not tokens and not ext_list:
            return []
        roots_by_source = self._roots_provider()
        chosen = enabled_sources or list(roots_by_source.keys())
        hits: list[SearchHit] = []
        for source in chosen:
            for root in roots_by_source.get(source, []):
                for fp in self._iter_files(root, self._settings.max_depth):
                    if is_secret_filename(fp):
                        continue
                    fp_ext = fp.suffix.lower()
                    if ext_list and fp_ext not in ext_list:
                        continue
                    combined = str(fp).lower()
                    if tokens and not all(tok in combined for tok in tokens):
                        continue
                    try:
                        st = fp.stat()
                    except OSError:
                        continue
                    hits.append(
                        SearchHit(
                            path=str(fp.resolve()),
                            filename=fp.name,
                            source=source,
                            doc_tags=(),
                            is_sensitive=False,
                            snippet=f"Fallback match in {fp.parent.name}",
                            score=-25.0 if all(t in fp.name.lower() for t in tokens) else 0.0,
                            mtime_ns=st.st_mtime_ns,
                            ctime_ns=int(getattr(st, "st_ctime_ns", st.st_mtime_ns)),
                        )
                    )
        hits.sort(key=lambda h: (h.score, -h.mtime_ns))
        return hits[: max(1, min(int(limit), 20))]

    def open_file(self, file_path: str) -> SkillResult:
        """Open a verified local file with its default Windows application."""
        raw = str(file_path).strip()
        if not raw or is_unc_path(raw):
            return SkillResult(ok=False, verified=False, message="Blocked: empty or UNC path.")
        try:
            resolved = str(Path(raw).resolve())
        except OSError:
            return SkillResult(ok=False, verified=False, message="Invalid file path.")
        if is_unc_path(resolved) or not self._index.has_path(resolved):
            return SkillResult(ok=False, verified=False, message="Blocked: path is not in the local file index.")
        p = Path(resolved)
        if not p.exists() or not p.is_file():
            return SkillResult(ok=False, verified=False, message=f"File not found: {p.name}")
        if sys.platform == "win32":
            try:
                os.startfile(resolved)  # type: ignore[attr-defined]
                return SkillResult(ok=True, verified=True, message=f"Opened {p.name}")
            except OSError as exc:
                return SkillResult(ok=False, verified=False, message=f"Failed to open {p.name}: {exc}")
        return SkillResult(ok=True, verified=True, message=f"Located: {p}")

    def open_folder(self, folder_path: str) -> SkillResult:
        """Open a verified local folder in File Explorer."""
        raw = str(folder_path).strip()
        if not raw or is_unc_path(raw):
            return SkillResult(ok=False, verified=False, message="Blocked: empty or UNC path.")
        try:
            p = Path(raw).resolve()
        except OSError:
            return SkillResult(ok=False, verified=False, message="Invalid folder path.")
        if is_unc_path(str(p)) or not p.exists() or not p.is_dir():
            return SkillResult(ok=False, verified=False, message=f"Folder not found: {p}")
        if sys.platform == "win32":
            try:
                subprocess.Popen(["explorer", str(p)])
                return SkillResult(ok=True, verified=True, message=f"Opened folder: {p}")
            except OSError as exc:
                return SkillResult(ok=False, verified=False, message=f"Explorer failed: {exc}")
        return SkillResult(ok=True, verified=True, message=f"Located folder: {p}")

    @staticmethod
    def format_search_results(hits: list[SearchHit], max_items: int = 8) -> str:
        """Format ranked file search results as a concise numbered list with absolute paths."""
        if not hits:
            return "No matching files found."
        lines = []
        for idx, h in enumerate(hits[:max_items], 1):
            lines.append(f"{idx}. {h.filename} ({h.source})\n   {h.path}")
        return "\n".join(lines)

    def reveal_in_explorer(self, file_path: str) -> SkillResult:
        raw = str(file_path).strip()
        if not raw:
            return SkillResult(ok=False, verified=False, message="Empty file path rejected.")
        if is_unc_path(raw):
            return SkillResult(
                ok=False, verified=False, message="Blocked: UNC/network paths are forbidden."
            )
        try:
            resolved = str(Path(raw).resolve())
        except OSError:
            return SkillResult(ok=False, verified=False, message="Invalid file path.")
        if is_unc_path(resolved):
            return SkillResult(
                ok=False, verified=False, message="Blocked: UNC/network paths are forbidden."
            )
        if not self._index.has_path(resolved):
            return SkillResult(
                ok=False,
                verified=False,
                message="Blocked: path is not present in the local file index.",
            )
        p = Path(resolved)
        if not p.exists():
            return SkillResult(ok=False, verified=False, message=f"File not found: {p.name}")
        if sys.platform == "win32":
            try:
                subprocess.Popen(["explorer", "/select,", resolved])
                return SkillResult(ok=True, verified=True, message=f"Opened in Explorer: {p.name}")
            except OSError as exc:
                return SkillResult(ok=False, verified=False, message=f"Explorer failed: {exc}")
        return SkillResult(ok=True, verified=True, message=f"Located: {p}")

    def stop(self) -> None:
        self._stop_event.set()
        self._index.close()

    def status(self) -> dict[str, Any]:
        st = self._index.stats()
        return {
            "is_indexing": self._is_indexing,
            "indexed_total": st["total"],
            "sensitive_pointer_only": st["sensitive"],
            "ocr_indexed": st["ocr"],
            "deferred_count": st["deferred"],
            "missing_deps": list(self._missing_deps_provider()),
        }
