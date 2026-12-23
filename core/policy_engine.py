from __future__ import annotations

from pathlib import Path
import re
import sys
import threading
import time
from typing import Callable

from core.config_loader import PolicyConfig
from core.models import (
    ActionOrigin,
    ActionRequest,
    AuditRecord,
    ConfirmOutcome,
    EffectType,
    ExecutionTier,
    PolicyDecision,
    PolicyResult,
    RiskTier,
)
from core.privacy_guard import PrivacyGuard
from core.storage import AuditStore

SHELL_METACHAR_RE = re.compile(r"[;&|`$<>\r\n\x22\x27()]")
ARG_TRAVERSAL_RE = re.compile(r"(?:^|[\s/\\])\.\.(?:$|[\s/\\])")
ARG_ABS_PATH_RE = re.compile(r"(?:^|\s)(?:[a-zA-Z]:[\\/]|\\\\|/)")

_QUOTED_OR_WORD = r"(?:\x22[^\x22]*\x22|\x27[^\x27]*\x27|\S+)"
_UNQUOTED_HEADER_VAL = r"[^\s\x22\x27]+"
_SECRET_PATTERNS = [
    # URL embedded credentials: https://user:pass@host
    (
        re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://)([^\s/@:]+):([^\s/@]+)@"),
        r"\1\2:[REDACTED]@",
    ),
    # HTTP Authorization headers (preserves closing quote if quoted)
    (
        re.compile(
            r"(?i)(authorization\s*:\s*\x22?(?:bearer|basic|token)\s+)" + _UNQUOTED_HEADER_VAL
        ),
        r"\1[REDACTED]",
    ),
    # Cookie / Set-Cookie header values (stops before closing quote/newline)
    (
        re.compile(r"(?i)(\b(?:set-)?cookie\s*:\s*)([^\r\n\x22\x27]+)"),
        r"\1[REDACTED]",
    ),
    # X-Auth-Token / X-API-Key style headers (preserves closing quote!)
    (
        re.compile(
            r"(?i)(\bx-(?:auth-token|api-key|access-token)\s*:\s*)" + _UNQUOTED_HEADER_VAL
        ),
        r"\1[REDACTED]",
    ),
    # curl -u user:pass / --user "me:p w" (requires colon; leaves `mysql -u root` untouched)
    (
        re.compile(
            r"(?i)(^|\s)(--user|-u)(\s+|=)(?:\x22[^\x22:]*:[^\x22]*\x22|\x27[^\x27:]*:[^\x27]*\x27|[^\s\x22\x27:]+:[^\s\x22\x27]+)"
        ),
        r"\1\2\3[REDACTED]",
    ),
    # Attached short password flags: mysql -phunter2
    (
        re.compile(r"(?i)(\b(?:mysql|mysqldump|mariadb)\b[^;&|\r\n]{0,120}\s-p)([^\s\x22\x27]+)"),
        r"\1[REDACTED]",
    ),
    # Space-separated password/key flags: sshpass -p, docker login -p, redis-cli -a, az login -p, openssl -k, sqlcmd -P
    (
        re.compile(
            r"(?i)(\b(?:sshpass|docker\s+login|redis-cli|az\s+login|openssl|sqlcmd)\b[^;&|\r\n]{0,120}\s-(?:p|a|k|P)\s+)"
            + _QUOTED_OR_WORD
        ),
        r"\1[REDACTED]",
    ),
    # npm config set //registry.npmjs.org/:_authToken <token> (space-separated)
    (
        re.compile(
            r"(?i)(\bnpm\s+config\s+set\s+\S*?(?:_authToken|_password)\s+)"
            + _QUOTED_OR_WORD
        ),
        r"\1[REDACTED]",
    ),
    # Long secret CLI flags: --api-key secret, --token "a b", --password=xyz
    (
        re.compile(
            r"(?i)(^|\s)(--(?:api[-_]?key|access[-_]?token|auth[-_]?token|token|secret|password|passwd|pwd))(\s+|=|:)"
            + _QUOTED_OR_WORD
        ),
        r"\1\2\3[REDACTED]",
    ),
    # Assignment / key-value secrets (preserves closing quote if value is unquoted inside a header string)
    (
        re.compile(
            r"(?i)(?<![A-Za-z0-9_])([a-z0-9_]{0,32}?(?:api[_-]?key|access[_-]?token|auth[_-]?token|authtoken|secret[_-]?access[_-]?key|token|secret|password|passwd|pwd))(\s*[=:]\s*)(?:\x22[^\x22]*\x22|\x27[^\x27]*\x27|[^\s\x22\x27]+)"
        ),
        r"\1\2[REDACTED]",
    ),
    # Explicit env-setting commands: setx API_KEY "abc def", export TOKEN xyz
    (
        re.compile(
            r"(?i)(\b(?:setx|export)\s+[a-z0-9_]{0,32}?(?:api[_-]?key|token|secret|password|passwd|pwd)\s+)"
            + _QUOTED_OR_WORD
        ),
        r"\1[REDACTED]",
    ),
    # AWS secret key space-separated
    (
        re.compile(r"(?i)(\baws_secret_access_key\s+)" + _QUOTED_OR_WORD),
        r"\1[REDACTED]",
    ),
    # Standalone known key/token prefixes
    (
        re.compile(r"\b(?:ghp|gho|github_pat|sk|xoxb|xoxp|npm)_[A-Za-z0-9_\-]{8,}\b"),
        "[REDACTED_TOKEN]",
    ),
    (
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "[REDACTED_AWS_KEY]",
    ),
]
MAX_AUDIT_SUMMARY_LEN = 240
MAX_REDACT_SCAN_LEN = 4096


def redact_secrets_in_text(text: str, max_scan_len: int = 128_000) -> str:
    """Scrub credentials, tokens, cookies, and API keys without 240-char audit truncation."""
    if not text:
        return ""
    head = text[:max_scan_len]
    # Process line-by-line so bounded-scan regexes stay fast and never backtrack across huge bodies
    lines = head.splitlines(keepends=True)
    out_lines: list[str] = []
    for line in lines:
        cleaned = line
        for pattern, repl in _SECRET_PATTERNS:
            cleaned = pattern.sub(repl, cleaned)
        out_lines.append(cleaned)
    return "".join(out_lines)


def redact_audit_summary(text: str) -> str:
    """Scrub credentials, auth flags, cookies, AWS keys, and quoted secret values before SQLite write."""
    cleaned = text.strip()
    oversized = len(cleaned) > MAX_REDACT_SCAN_LEN
    if oversized:
        cleaned = cleaned[:MAX_REDACT_SCAN_LEN]
    for pattern, repl in _SECRET_PATTERNS:
        cleaned = pattern.sub(repl, cleaned)
    if oversized or len(cleaned) > MAX_AUDIT_SUMMARY_LEN:
        cleaned = cleaned[: MAX_AUDIT_SUMMARY_LEN - 14] + "...[TRUNCATED]"
    return cleaned


def _validate_trusted_roots(raw_roots: list[str]) -> list[Path]:
    home = Path.home().resolve()
    validated: list[Path] = []
    for entry in raw_roots:
        if not isinstance(entry, str) or not entry.strip():
            raise ValueError(
                "Invalid trusted_workspace_roots entry: empty or whitespace-only path is forbidden."
            )
        p = Path(entry.strip()).expanduser().resolve()
        if len(p.parts) < 3:
            raise ValueError(
                f"Invalid trusted_workspace_roots entry '{entry}': "
                "path is too broad (requires at least 3 path components)."
            )
        if p == home or home.is_relative_to(p):
            raise ValueError(
                f"Invalid trusted_workspace_roots entry '{entry}': "
                "refusing to trust the user home directory or its ancestors."
            )
        if not p.exists() or not p.is_dir():
            raise ValueError(
                f"Invalid trusted_workspace_roots entry '{entry}': "
                "directory does not exist."
            )
        validated.append(p)
    return validated


def _read_line_with_timeout(prompt: str, timeout_sec: float) -> tuple[str | None, str]:
    if sys.stdin is None or getattr(sys.stdin, "closed", False):
        return None, "no_stdin"

    try:
        is_tty = bool(sys.stdin.isatty())
    except (OSError, ValueError, AttributeError):
        is_tty = False

    if sys.platform == "win32" and is_tty:
        import msvcrt

        if sys.stdout is not None and not getattr(sys.stdout, "closed", False):
            sys.stdout.write(prompt)
            sys.stdout.flush()
        deadline = time.monotonic() + timeout_sec
        chars: list[str] = []
        while time.monotonic() < deadline:
            if msvcrt.kbhit():
                ch = msvcrt.getwch()
                if ch in ("\r", "\n"):
                    if sys.stdout is not None and not getattr(sys.stdout, "closed", False):
                        sys.stdout.write("\n")
                        sys.stdout.flush()
                    return "".join(chars), "ok"
                if ch == "\x03":
                    return None, "eof"
                if ch == "\b":
                    if chars:
                        chars.pop()
                        if sys.stdout is not None and not getattr(sys.stdout, "closed", False):
                            sys.stdout.write("\b \b")
                            sys.stdout.flush()
                else:
                    chars.append(ch)
                    if sys.stdout is not None and not getattr(sys.stdout, "closed", False):
                        sys.stdout.write(ch)
                        sys.stdout.flush()
            else:
                time.sleep(0.02)
        if sys.stdout is not None and not getattr(sys.stdout, "closed", False):
            sys.stdout.write(" [timed out -> deny]\n")
            sys.stdout.flush()
        return None, "timeout"

    if sys.platform != "win32":
        import select

        try:
            fd = sys.stdin.fileno()
        except (OSError, ValueError, AttributeError):
            fd = None
        if fd is not None:
            if sys.stdout is not None and not getattr(sys.stdout, "closed", False):
                sys.stdout.write(prompt)
                sys.stdout.flush()
            ready, _, _ = select.select([fd], [], [], timeout_sec)
            if not ready:
                if sys.stdout is not None and not getattr(sys.stdout, "closed", False):
                    sys.stdout.write(" [timed out -> deny]\n")
                    sys.stdout.flush()
                return None, "timeout"
            line = sys.stdin.readline()
            return (line, "ok") if line != "" else (None, "eof")

    result_box: list[tuple[str | None, str]] = []

    def _reader() -> None:
        try:
            if sys.stdout is not None and not getattr(sys.stdout, "closed", False):
                sys.stdout.write(prompt)
                sys.stdout.flush()
            line = sys.stdin.readline()
            if line == "":
                result_box.append((None, "eof"))
            else:
                result_box.append((line, "ok"))
        except (EOFError, RuntimeError, OSError, ValueError):
            result_box.append((None, "no_stdin"))

    t = threading.Thread(target=_reader, name="confirm-stdin-reader", daemon=True)
    t.start()
    t.join(timeout=timeout_sec)
    if t.is_alive() or not result_box:
        return None, "timeout"
    return result_box[0]


def _default_confirm(req: ActionRequest, reason: str, timeout_sec: float = 30.0) -> ConfirmOutcome:
    prompt = f"[APPROVE?] {req.qualified_name} ({reason}) [y/N]: "
    try:
        answer, status = _read_line_with_timeout(prompt, timeout_sec=timeout_sec)
    except (EOFError, RuntimeError, OSError):
        return ConfirmOutcome(
            approved=False,
            decision=PolicyDecision.DENY_USER,
            reason="Denied: no interactive stdin available",
        )

    if status == "timeout":
        return ConfirmOutcome(
            approved=False,
            decision=PolicyDecision.DENY_TIMEOUT,
            reason=f"Denied: confirmation timed out after {timeout_sec:.0f}s",
        )
    if status == "no_stdin":
        return ConfirmOutcome(
            approved=False,
            decision=PolicyDecision.DENY_USER,
            reason="Denied: no interactive stdin available",
        )
    if status == "eof" or answer is None:
        return ConfirmOutcome(
            approved=False,
            decision=PolicyDecision.DENY_USER,
            reason="Denied: stdin closed/EOF",
        )
    if answer.strip().lower() in {"y", "yes"}:
        return ConfirmOutcome(
            approved=True,
            decision=PolicyDecision.ALLOW_USER,
            reason="Approved by user",
        )
    return ConfirmOutcome(
        approved=False,
        decision=PolicyDecision.DENY_USER,
        reason="Denied by user",
    )


class PolicyEngine:
    """Central authorization gate for every agent action (Spec v1.2)."""

    def __init__(
        self,
        policy: PolicyConfig,
        audit_store: AuditStore,
        privacy_guard: PrivacyGuard,
        confirm_callback: Callable[[ActionRequest, str], bool | ConfirmOutcome] | None = None,
        global_shadow_mode: bool = False,
        confirm_timeout_sec: float = 30.0,
    ) -> None:
        self._policy = policy
        self._audit = audit_store
        self._privacy = privacy_guard
        self._confirm_timeout_sec = max(0.05, float(confirm_timeout_sec))
        self._confirm = confirm_callback or (
            lambda req, reason: _default_confirm(req, reason, timeout_sec=self._confirm_timeout_sec)
        )
        self._global_shadow_mode = global_shadow_mode

        self._denylist_regexes = [re.compile(p) for p in policy.command_denylist_patterns]
        self._repo_allowlist_regexes = [
            re.compile(p) for p in policy.repo_scoped_allowlist_patterns
        ]
        self._trusted_roots = _validate_trusted_roots(policy.trusted_workspace_roots)

    def _is_within_trusted_root(self, working_dir: str | None) -> bool:
        if not working_dir or not working_dir.strip() or not self._trusted_roots:
            return False
        try:
            target = Path(working_dir).expanduser().resolve()
        except OSError:
            return False
        return any(target == root or target.is_relative_to(root) for root in self._trusted_roots)

    def _matches_denylist(self, command: str) -> str | None:
        for regex in self._denylist_regexes:
            if regex.search(command):
                return regex.pattern
        return None

    def _matches_repo_allowlist(self, command: str) -> bool:
        cmd = command.strip()
        if not cmd:
            return False
        # Reject ellipsis-truncated IDE commands (e.g. `pytest...` hiding `&& rm -rf /`)
        if "..." in cmd or "\u2026" in cmd:
            return False
        if SHELL_METACHAR_RE.search(cmd):
            return False
        if ARG_TRAVERSAL_RE.search(cmd) or ARG_ABS_PATH_RE.search(cmd):
            return False
        return any(regex.fullmatch(cmd) for regex in self._repo_allowlist_regexes)

    def _get_skill_config(self, req: ActionRequest) -> tuple[RiskTier, bool, bool]:
        cfg = self._policy.skills.get(req.qualified_name, {})
        raw_tier = str(cfg.get("risk_tier", RiskTier.ASK.value)).lower()
        try:
            risk_tier = RiskTier(raw_tier)
        except ValueError:
            risk_tier = RiskTier.ASK
        shadow = self._global_shadow_mode or bool(cfg.get("shadow_mode", False))
        cfg_perception = bool(cfg.get("requires_perception", False))
        return risk_tier, shadow, cfg_perception

    def _requires_privacy_check(self, req: ActionRequest, cfg_perception: bool) -> bool:
        return (
            req.requires_perception
            or cfg_perception
            or req.tier >= ExecutionTier.TIER_1_UIA_DOM
        )

    def evaluate(self, req: ActionRequest, shadow_override: bool = False) -> PolicyResult:
        t0 = time.perf_counter()
        risk_tier, cfg_shadow, cfg_perception = self._get_skill_config(req)
        shadow_mode = bool(cfg_shadow or shadow_override)
        llm_tainted = (
            req.origin == ActionOrigin.LLM_PLANNER and req.consumed_untrusted_data
        )

        # 1. Non-bypassable Privacy Blind-Spot check
        if self._requires_privacy_check(req, cfg_perception):
            blind = self._privacy.check()
            if blind.is_blocked:
                return self._finalize(
                    req,
                    PolicyResult(
                        allowed=False,
                        decision=PolicyDecision.DENY_PRIVACY_BLIND_SPOT,
                        reason=f"Blocked by privacy blind spot ({blind.matched_rule})",
                        risk_tier=RiskTier.DENY,
                        shadow_mode=shadow_mode,
                    ),
                    llm_tainted,
                    t0,
                )

        # 2. Explicit skill-level hard deny
        if risk_tier == RiskTier.DENY:
            return self._finalize(
                req,
                PolicyResult(
                    allowed=False,
                    decision=PolicyDecision.DENY_POLICY,
                    reason="Skill is configured as hard-deny",
                    risk_tier=RiskTier.DENY,
                    shadow_mode=shadow_mode,
                ),
                llm_tainted,
                t0,
            )

        # 3. Global destructive command denylist
        if req.command:
            denied_pattern = self._matches_denylist(req.command)
            if denied_pattern:
                return self._finalize(
                    req,
                    PolicyResult(
                        allowed=False,
                        decision=PolicyDecision.DENY_POLICY,
                        reason=f"Command matched destructive denylist: {denied_pattern}",
                        risk_tier=RiskTier.DENY,
                        shadow_mode=shadow_mode,
                    ),
                    llm_tainted,
                    t0,
                )

        # 4. External network policy (Phase 4B split):
        #    - Generic EXTERNAL_NETWORK remains hard-denied (v1.2 backward compat).
        #    - READ_ONLY_WEB is allowed ONLY for strictly allowlisted read-only hosts.
        #    - EXTERNAL_SEND (WhatsApp/mail outbound) can NEVER be downgraded below ASK.
        if req.effect == EffectType.EXTERNAL_NETWORK:
            return self._finalize(
                req,
                PolicyResult(
                    allowed=False,
                    decision=PolicyDecision.DENY_POLICY,
                    reason="External network egress is prohibited by local-only invariant",
                    risk_tier=RiskTier.DENY,
                    shadow_mode=shadow_mode,
                ),
                llm_tainted,
                t0,
            )

        if req.effect == EffectType.READ_ONLY_WEB:
            web_host = str(req.metadata.get("web_host") or "").strip().lower()
            allowed_hosts = frozenset(
                {
                    "www.youtube.com",
                    "youtube.com",
                    "youtu.be",
                    "imap.gmail.com",
                    "outlook.office365.com",
                    "imap.mail.yahoo.com",
                    "web.whatsapp.com",
                    "mail.google.com",
                }
            )
            if not web_host or web_host not in allowed_hosts:
                return self._finalize(
                    req,
                    PolicyResult(
                        allowed=False,
                        decision=PolicyDecision.DENY_POLICY,
                        reason=f"Blocked READ_ONLY_WEB request to non-allowlisted host: '{web_host}'",
                        risk_tier=RiskTier.DENY,
                        shadow_mode=shadow_mode,
                    ),
                    llm_tainted,
                    t0,
                )

        # 5. LLM-scoped taint firewall (blocks EXTERNAL_SEND, OS_STATE, UI_INPUT, FILE_WRITE, SHELL_EXEC)
        if llm_tainted and req.effect not in (
            EffectType.READ_ONLY_LOCAL,
            EffectType.READ_ONLY_WEB,
        ):
            return self._finalize(
                req,
                PolicyResult(
                    allowed=False,
                    decision=PolicyDecision.DENY_TAINTED,
                    reason=(
                        "Blocked by LLM taint firewall: untrusted data entered LLM "
                        f"planner for non-read-only effect ({req.effect.value})"
                    ),
                    risk_tier=RiskTier.DENY,
                    shadow_mode=shadow_mode,
                ),
                llm_tainted,
                t0,
            )

        # 5b. Hard floor: EXTERNAL_SEND can NEVER be downgraded to SAFE via YAML misconfig
        if req.effect == EffectType.EXTERNAL_SEND and risk_tier == RiskTier.SAFE:
            risk_tier = RiskTier.ASK

        # 6. Repo-scoped allowlist for deterministic shell command supervision
        if req.effect == EffectType.SHELL_EXEC:
            if not req.command or not req.command.strip():
                return self._finalize(
                    req,
                    PolicyResult(
                        allowed=False,
                        decision=PolicyDecision.DENY_POLICY,
                        reason="SHELL_EXEC request missing command string",
                        risk_tier=RiskTier.DENY,
                        shadow_mode=shadow_mode,
                    ),
                    llm_tainted,
                    t0,
                )
            in_trusted_repo = self._is_within_trusted_root(req.working_dir)
            if in_trusted_repo and self._matches_repo_allowlist(req.command):
                if shadow_mode:
                    return self._finalize(
                        req,
                        PolicyResult(
                            allowed=False,
                            decision=PolicyDecision.SHADOW_WOULD_ALLOW,
                            reason="Shadow mode: would auto-approve repo-scoped command",
                            risk_tier=RiskTier.SAFE,
                            shadow_mode=True,
                        ),
                        llm_tainted,
                        t0,
                    )
                return self._finalize(
                    req,
                    PolicyResult(
                        allowed=True,
                        decision=PolicyDecision.ALLOW,
                        reason="Auto-approved: repo-scoped allowlisted command in trusted workspace",
                        risk_tier=RiskTier.SAFE,
                        shadow_mode=False,
                    ),
                    llm_tainted,
                    t0,
                )
            risk_tier = RiskTier.ASK

        # 7. Standard SAFE tier
        if risk_tier == RiskTier.SAFE:
            if shadow_mode:
                return self._finalize(
                    req,
                    PolicyResult(
                        allowed=False,
                        decision=PolicyDecision.SHADOW_WOULD_ALLOW,
                        reason="Shadow mode: would auto-allow safe skill",
                        risk_tier=RiskTier.SAFE,
                        shadow_mode=True,
                    ),
                    llm_tainted,
                    t0,
                )
            return self._finalize(
                req,
                PolicyResult(
                    allowed=True,
                    decision=PolicyDecision.ALLOW,
                    reason="Allowed by safe risk tier",
                    risk_tier=RiskTier.SAFE,
                    shadow_mode=False,
                ),
                llm_tainted,
                t0,
            )

        # 8. ASK tier
        if shadow_mode:
            return self._finalize(
                req,
                PolicyResult(
                    allowed=False,
                    decision=PolicyDecision.SHADOW_WOULD_ASK,
                    reason="Shadow mode: would prompt user for confirmation",
                    risk_tier=RiskTier.ASK,
                    shadow_mode=True,
                ),
                llm_tainted,
                t0,
            )

        reason = req.target_summary or f"Requires user confirmation ({req.effect.value})"
        try:
            raw_outcome = self._confirm(req, reason)
        except (EOFError, RuntimeError, OSError):
            outcome = ConfirmOutcome(
                approved=False,
                decision=PolicyDecision.DENY_USER,
                reason="Denied: confirmation callback failed",
            )
        else:
            if isinstance(raw_outcome, ConfirmOutcome):
                outcome = raw_outcome
            else:
                approved = bool(raw_outcome)
                outcome = ConfirmOutcome(
                    approved=approved,
                    decision=PolicyDecision.ALLOW_USER if approved else PolicyDecision.DENY_USER,
                    reason="Approved by user" if approved else "Denied by user",
                )

        return self._finalize(
            req,
            PolicyResult(
                allowed=outcome.approved,
                decision=outcome.decision,
                reason=outcome.reason,
                risk_tier=RiskTier.ASK,
                shadow_mode=False,
            ),
            llm_tainted,
            t0,
        )

    def _finalize(
        self,
        req: ActionRequest,
        result: PolicyResult,
        llm_tainted: bool,
        t0: float,
    ) -> PolicyResult:
        latency_ms = int((time.perf_counter() - t0) * 1000)
        raw_summary = req.target_summary or (req.command or "")
        from core.pii_scrubber import scrub_for_index
        scrubbed_summary = scrub_for_index(redact_audit_summary(raw_summary), is_ocr=False)
        audit_summary = (
            "[REDACTED: sensitive government ID or payment card detected]"
            if scrubbed_summary.is_sensitive_doc else scrubbed_summary.indexed_body
        )
        self._audit.log(
            AuditRecord(
                timestamp=AuditRecord.now_iso(),
                origin=req.origin.value,
                skill=req.skill,
                action=req.action,
                tier_used=req.tier.value,
                effect=req.effect.value,
                risk_tier=result.risk_tier.value,
                decision=result.decision.value,
                reason=result.reason,
                target_summary=redact_audit_summary(audit_summary),
                llm_tainted=llm_tainted,
                latency_ms=latency_ms,
            )
        )
        return result
