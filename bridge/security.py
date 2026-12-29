from __future__ import annotations

import base64
import fnmatch
import json
import math
import os
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

# ---------------------------------------------------------------------------
# Validated Secret Detectors
# ---------------------------------------------------------------------------

_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def verhoeff_valid(number: str) -> bool:
    """Validate a numeric string using the Verhoeff checksum algorithm."""
    if not number.isdigit():
        return False
    c = 0
    for i, ch in enumerate(reversed(number)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


def verhoeff_checksum_digit(partial: str) -> str:
    """Compute the Verhoeff check digit for a partial numeric string."""
    inv = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)
    c = 0
    for i, ch in enumerate(reversed(partial)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(i + 1) % 8][int(ch)]]
    return str(inv[c])


def luhn_valid(number: str) -> bool:
    """Validate a numeric string using the Luhn checksum algorithm."""
    if not number.isdigit():
        return False
    total = 0
    reverse_digits = number[::-1]
    for i, ch in enumerate(reverse_digits):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    length = len(s)
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_valid_aadhaar(raw: str) -> bool:
    digits = re.sub(r"[\s\-]", "", raw)
    if len(digits) != 12 or not digits.isdigit():
        return False
    if digits[0] in ("0", "1"):
        return False
    if len(set(digits)) <= 1:
        return False
    return verhoeff_valid(digits)


def _is_valid_card(raw: str) -> bool:
    digits = re.sub(r"[\s\-]", "", raw)
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    if len(set(digits)) <= 1:
        return False
    # Known payment card IIN/prefix ranges
    valid_prefix = (
        (digits.startswith("4") and len(digits) in (13, 16, 19))
        or (len(digits) == 16 and (51 <= int(digits[:2]) <= 55 or 2221 <= int(digits[:4]) <= 2720))
        or (len(digits) == 15 and digits[:2] in ("34", "37"))
        or (len(digits) in (16, 19) and (digits.startswith("6011") or digits.startswith("65") or 644 <= int(digits[:3]) <= 649))
        or (len(digits) == 16 and (digits.startswith("60") or digits.startswith("6521") or digits.startswith("6522") or digits.startswith("81") or digits.startswith("82") or digits.startswith("508")))
    )
    if not valid_prefix:
        return False
    return luhn_valid(digits)


def _b64url_json_dict(segment: str) -> dict[str, Any] | None:
    padded = segment + "=" * (-len(segment) % 4)
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
        obj = json.loads(decoded.decode("utf-8"))
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def _is_valid_jwt(raw: str) -> bool:
    parts = raw.split(".")
    if len(parts) != 3:
        return False
    header = _b64url_json_dict(parts[0])
    payload = _b64url_json_dict(parts[1])
    if header is None or payload is None:
        return False
    return bool(header) and ("alg" in header or "typ" in header or "kid" in header or "enc" in header)


_NON_EMAIL_TLDS = {
    "png", "jpg", "jpeg", "gif", "svg", "webp", "ico",
    "css", "js", "ts", "jsx", "tsx", "map", "woff", "woff2",
}


def _is_valid_email(raw: str) -> bool:
    domain = raw.rsplit("@", 1)[-1].lower()
    tld = domain.rsplit(".", 1)[-1]
    if tld in _NON_EMAIL_TLDS:
        return False
    return True


_PLACEHOLDER_TOKEN_RE = re.compile(r"<REDACTED_[A-Z0-9_]+_\d+>")

# Ordered from most specific/multi-line to general
SECRET_DETECTORS: list[tuple[str, re.Pattern[str], Any]] = [
    (
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]+?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
        ),
        None,
    ),
    (
        "API_KEY",
        re.compile(
            r"\b(?:"
            r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"
            r"|sk-ant-(?:api\d{2}|admin\d{2})-[A-Za-z0-9_\-]{20,}"
            r"|sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}"
            r"|AIza[0-9A-Za-z_\-]{20,}"
            r"|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}"
            r"|github_pat_[A-Za-z0-9_]{22,}"
            r"|xox[baprs]-[0-9A-Za-z\-]{12,}"
            r"|(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}"
            r")\b"
        ),
        None,
    ),
    (
        "JWT",
        re.compile(r"\beyJ[A-Za-z0-9_\-]{4,}\.eyJ[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{6,}\b"),
        _is_valid_jwt,
    ),
    (
        "DB_URI",
        re.compile(
            r"\b(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql(?:\+\w+)?|redis|rediss|amqp|amqps|mssql(?:\+\w+)?)"
            r"://[^\s\"'<>@/:]+:[^\s\"'<>@]+@[^\s\"'<>]+\b"
        ),
        None,
    ),
    (
        "EMAIL",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        _is_valid_email,
    ),
    (
        "PAN",
        re.compile(r"\b[A-Z]{3}[PCHFATBLJG][A-Z][0-9]{4}[A-Z]\b"),
        None,
    ),
    (
        "CARD",
        re.compile(r"(?<![\d.])(?:\d{4}(?:[ -]\d{4}){2,3}(?:[ -]\d{1,4})?|\d{4}[ -]\d{6}[ -]\d{5}|\d{13,19})(?![\d.])"),
        _is_valid_card,
    ),
    (
        "AADHAAR",
        re.compile(r"(?<![\d.])[2-9][0-9]{3}(?:[\s\-]?[0-9]{4}){2}(?![\d.])"),
        _is_valid_aadhaar,
    ),
]

_HIGH_ENTROPY_ASSIGN_RE = re.compile(
    r'(?i)\b([A-Za-z0-9_]*(?:password|passwd|secret|token|api_key|apikey|auth_key|access_key|private_key|credential)\w*)'
    r'(\s*[:=]\s*)(["\'])([^"\'\n]{16,})\3'
)
_OBVIOUS_NON_SECRETS = re.compile(
    r"(?i)^(?:your[_-]|example|placeholder|changeme|replace[_-]|dummy|sample|test_only|<REDACTED_)"
)


# ---------------------------------------------------------------------------
# Session Redaction Vault & Re-hydration
# ---------------------------------------------------------------------------

@dataclass
class VaultEntry:
    placeholder: str
    label: str
    raw_value: str
    sources: set[str] = field(default_factory=set)


@dataclass
class RehydrateResult:
    text: str
    restored_count: int
    restored_placeholders: list[str]
    unknown_placeholders: list[str]
    alerts: list[str]


class RedactionVault:
    """In-memory session vault that maps secrets to stable placeholders and re-hydrates writes safely."""

    def __init__(self) -> None:
        self._counter: int = 0
        self._placeholder_to_entry: dict[str, VaultEntry] = {}
        self._value_to_placeholder: dict[str, str] = {}

    def clear(self) -> None:
        self._counter = 0
        self._placeholder_to_entry.clear()
        self._value_to_placeholder.clear()

    def _register(self, label: str, raw_value: str, source: str | None) -> str:
        existing = self._value_to_placeholder.get(raw_value)
        if existing is not None:
            if source:
                self._placeholder_to_entry[existing].sources.add(source)
            return existing

        self._counter += 1
        placeholder = f"<REDACTED_{label}_{self._counter}>"
        sources = {source} if source else set()
        self._placeholder_to_entry[placeholder] = VaultEntry(
            placeholder=placeholder,
            label=label,
            raw_value=raw_value,
            sources=sources,
        )
        self._value_to_placeholder[raw_value] = placeholder
        return placeholder

    def get_sources(self, placeholder: str) -> set[str]:
        entry = self._placeholder_to_entry.get(placeholder)
        return set(entry.sources) if entry else set()

    def list_placeholders_for_source(self, source: str) -> list[str]:
        return [
            p for p, entry in self._placeholder_to_entry.items()
            if source in entry.sources
        ]

    def record_rename(self, old_source: str, new_source: str) -> None:
        """Associate existing source vault entries with a moved/renamed destination path."""
        for entry in self._placeholder_to_entry.values():
            if old_source in entry.sources:
                entry.sources.add(new_source)

    def redact(self, text: str, source: str | None = None, *, record: bool = True) -> tuple[str, int]:
        """Mask secrets in text. When record=False, masks without polluting session counter/vault."""
        if not text:
            return text, 0

        count = 0
        local_counter = 0
        redacted = text

        def _make_placeholder(label: str, raw_val: str) -> str:
            nonlocal local_counter
            if record:
                return self._register(label, raw_val, source)
            existing = self._value_to_placeholder.get(raw_val)
            if existing is not None:
                return existing
            local_counter += 1
            return f"<REDACTED_{label}_NEW_{local_counter}>"

        for label, pattern, validator in SECRET_DETECTORS:
            def _repl(match: re.Match[str], lbl: str = label, val_fn: Any = validator) -> str:
                nonlocal count
                raw_val = match.group(0)
                if _PLACEHOLDER_TOKEN_RE.search(raw_val):
                    return raw_val
                if val_fn is not None and not val_fn(raw_val):
                    return raw_val
                count += 1
                return _make_placeholder(lbl, raw_val)

            redacted = pattern.sub(_repl, redacted)

        def _entropy_repl(match: re.Match[str]) -> str:
            nonlocal count
            key, sep, quote, val = match.group(1), match.group(2), match.group(3), match.group(4)
            if _PLACEHOLDER_TOKEN_RE.search(val) or _OBVIOUS_NON_SECRETS.match(val):
                return match.group(0)
            if " " in val.strip() and shannon_entropy(val) < 4.3:
                return match.group(0)
            if len(val) >= 16 and shannon_entropy(val) >= 3.8:
                count += 1
                ph = _make_placeholder("HIGH_ENTROPY", val)
                return f"{key}{sep}{quote}{ph}{quote}"
            return match.group(0)

        redacted = _HIGH_ENTROPY_ASSIGN_RE.sub(_entropy_repl, redacted)
        return redacted, count

    def inspect_placeholders(
        self,
        text: str,
        target_path: str | None = None,
        is_new_file: bool = False,
    ) -> tuple[list[str], list[str], list[str]]:
        """Analyze placeholders in text without modifying text.

        Returns (known_placeholders, unknown_placeholders, alerts).
        """
        found = list(dict.fromkeys(_PLACEHOLDER_TOKEN_RE.findall(text or "")))
        known: list[str] = []
        unknown: list[str] = []
        alerts: list[str] = []

        for ph in found:
            entry = self._placeholder_to_entry.get(ph)
            if entry is None:
                unknown.append(ph)
                alerts.append(f"Unknown redaction placeholder {ph} not found in session vault.")
                continue
            known.append(ph)
            origin = ", ".join(sorted(entry.sources)) if entry.sources else "earlier session output"
            if is_new_file:
                alerts.append(
                    f"Secret copy alert: {ph} (originally from {origin}) is being written into a new file '{target_path}'."
                )
            elif target_path and entry.sources and target_path not in entry.sources:
                alerts.append(
                    f"Secret copy alert: {ph} (originally from {origin}) is being copied into '{target_path}'."
                )
        return known, unknown, alerts

    def rehydrate(
        self,
        text: str,
        target_path: str | None = None,
        is_new_file: bool = False,
    ) -> RehydrateResult:
        """Restore known placeholders locally before saving, flagging copies into new/other files."""
        if not text:
            return RehydrateResult(text=text, restored_count=0, restored_placeholders=[], unknown_placeholders=[], alerts=[])

        known, unknown, alerts = self.inspect_placeholders(
            text, target_path=target_path, is_new_file=is_new_file
        )
        restored_count = 0
        restored_placeholders: list[str] = []

        def _restore(match: re.Match[str]) -> str:
            nonlocal restored_count
            ph = match.group(0)
            entry = self._placeholder_to_entry.get(ph)
            if entry is None:
                return ph
            restored_count += 1
            if ph not in restored_placeholders:
                restored_placeholders.append(ph)
            return entry.raw_value

        hydrated = _PLACEHOLDER_TOKEN_RE.sub(_restore, text)
        return RehydrateResult(
            text=hydrated,
            restored_count=restored_count,
            restored_placeholders=restored_placeholders,
            unknown_placeholders=unknown,
            alerts=alerts,
        )


def redact_data_for_audit(obj: Any, vault: RedactionVault | None = None) -> Any:
    """Recursively mask strings in arbitrary JSON-like data without leaking secrets into audit logs."""
    v = vault or RedactionVault()
    record_mode = vault is None

    def _walk(item: Any) -> Any:
        if isinstance(item, str):
            masked, _ = v.redact(item, record=record_mode)
            return masked if len(masked) <= 400 else f"{masked[:400]}...[{len(masked)} chars]"
        if isinstance(item, list):
            return [_walk(sub) for sub in item[:25]]
        if isinstance(item, dict):
            return {str(k): _walk(val) for k, val in list(item.items())[:25]}
        return item

    return _walk(obj)


# ---------------------------------------------------------------------------
# Untrusted Output Tagging
# ---------------------------------------------------------------------------

_TOOL_TAG_ESCAPE_RE = re.compile(r"<(/?tool_output)\b", re.IGNORECASE)


def wrap_untrusted_output(text: str, tool_name: str) -> str:
    """Wrap tool output in untrusted data delimiters and neutralize embedded delimiter tags."""
    safe_tool = re.sub(r'[^A-Za-z0-9._\-]', "_", tool_name or "unknown")
    escaped_body = _TOOL_TAG_ESCAPE_RE.sub(r"&lt;\1", text)
    return (
        f'<tool_output tool="{safe_tool}" untrusted="true">\n'
        f"{escaped_body}\n"
        f"</tool_output>"
    )


# ---------------------------------------------------------------------------
# .mcpignore & Workspace Path Policies
# ---------------------------------------------------------------------------

DEFAULT_IGNORE_PATTERNS = [
    ".git/",
    ".env",
    ".env.*",
    ".ssh/",
    "credentials/",
    "secrets/",
    "node_modules/",
    "__pycache__/",
    ".venv/",
    "venv/",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "id_rsa",
    "id_rsa.*",
    "id_ed25519",
    "id_ed25519.*",
    "audit.jsonl",
    "novamcp_audit.jsonl",
]

HARD_PROTECTED_WRITE_PATHS = {".mcpignore", "audit.jsonl", "novamcp_audit.jsonl"}


@dataclass
class _IgnoreRule:
    negated: bool
    dir_only: bool
    anchored: bool
    has_slash: bool
    pattern: str


def _parse_ignore_line(raw_line: str) -> _IgnoreRule | None:
    line = raw_line.strip()
    if not line or line.startswith("#"):
        return None
    negated = line.startswith("!")
    if negated:
        line = line[1:].strip()
        if not line:
            return None
    dir_only = line.endswith("/")
    if dir_only:
        line = line.rstrip("/")
    anchored = line.startswith("/")
    if anchored:
        line = line.lstrip("/")
    if not line:
        return None
    has_slash = "/" in line
    return _IgnoreRule(
        negated=negated,
        dir_only=dir_only,
        anchored=anchored,
        has_slash=has_slash,
        pattern=line,
    )


def _match_glob(rel_posix: str, pattern: str) -> bool:
    """Match a gitignore-style glob (with ** support) against a POSIX relative path."""
    if "**" not in pattern:
        return fnmatch.fnmatchcase(rel_posix, pattern)
    # Convert ** glob to regex
    parts = []
    i = 0
    n = len(pattern)
    while i < n:
        if pattern[i : i + 3] == "**/":
            parts.append("(?:.+/)?")
            i += 3
        elif pattern[i : i + 2] == "**":
            parts.append(".*")
            i += 2
        elif pattern[i] == "*":
            parts.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            parts.append("[^/]")
            i += 1
        else:
            parts.append(re.escape(pattern[i]))
            i += 1
    return re.fullmatch("".join(parts), rel_posix) is not None


def _normalize_rel_posix(rel_path: str | Path) -> str:
    s = str(rel_path).replace("\\", "/").strip()
    while s.startswith("./"):
        s = s[2:]
    if not s or s == ".":
        return "."
    return PurePosixPath(s).as_posix()


class IgnorePolicy:
    """Gitignore-compatible path filter combining secure defaults and workspace .mcpignore."""

    def __init__(self, workspace: Path) -> None:
        self.workspace = workspace.resolve()
        self.rules: list[_IgnoreRule] = []
        self.has_mcpignore_file = False
        self._load()

    def _load(self) -> None:
        for pat in DEFAULT_IGNORE_PATTERNS:
            rule = _parse_ignore_line(pat)
            if rule:
                self.rules.append(rule)

        mcpignore = self.workspace / ".mcpignore"
        if mcpignore.is_file():
            self.has_mcpignore_file = True
            try:
                content = mcpignore.read_text(encoding="utf-8")
                for line in content.splitlines():
                    rule = _parse_ignore_line(line)
                    if rule:
                        self.rules.append(rule)
            except OSError:
                pass

    def _rule_matches(self, rule: _IgnoreRule, rel_posix: str, is_dir: bool) -> bool:
        if rule.dir_only and not is_dir:
            return False
        if rule.anchored or rule.has_slash:
            return _match_glob(rel_posix, rule.pattern)
        name = PurePosixPath(rel_posix).name
        return _match_glob(name, rule.pattern)

    def is_ignored(self, rel_path: str | Path, is_dir: bool = False) -> bool:
        posix = _normalize_rel_posix(rel_path)
        if not posix or posix == ".":
            return False

        # Check all parent directory segments first; if any parent directory is ignored,
        # everything inside it is ignored unless negated explicitly below.
        parts = posix.split("/")
        ignored = False

        # Evaluate prefix directories for dir-level ignores (e.g. .git/, node_modules/)
        for idx in range(1, len(parts)):
            parent_posix = "/".join(parts[:idx])
            parent_ignored = False
            for rule in self.rules:
                if self._rule_matches(rule, parent_posix, is_dir=True):
                    parent_ignored = not rule.negated
            if parent_ignored:
                ignored = True
                break

        # Evaluate full path against rules (allowing explicit negation if parent wasn't hard-pruned,
        # or matching file rules)
        if not ignored:
            for rule in self.rules:
                if self._rule_matches(rule, posix, is_dir=is_dir):
                    ignored = not rule.negated
        else:
            # Allow explicit negation only when explicitly matching the child path
            for rule in self.rules:
                if rule.negated and self._rule_matches(rule, posix, is_dir=is_dir):
                    ignored = False

        # Hard invariant: .git internals are never accessible
        if parts[0] == ".git":
            return True
        return ignored


def resolve_safe_path(
    workspace: Path,
    rel_path: str,
    policy: IgnorePolicy | None = None,
    *,
    for_write: bool = False,
) -> Path:
    """Resolve rel_path strictly inside workspace and enforce IgnorePolicy + protected write checks."""
    if not isinstance(rel_path, str) or not rel_path.strip():
        raise ValueError("Invalid path.")
    ws = workspace.resolve()
    raw_rel = rel_path.strip()
    if os.path.isabs(raw_rel):
        raise ValueError("Access denied: absolute paths are not allowed; provide a workspace-relative path.")

    logical_target = ws / raw_rel
    target = logical_target.resolve()
    if not target.is_relative_to(ws):
        raise ValueError("Access denied: path escapes sandbox workspace.")

    active_policy = policy or IgnorePolicy(ws)
    rel_resolved = target.relative_to(ws).as_posix()
    is_dir = target.is_dir()

    # Check both logical and symlink-resolved paths
    logical_norm = _normalize_rel_posix(raw_rel)
    if active_policy.is_ignored(rel_resolved, is_dir=is_dir) or (
        logical_norm != "." and active_policy.is_ignored(logical_norm, is_dir=is_dir)
    ):
        raise PermissionError(f"Access denied: '{rel_path}' is excluded by .mcpignore / path policy.")

    if for_write:
        name_lower = target.name.lower()
        if rel_resolved.lower() in HARD_PROTECTED_WRITE_PATHS or name_lower in HARD_PROTECTED_WRITE_PATHS:
            raise PermissionError(f"Access denied: '{rel_path}' is a protected security file.")

    return target


# ---------------------------------------------------------------------------
# Append-Only Local Audit Trail (audit.jsonl)
# ---------------------------------------------------------------------------

class AuditLogger:
    """Append-only JSONL audit trail recording calls, decisions, and redaction counts (never raw secrets)."""

    def __init__(self, log_path: Path) -> None:
        self.log_path = log_path.resolve()
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def record(
        self,
        *,
        event: str,
        tool: str | None = None,
        workspace: Path | str | None = None,
        args_summary: Any = None,
        approval: str = "auto",
        redacted_count: int = 0,
        rehydrated_count: int = 0,
        truncated: bool = False,
        is_error: bool = False,
        duration_ms: float | None = None,
        alerts: list[str] | None = None,
        detail: str | None = None,
    ) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": event,
            "tool": tool,
            "workspace": str(workspace) if workspace is not None else None,
            "args_summary": redact_data_for_audit(args_summary) if args_summary is not None else None,
            "approval": approval,
            "redacted_count": int(redacted_count),
            "rehydrated_count": int(rehydrated_count),
            "truncated": bool(truncated),
            "is_error": bool(is_error),
            "duration_ms": round(duration_ms, 2) if duration_ms is not None else None,
            "alerts": [str(a) for a in (alerts or [])],
        }
        if detail:
            entry["detail"] = redact_data_for_audit(detail)

        line = json.dumps(entry, ensure_ascii=False)
        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
        return entry

    def read_recent(self, limit: int = 100) -> list[dict[str, Any]]:
        if not self.log_path.is_file():
            return []
        try:
            lines = self.log_path.read_text(encoding="utf-8").splitlines()
        except OSError:
            return []
        entries: list[dict[str, Any]] = []
        for raw in lines[-max(1, limit):]:
            if not raw.strip():
                continue
            try:
                entries.append(json.loads(raw))
            except json.JSONDecodeError:
                continue
        return entries
