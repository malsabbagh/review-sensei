"""Local, offline, fail-closed sanitization for model-bound payloads.

All detection and task-scoped pseudonymization execute locally using only the
Python standard library. Placeholder-to-original mappings stay strictly in
memory inside ``SanitizationSession`` and are never serialized into model
payloads, logs, ``RunOutcome``, decision receipts, or exported stage receipts.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from threading import Lock
from typing import TYPE_CHECKING, Any, Literal, Protocol, runtime_checkable

from .errors import ProviderError

if TYPE_CHECKING:
    from .models import ProviderRequest
    from .review_decision_contract import ReviewDecisionRequest

SANITIZER_VERSION = "local-pseudonymizer-v1"
DEFAULT_SANITIZER_POLICY = "sanitize-and-continue-v1"
STAGE_RECEIPT_SCHEMA = "sensei.review.stage-receipt/1.0"
SANITIZATION_SURFACES = frozenset(
    {
        "primary_review",
        "decision",
        "evidence_followup",
        "reassessment",
        "conversation",
        "autofix",
    }
)
SANITIZATION_OUTCOMES = frozenset({"clean", "sanitized", "field_replaced"})

LIMITATIONS_NOTICE = (
    "Heuristic local pattern-based detection has known limitations: novel "
    "secret formats, encoded/obfuscated or fragmented payloads, and free-form "
    "personal identifiers may produce false negatives, and structured text "
    "resembling sensitive patterns may produce false positives. Original "
    "values remain strictly local in memory."
)

SanitizationOutcome = Literal["clean", "sanitized", "field_replaced"]

_CATEGORY_PREFIX: dict[str, str] = {
    "private_key": "KEY",
    "secret": "SECRET",
    "api_token": "TOKEN",
    "cloud_key": "TOKEN",
    "bearer_token": "TOKEN",
    "jwt": "TOKEN",
    "credential_url": "CRED",
    "email": "EMAIL",
    "phone": "PHONE",
    "ssn": "SSN",
    "payment_card": "CARD",
    "sensitive_field": "FIELD",
    "sensitive_section": "SECTION",
}

_PLACEHOLDER_RE = re.compile(
    r"<RS_(?:KEY|SECRET|TOKEN|CRED|EMAIL|PHONE|SSN|CARD|FIELD|SECTION)_\d{3,}>"
)

_SENSITIVE_FIELD_NAMES = frozenset(
    {
        "password",
        "passwd",
        "passphrase",
        "secret",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "private_key",
        "client_secret",
        "auth_token",
        "authorization",
        "ssn",
        "credit_card",
        "card_number",
        "raw_credential",
        "secret_blob",
        "connection_string",
        "dsn",
        "database_url",
        "bearer_token",
        "session_token",
        "signing_key",
        "encryption_key",
    }
)

_SENSITIVE_FIELD_SUFFIXES = (
    "_password",
    "_passwd",
    "_passphrase",
    "_secret",
    "_api_key",
    "_apikey",
    "_access_token",
    "_refresh_token",
    "_private_key",
    "_client_secret",
    "_auth_token",
    "_raw_credential",
    "_secret_blob",
    "_connection_string",
    "_dsn",
    "_database_url",
    "_bearer_token",
    "_session_token",
    "_signing_key",
    "_encryption_key",
)

# Immutable local identity fields preserved verbatim in autofix envelopes.
_AUTOFIX_IDENTITY_FIELDS = frozenset(
    {
        "schema",
        "repository",
        "repository_id",
        "pull_request",
        "head_repository_id",
        "head_ref",
        "base_sha",
        "merge_base_sha",
        "head_sha",
        "tree_sha",
        "review_id",
        "result_sha256",
        "finding_id",
        "evidence_sha256",
        "diff_sha256",
        "actor_id",
        "source_kind",
        "source_id",
        "source_sha256",
        "policy_sha256",
        "policy_commit_sha",
        "policy_file_sha256",
        "review_policy_sha256",
        "review_configuration_sha256",
        "oracle_sha256",
        "configuration_sha256",
        "operation_key",
        "provider",
        "model",
        "effects",
        "expires_at",
    }
)

_PEM_BEGIN_RE = re.compile(
    r"^(?P<prefix>[+\- ]?)(?P<lead>[ \t]*)-----BEGIN (?P<label>[A-Z0-9 ]*PRIVATE KEY)-----[ \t]*\r?$"
)
_PEM_END_RE = re.compile(r"^[+\- ]?[ \t]*-----END [A-Z0-9 ]*PRIVATE KEY-----[ \t]*\r?$")
_PEM_INLINE_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[^\r\n])*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_PEM_BODY_LINE_RE = re.compile(r"^[+\- ]?[ \t]*[A-Za-z0-9+/=]{16,}[ \t]*\r?$")

_CREDENTIAL_URL_RE = re.compile(
    r"(?<![A-Za-z0-9+.\-])"
    r"(?P<scheme>[a-zA-Z][a-zA-Z0-9+.\-]{0,30}://)"
    r"(?P<creds>[^/\s:@?#]{1,256}:[^/\s@?#]{1,2048})@"
    r"(?P<rest>[^\s\"'<>]+)"
)
_AUTH_HEADER_RE = re.compile(
    r"(?i)(?P<prefix>\bAuthorization\s*[:=]\s*(?:Bearer|Basic)\s+)(?P<token>[A-Za-z0-9._\-~+/=]{8,})"
)
_BEARER_TOKEN_RE = re.compile(
    r"(?i)(?P<prefix>\bBearer\s+)(?P<token>[A-Za-z0-9._\-~+/=]{12,})"
)
_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_\-])(eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,})(?![A-Za-z0-9_\-])"
)
_GITHUB_TOKEN_RE = re.compile(
    r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b"
)
_SK_TOKEN_RE = re.compile(r"\b(sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_\-]{16,})\b")
_AWS_KEY_RE = re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b")
_SLACK_TOKEN_RE = re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b")
_GOOGLE_API_KEY_RE = re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b")
_GITLAB_TOKEN_RE = re.compile(r"\b(glpat-[A-Za-z0-9_\-]{20,})\b")
_NPM_TOKEN_RE = re.compile(r"\b(npm_[A-Za-z0-9]{20,})\b")

_KV_SENSITIVE_RE = re.compile(
    r"(?i)(?P<head>\b(?:[A-Z0-9_]+_)?(?:PRIVATE_KEY|API_KEY|API_SECRET|CLIENT_SECRET|"
    r"ACCESS_TOKEN|REFRESH_TOKEN|AUTH_TOKEN|SECRET_KEY|DB_PASSWORD|PASSWORD|PASSWD|"
    r"PASS_PHRASE|PASSPHRASE|DATABASE_URL|CONNECTION_STRING|DSN|RAW_CREDENTIAL|"
    r"SECRET_BLOB|SECRET)\b['\"]?[ \t]*[=:][ \t]*)"
    r"(?P<quote>['\"]?)(?P<val>[^'\"\r\n,;}{]+)(?P=quote)"
)

_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+\-/])"
    r"([A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,253}\.[A-Za-z]{2,24})"
    r"(?![A-Za-z0-9_\-])"
)
_SSN_RE = re.compile(r"(?<![0-9A-Fa-f\-])(\d{3}-\d{2}-\d{4})(?![0-9A-Fa-f\-])")
_CARD_CANDIDATE_RE = re.compile(
    r"(?<![0-9A-Za-z\-])((?:\d[ \-]?){12,18}\d)(?![0-9A-Za-z\-])"
)
_PHONE_INTL_RE = re.compile(
    r"(?<![0-9A-Za-z+])(\+\d{1,3}[\-. ]\(?[0-9]{2,4}\)?[\-. ][0-9]{3,4}[\-. ][0-9]{3,4})(?![0-9A-Za-z])"
)
_PHONE_PAREN_RE = re.compile(
    r"(?<![0-9A-Za-z])(\(\d{3}\)[ \t]*\d{3}[\-. ]\d{4})(?![0-9A-Za-z])"
)
_PHONE_US_RE = re.compile(r"(?<![0-9A-Za-z\-])(\d{3}-\d{3}-\d{4})(?![0-9A-Za-z\-])")

_HEX_DIGEST_RE = re.compile(r"^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_SAFE_KV_LITERALS = frozenset(
    {
        "none",
        "null",
        "true",
        "false",
        "str",
        "int",
        "float",
        "bool",
        "bytes",
        "any",
        "object",
        "dict",
        "list",
        "tuple",
        "set",
        "string",
        "number",
        "boolean",
        "redacted",
        "placeholder",
        "changeme",
    }
)


class SanitizationUnavailableError(ProviderError):
    """Fail-closed exception when local sanitization cannot complete."""

    error_category = "sanitization"


@dataclass(frozen=True)
class SanitizedTextResult:
    """Result returned by a ``LocalTextSanitizer``."""

    text: str
    categories: tuple[str, ...] = ()
    replacement_count: int = 0
    field_replacement_count: int = 0
    outcome: SanitizationOutcome = "clean"


@dataclass(frozen=True)
class SanitizationProvenance:
    """Non-sensitive provenance describing one local sanitization pass."""

    sanitizer_version: str
    policy_id: str
    surface: str
    outcome: SanitizationOutcome
    categories_detected: tuple[str, ...]
    replacement_count: int
    field_replacement_count: int
    original_context_sha256: str
    sanitized_context_sha256: str
    limitations_notice: str = LIMITATIONS_NOTICE

    def to_dict(self) -> dict[str, object]:
        return {
            "sanitizer_version": self.sanitizer_version,
            "policy_id": self.policy_id,
            "surface": self.surface,
            "outcome": self.outcome,
            "categories_detected": list(self.categories_detected),
            "replacement_count": self.replacement_count,
            "field_replacement_count": self.field_replacement_count,
            "original_context_sha256": self.original_context_sha256,
            "sanitized_context_sha256": self.sanitized_context_sha256,
            "limitations_notice": self.limitations_notice,
        }


@runtime_checkable
class LocalTextSanitizer(Protocol):
    """Local text sanitizer protocol (supports Daybreak composition)."""

    version: str
    policy_id: str

    def sanitize(
        self, text: str, *, session: SanitizationSession, surface: str
    ) -> SanitizedTextResult: ...


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="surrogatepass")).hexdigest()


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def _merge_outcome(
    left: SanitizationOutcome, right: SanitizationOutcome
) -> SanitizationOutcome:
    order: dict[SanitizationOutcome, int] = {
        "clean": 0,
        "sanitized": 1,
        "field_replaced": 2,
    }
    return left if order[left] >= order[right] else right


def _validate_surface(surface: str) -> str:
    if surface not in SANITIZATION_SURFACES:
        raise SanitizationUnavailableError(
            f"unsupported sanitization surface: {surface!r}"
        )
    return surface


def _is_placeholder(value: str) -> bool:
    return bool(_PLACEHOLDER_RE.fullmatch(value.strip()))


def _is_sensitive_key(key: str) -> bool:
    normalized = re.sub(r"[^a-z0-9]+", "_", key.strip().lower()).strip("_")
    if not normalized:
        return False
    if normalized in _SENSITIVE_FIELD_NAMES:
        return True
    return normalized.endswith(_SENSITIVE_FIELD_SUFFIXES)


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or not 13 <= len(digits) <= 19:
        return False
    if len(set(digits)) <= 1:
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        num = ord(ch) - 48
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def _skip_kv_value(raw_value: str, *, quoted: bool, head: str) -> bool:
    value = raw_value.strip()
    if not value:
        return True
    if _PLACEHOLDER_RE.fullmatch(value):
        return True
    if value.startswith(("$", "${", "<")) and value.endswith(("}", ">")):
        return True
    if value.startswith("$") and re.fullmatch(r"\$[A-Za-z_][A-Za-z0-9_]*", value):
        return True
    if set(value) <= {"*", "x", "X", "."}:
        return True
    lower = value.lower()
    if lower in _SAFE_KV_LITERALS:
        return True
    if _HEX_DIGEST_RE.fullmatch(value) or _UUID_RE.fullmatch(value):
        return True
    if quoted:
        return len(value) < 4
    # Avoid replacing Python code references/types such as `password = cfg.password`
    # or `api_key: Optional[str]` when the value is unquoted.
    if "[" in value or "(" in value or ")" in value or "|" in value:
        return True
    if "==" in head:
        return True
    # Uppercase env-style `KEY=VALUE` assignments without spaces around `=`.
    if re.search(r"[A-Z0-9_]+=$", head):
        return False
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+", value):
        return True
    if re.fullmatch(r"[a-z_][a-z0-9_]*", value) and len(value) < 8:
        return True
    if len(value) < 4:
        return True
    # Unquoted bare identifier in Python code (no digits or secret punctuation).
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", value) and ":" in head:
        return True
    return False


def _replace_pem_blocks(
    text: str, session: SanitizationSession
) -> tuple[str, int, set[str]]:
    categories: set[str] = set()
    replacements = 0

    def _inline_sub(match: re.Match[str]) -> str:
        nonlocal replacements
        block = match.group(0)
        if "\n" in block:
            return block
        replacements += 1
        categories.add("private_key")
        return session.placeholder_for("private_key", block)

    if "-----BEGIN " not in text:
        return text, replacements, categories

    if "-----END " in text:
        text = _PEM_INLINE_RE.sub(_inline_sub, text)

    lines = text.splitlines(keepends=True)
    out: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        m = _PEM_BEGIN_RE.match(line.rstrip("\r\n"))
        if m is None:
            out.append(line)
            i += 1
            continue
        # Collect through END line (allowing PEM metadata headers like Proc-Type/DEK-Info)
        # or consecutive body lines if truncated.
        j = i + 1
        found_end = False
        end_idx = None
        for probe in range(i + 1, min(len(lines), i + 201)):
            probe_line = lines[probe].rstrip("\r\n")
            if _PEM_END_RE.match(probe_line):
                end_idx = probe + 1
                break
        if end_idx is not None:
            found_end = True
            j = end_idx
        else:
            while j < len(lines):
                body_line = lines[j].rstrip("\r\n")
                if _PEM_BODY_LINE_RE.match(body_line) or re.match(
                    r"^[+\- ]?[ \t]*$", body_line
                ):
                    j += 1
                    continue
                break
        block_lines = lines[i:j]
        canonical_body = "\n".join(
            re.sub(r"^[+\- ]", "", bl.rstrip("\r\n")) for bl in block_lines
        )
        token = session.placeholder_for("private_key", canonical_body)
        categories.add("private_key")
        if not found_end:
            categories.add("sensitive_section")
        replacements += 1
        for bl in block_lines:
            ending = ""
            if bl.endswith("\r\n"):
                ending = "\r\n"
            elif bl.endswith("\n"):
                ending = "\n"
            stripped = bl.rstrip("\r\n")
            prefix = stripped[0] if stripped[:1] in ("+", "-", " ") else ""
            out.append(f"{prefix}{token}{ending}")
        i = j
    return "".join(out), replacements, categories


def _apply_pattern_pass(
    text: str, session: SanitizationSession
) -> tuple[str, int, int, set[str]]:
    categories: set[str] = set()
    replacements = 0
    field_replacements = 0

    def _sub_match(category: str, value: str, *, is_field: bool = False) -> str:
        nonlocal replacements, field_replacements
        if _is_placeholder(value):
            return value
        categories.add(category)
        if is_field:
            field_replacements += 1
        else:
            replacements += 1
        return session.placeholder_for(category, value)

    # 1. Multi-line / inline PEM private key blocks.
    text, pem_count, pem_cats = _replace_pem_blocks(text, session)
    replacements += pem_count
    categories.update(pem_cats)

    # 2. Credential URLs (preserve scheme and host; redact user:pass).
    if "://" in text and "@" in text:

        def _cred_url(match: re.Match[str]) -> str:
            creds = match.group("creds")
            if _PLACEHOLDER_RE.search(creds):
                return match.group(0)
            token = _sub_match("credential_url", creds)
            return f"{match.group('scheme')}{token}@{match.group('rest')}"

        text = _CREDENTIAL_URL_RE.sub(_cred_url, text)

    # 3. Authorization headers and Bearer tokens.
    def _auth_header(match: re.Match[str]) -> str:
        token = match.group("token")
        if len(token) < 8 or _is_placeholder(token):
            return match.group(0)
        return f"{match.group('prefix')}{_sub_match('bearer_token', token)}"

    text = _AUTH_HEADER_RE.sub(_auth_header, text)

    def _bearer(match: re.Match[str]) -> str:
        token = match.group("token")
        if _is_placeholder(token) or token.lower() in _SAFE_KV_LITERALS:
            return match.group(0)
        return f"{match.group('prefix')}{_sub_match('bearer_token', token)}"

    text = _BEARER_TOKEN_RE.sub(_bearer, text)

    # 4. Known token formats (before KV pass so token category is precise).
    def _make_token_sub(cat: str) -> Any:
        def _replace(match: re.Match[str]) -> str:
            return _sub_match(cat, match.group(1))

        return _replace

    for pattern, category in (
        (_JWT_RE, "jwt"),
        (_GITHUB_TOKEN_RE, "api_token"),
        (_SK_TOKEN_RE, "api_token"),
        (_AWS_KEY_RE, "cloud_key"),
        (_SLACK_TOKEN_RE, "api_token"),
        (_GOOGLE_API_KEY_RE, "cloud_key"),
        (_GITLAB_TOKEN_RE, "api_token"),
        (_NPM_TOKEN_RE, "api_token"),
    ):
        text = pattern.sub(_make_token_sub(category), text)

    # 5. Unstructured key-value sensitive assignments / header lines.
    def _kv(match: re.Match[str]) -> str:
        head = match.group("head")
        quote = match.group("quote")
        val = match.group("val")
        if _skip_kv_value(val, quoted=bool(quote), head=head):
            return match.group(0)
        token = _sub_match("sensitive_field", val, is_field=True)
        return f"{head}{quote}{token}{quote}"

    text = _KV_SENSITIVE_RE.sub(_kv, text)

    # 6. Personal data: email (skip SCP git URLs), SSN, Luhn payment card, phone.
    if "@" in text:

        def _email(match: re.Match[str]) -> str:
            addr = match.group(1)
            end = match.end(1)
            local = addr.split("@", 1)[0].lower()
            if local == "git" and end < len(text) and text[end] == ":":
                return addr
            return _sub_match("email", addr)

        text = _EMAIL_RE.sub(_email, text)
    text = _SSN_RE.sub(lambda m: _sub_match("ssn", m.group(1)), text)

    def _card(match: re.Match[str]) -> str:
        raw = match.group(1)
        digits = re.sub(r"[ \-]", "", raw)
        if not _luhn_valid(digits):
            return raw
        return _sub_match("payment_card", digits)

    text = _CARD_CANDIDATE_RE.sub(_card, text)
    text = _PHONE_INTL_RE.sub(lambda m: _sub_match("phone", m.group(1)), text)
    text = _PHONE_PAREN_RE.sub(lambda m: _sub_match("phone", m.group(1)), text)
    text = _PHONE_US_RE.sub(lambda m: _sub_match("phone", m.group(1)), text)

    return text, replacements, field_replacements, categories


class _BuiltInLocalSanitizer:
    """Default pure-stdlib heuristic sanitizer."""

    version = SANITIZER_VERSION
    policy_id = DEFAULT_SANITIZER_POLICY

    def sanitize(
        self, text: str, *, session: SanitizationSession, surface: str
    ) -> SanitizedTextResult:
        _validate_surface(surface)
        if not isinstance(text, str):
            raise SanitizationUnavailableError("sanitization input must be a string")
        if not text:
            return SanitizedTextResult(text=text)
        sanitized, replacements, field_replacements, categories = _apply_pattern_pass(
            text, session
        )
        if field_replacements > 0:
            outcome: SanitizationOutcome = "field_replaced"
        elif replacements > 0:
            outcome = "sanitized"
        else:
            outcome = "clean"
        return SanitizedTextResult(
            text=sanitized,
            categories=tuple(sorted(categories)),
            replacement_count=replacements,
            field_replacement_count=field_replacements,
            outcome=outcome,
        )


_BUILTIN_SANITIZER = _BuiltInLocalSanitizer()


@dataclass
class SanitizationSession:
    """Task-scoped, lock-protected, strictly in-memory pseudonymization session."""

    task_id: str | None = None
    sanitizers: tuple[LocalTextSanitizer, ...] = field(
        default_factory=lambda: (_BUILTIN_SANITIZER,)
    )
    _lock: Lock = field(default_factory=Lock, repr=False)
    _value_to_placeholder: dict[tuple[str, str], str] = field(
        default_factory=dict, repr=False
    )
    _counters: dict[str, int] = field(default_factory=dict, repr=False)
    provenance_records: list[SanitizationProvenance] = field(default_factory=list)

    def placeholder_for(self, category: str, value: str) -> str:
        prefix = _CATEGORY_PREFIX.get(category, "SECRET")
        key = (prefix, value)
        with self._lock:
            existing = self._value_to_placeholder.get(key)
            if existing is not None:
                return existing
            count = self._counters.get(prefix, 0) + 1
            self._counters[prefix] = count
            placeholder = f"<RS_{prefix}_{count:03d}>"
            self._value_to_placeholder[key] = placeholder
            return placeholder

    def record(self, provenance: SanitizationProvenance) -> None:
        with self._lock:
            self.provenance_records.append(provenance)

    def snapshot_provenance(self) -> tuple[dict[str, object], ...]:
        with self._lock:
            return tuple(item.to_dict() for item in self.provenance_records)


_CURRENT_SESSION: ContextVar[SanitizationSession | None] = ContextVar(
    "rs_sanitization_session", default=None
)
_CURRENT_SURFACE: ContextVar[str | None] = ContextVar(
    "rs_sanitization_surface", default=None
)


def current_sanitization_session() -> SanitizationSession | None:
    return _CURRENT_SESSION.get()


def current_sanitization_surface() -> str | None:
    return _CURRENT_SURFACE.get()


@contextmanager
def sanitization_surface(surface: str) -> Iterator[None]:
    """Tag the active sanitization surface for nested calls."""
    token = _CURRENT_SURFACE.set(_validate_surface(surface))
    try:
        yield
    finally:
        _CURRENT_SURFACE.reset(token)


def _compose_sanitizers(
    outer: tuple[LocalTextSanitizer, ...],
    sanitizer: LocalTextSanitizer | None,
    extra_sanitizers: tuple[LocalTextSanitizer, ...],
) -> tuple[LocalTextSanitizer, ...]:
    ordered: list[LocalTextSanitizer] = []
    seen: set[int] = set()
    candidates: list[LocalTextSanitizer] = list(outer)
    if sanitizer is not None:
        candidates.append(sanitizer)
    candidates.extend(extra_sanitizers)
    candidates.append(_BUILTIN_SANITIZER)
    for item in candidates:
        if id(item) not in seen:
            seen.add(id(item))
            ordered.append(item)
    return tuple(ordered)


@contextmanager
def sanitization_scope(
    *,
    task_id: str | None = None,
    surface: str | None = None,
    sanitizer: LocalTextSanitizer | None = None,
    extra_sanitizers: tuple[LocalTextSanitizer, ...] = (),
) -> Iterator[SanitizationSession]:
    """Open or reuse a task-scoped local sanitization session.

    Composes any outer scope sanitizer (for example, a Daybreak-provided
    ``LocalTextSanitizer``) with inner and built-in sanitizers so no active
    restriction is ever bypassed.
    """
    if surface is not None:
        _validate_surface(surface)
    outer = _CURRENT_SESSION.get()
    if (
        outer is not None
        and (task_id is None or task_id == outer.task_id)
        and sanitizer is None
        and not extra_sanitizers
    ):
        session = outer
        sess_token = None
    else:
        composed = _compose_sanitizers(
            outer.sanitizers if outer is not None else (),
            sanitizer,
            tuple(extra_sanitizers),
        )
        session = SanitizationSession(
            task_id=task_id
            if task_id is not None
            else (outer.task_id if outer else None),
            sanitizers=composed,
        )
        sess_token = _CURRENT_SESSION.set(session)
    surf_token = _CURRENT_SURFACE.set(surface) if surface is not None else None
    try:
        yield session
    finally:
        if surf_token is not None:
            _CURRENT_SURFACE.reset(surf_token)
        if sess_token is not None:
            _CURRENT_SESSION.reset(sess_token)


def _resolve_session(
    session: SanitizationSession | None,
) -> tuple[SanitizationSession, bool]:
    if session is not None:
        return session, True
    active = _CURRENT_SESSION.get()
    if active is not None:
        return active, True
    return SanitizationSession(), False


def _resolve_surface(surface: str, *, allow_override: bool = True) -> str:
    if allow_override:
        active = _CURRENT_SURFACE.get()
        if active is not None:
            return _validate_surface(active)
    return _validate_surface(surface)


def _run_pipeline(
    text: str, *, session: SanitizationSession, surface: str
) -> SanitizedTextResult:
    current = text
    categories: set[str] = set()
    replacements = 0
    field_replacements = 0
    outcome: SanitizationOutcome = "clean"
    try:
        for sanitizer in session.sanitizers:
            result = sanitizer.sanitize(current, session=session, surface=surface)
            if not isinstance(result, SanitizedTextResult) or not isinstance(
                result.text, str
            ):
                raise SanitizationUnavailableError("sanitizer returned invalid result")
            current = result.text
            categories.update(result.categories)
            replacements += result.replacement_count
            field_replacements += result.field_replacement_count
            outcome = _merge_outcome(outcome, result.outcome)
    except SanitizationUnavailableError:
        raise
    except Exception as exc:
        raise SanitizationUnavailableError("local sanitization failed closed") from exc
    return SanitizedTextResult(
        text=current,
        categories=tuple(sorted(categories)),
        replacement_count=replacements,
        field_replacement_count=field_replacements,
        outcome=outcome,
    )


def _pipeline_version(session: SanitizationSession) -> str:
    versions = [getattr(s, "version", SANITIZER_VERSION) for s in session.sanitizers]
    return "+".join(dict.fromkeys(str(v) for v in versions))


def _pipeline_policy(session: SanitizationSession) -> str:
    policies = [
        getattr(s, "policy_id", DEFAULT_SANITIZER_POLICY) for s in session.sanitizers
    ]
    return "+".join(dict.fromkeys(str(p) for p in policies))


def sanitize_text(
    text: str,
    *,
    surface: str,
    session: SanitizationSession | None = None,
) -> tuple[str, SanitizationProvenance]:
    """Sanitize free text locally and record non-sensitive provenance."""
    resolved_surface = _validate_surface(surface)
    if not isinstance(text, str):
        raise SanitizationUnavailableError("sanitization input must be a string")
    active, record_it = _resolve_session(session)
    original_sha = _sha256_text(text)
    result = _run_pipeline(text, session=active, surface=resolved_surface)
    provenance = SanitizationProvenance(
        sanitizer_version=_pipeline_version(active),
        policy_id=_pipeline_policy(active),
        surface=resolved_surface,
        outcome=result.outcome,
        categories_detected=result.categories,
        replacement_count=result.replacement_count,
        field_replacement_count=result.field_replacement_count,
        original_context_sha256=original_sha,
        sanitized_context_sha256=_sha256_text(result.text),
    )
    if record_it:
        active.record(provenance)
    return result.text, provenance


def _walk_structured(
    value: Any,
    *,
    session: SanitizationSession,
    surface: str,
    categories: set[str],
    counters: list[int],
    preserve_keys: frozenset[str] = frozenset(),
    parent_key: str | None = None,
) -> Any:
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if key_str in preserve_keys:
                out[key_str] = v
                continue
            if _is_sensitive_key(key_str) and isinstance(v, str) and v.strip():
                if _is_placeholder(v):
                    out[key_str] = v
                else:
                    categories.add("sensitive_field")
                    counters[1] += 1
                    counters[2] = 1
                    out[key_str] = session.placeholder_for("sensitive_field", v)
                continue
            out[key_str] = _walk_structured(
                v,
                session=session,
                surface=surface,
                categories=categories,
                counters=counters,
                preserve_keys=preserve_keys,
                parent_key=key_str,
            )
        return out
    if isinstance(value, list):
        return [
            _walk_structured(
                item,
                session=session,
                surface=surface,
                categories=categories,
                counters=counters,
                preserve_keys=preserve_keys,
                parent_key=parent_key,
            )
            for item in value
        ]
    if isinstance(value, tuple):
        return tuple(
            _walk_structured(
                item,
                session=session,
                surface=surface,
                categories=categories,
                counters=counters,
                preserve_keys=preserve_keys,
                parent_key=parent_key,
            )
            for item in value
        )
    if isinstance(value, str):
        if not value:
            return value
        res = _run_pipeline(value, session=session, surface=surface)
        categories.update(res.categories)
        counters[0] += res.replacement_count
        counters[1] += res.field_replacement_count
        if res.text != value:
            counters[2] = 1
        return res.text
    return value


def sanitize_structured_value(
    value: Any,
    *,
    surface: str,
    session: SanitizationSession | None = None,
    preserve_keys: frozenset[str] = frozenset(),
) -> tuple[Any, SanitizationProvenance]:
    """Recursively sanitize a structured JSON-like value."""
    resolved_surface = _validate_surface(surface)
    active, record_it = _resolve_session(session)
    original_sha = _sha256_text(_canonical_json(value))
    categories: set[str] = set()
    counters = [0, 0, 0]  # [replacement_count, field_replacement_count, changed_flag]
    sanitized = _walk_structured(
        value,
        session=active,
        surface=resolved_surface,
        categories=categories,
        counters=counters,
        preserve_keys=preserve_keys,
    )
    sanitized_sha = _sha256_text(_canonical_json(sanitized))
    if counters[1] > 0:
        outcome: SanitizationOutcome = "field_replaced"
    elif counters[0] > 0:
        outcome = "sanitized"
    else:
        outcome = "clean"
    provenance = SanitizationProvenance(
        sanitizer_version=_pipeline_version(active),
        policy_id=_pipeline_policy(active),
        surface=resolved_surface,
        outcome=outcome,
        categories_detected=tuple(sorted(categories)),
        replacement_count=counters[0],
        field_replacement_count=counters[1],
        original_context_sha256=original_sha,
        sanitized_context_sha256=sanitized_sha,
    )
    if record_it:
        active.record(provenance)
    return sanitized, provenance


def sanitize_primary_request(
    request: ProviderRequest,
    *,
    surface: str = "primary_review",
    session: SanitizationSession | None = None,
) -> tuple[ProviderRequest, SanitizationProvenance]:
    """Sanitize a ``ProviderRequest`` prompt before admission, caching, or wire I/O."""
    resolved_surface = _resolve_surface(surface)
    prompt, provenance = sanitize_text(
        request.prompt, surface=resolved_surface, session=session
    )
    if prompt == request.prompt:
        return request, provenance
    return replace(request, prompt=prompt), provenance


def sanitize_decision_request(
    request: ReviewDecisionRequest,
    *,
    surface: str = "decision",
    session: SanitizationSession | None = None,
) -> tuple[ReviewDecisionRequest, SanitizationProvenance]:
    """Sanitize a ``ReviewDecisionRequest`` while preserving strict JSON and bounds."""
    from .review_decision_contract import (
        ReviewDecisionQuestion,
        strict_json,
    )
    from .review_decision_contract import ReviewDecisionRequest as _DecisionRequest

    resolved_surface = _resolve_surface(surface)
    active, record_it = _resolve_session(session)
    original_sha = request.digest()
    try:
        parsed_state = strict_json(request.state)
    except Exception as exc:
        raise SanitizationUnavailableError(
            "decision state could not be parsed for sanitization"
        ) from exc

    categories: set[str] = set()
    counters = [0, 0, 0]
    sanitized_state_obj = _walk_structured(
        parsed_state,
        session=active,
        surface=resolved_surface,
        categories=categories,
        counters=counters,
    )
    sanitized_questions: list[ReviewDecisionQuestion] = []
    questions_changed = False
    for question in request.questions:
        q_res = _run_pipeline(
            question.description, session=active, surface=resolved_surface
        )
        categories.update(q_res.categories)
        counters[0] += q_res.replacement_count
        counters[1] += q_res.field_replacement_count
        if q_res.text != question.description:
            if len(q_res.text.encode("utf-8")) > 256:
                raise SanitizationUnavailableError(
                    "sanitized decision question description exceeds 256 bytes"
                )
            questions_changed = True
            sanitized_questions.append(replace(question, description=q_res.text))
        else:
            sanitized_questions.append(question)

    state_changed = counters[0] > 0 or counters[1] > 0 or counters[2] > 0
    if not state_changed and not questions_changed:
        provenance = SanitizationProvenance(
            sanitizer_version=_pipeline_version(active),
            policy_id=_pipeline_policy(active),
            surface=resolved_surface,
            outcome="clean",
            categories_detected=(),
            replacement_count=0,
            field_replacement_count=0,
            original_context_sha256=original_sha,
            sanitized_context_sha256=original_sha,
        )
        if record_it:
            active.record(provenance)
        return request, provenance

    sanitized_state = _canonical_json(sanitized_state_obj)
    if len(sanitized_state.encode("utf-8")) > request.max_state_bytes:
        raise SanitizationUnavailableError(
            "sanitized decision state exceeds configured byte bound"
        )
    try:
        sanitized_request = _DecisionRequest(
            state=sanitized_state,
            questions=tuple(sanitized_questions),
            provider=request.provider,
            model=request.model,
            max_state_bytes=request.max_state_bytes,
        )
    except Exception as exc:
        raise SanitizationUnavailableError(
            "sanitized decision request failed validation"
        ) from exc

    outcome: SanitizationOutcome = "field_replaced" if counters[1] > 0 else "sanitized"
    provenance = SanitizationProvenance(
        sanitizer_version=_pipeline_version(active),
        policy_id=_pipeline_policy(active),
        surface=resolved_surface,
        outcome=outcome,
        categories_detected=tuple(sorted(categories)),
        replacement_count=counters[0],
        field_replacement_count=counters[1],
        original_context_sha256=original_sha,
        sanitized_context_sha256=sanitized_request.digest(),
    )
    if record_it:
        active.record(provenance)
    return sanitized_request, provenance


def sanitize_autofix_context(
    payload: Mapping[str, Any],
    *,
    session: SanitizationSession | None = None,
) -> tuple[dict[str, Any], SanitizationProvenance]:
    """Sanitize provider-bound autofix fields while preserving local identities."""
    sanitized, provenance = sanitize_structured_value(
        dict(payload),
        surface="autofix",
        session=session,
        preserve_keys=_AUTOFIX_IDENTITY_FIELDS,
    )
    return sanitized, provenance


def project_stage_input(
    *,
    stage: str,
    subject: Mapping[str, Any],
    payload: Mapping[str, Any],
    allowed_fields: frozenset[str],
    upstream: Sequence[Mapping[str, str]] = (),
    session: SanitizationSession | None = None,
    surface: str,
    schema: str | None = None,
) -> tuple[dict[str, Any], SanitizationProvenance]:
    """Build a minimal allowlisted stage input envelope and sanitize its payload."""
    projected = {key: payload[key] for key in sorted(allowed_fields) if key in payload}
    sanitized_payload, provenance = sanitize_structured_value(
        projected, surface=surface, session=session
    )
    body: dict[str, Any] = {
        "schema": schema or f"sensei.review.stage-input.{stage}/1.0",
        "stage": stage,
        "subject": dict(subject),
        "upstream": [dict(item) for item in upstream],
        "payload": sanitized_payload,
        "sanitization": provenance.to_dict(),
    }
    request_digest = _sha256_text(_canonical_json(body))
    body["request_digest"] = request_digest
    return body, provenance


def _format_route(route: Mapping[str, Any] | str | None) -> str:
    if route is None:
        return "unknown"
    if isinstance(route, str):
        return route or "unknown"
    provider = route.get("provider")
    model = route.get("model")
    if isinstance(provider, str) and provider:
        if isinstance(model, str) and model:
            return f"{provider}:{model}"
        return provider
    return "unknown"


def _normalize_usage(usage: Mapping[str, Any] | None) -> dict[str, int | None] | None:
    if usage is None:
        return None
    normalized: dict[str, int | None] = {}
    for key in ("input_tokens", "output_tokens", "total_tokens"):
        if key in usage:
            val = usage[key]
            if val is None or (type(val) is int and val >= 0):
                normalized[key] = val
    return normalized or None


def build_stage_receipt(
    *,
    stage: str,
    operation_id: str,
    attempt_id: str,
    requested_route: Mapping[str, Any] | str,
    observed_route: Mapping[str, Any] | str | None,
    method_version: str,
    prompt_version: str | None,
    input_digest: str,
    output_digest: str | None,
    predecessor_digests: Sequence[str],
    provenance: SanitizationProvenance,
    calls: int,
    usage: Mapping[str, Any] | None,
    cost: Any | None,
    status: str,
    limitations: Sequence[str],
) -> dict[str, Any]:
    """Build a closed, non-sensitive ``sensei.review.stage-receipt/1.0`` record."""
    merged_limitations = list(
        dict.fromkeys([*limitations, provenance.limitations_notice])
    )
    return {
        "schema": STAGE_RECEIPT_SCHEMA,
        "stage": stage,
        "operation_id": operation_id,
        "attempt_id": attempt_id,
        "requested_route": _format_route(requested_route),
        "observed_route": _format_route(observed_route),
        "method_version": method_version,
        "prompt_version": prompt_version,
        "input_digest": input_digest,
        "output_digest": output_digest,
        "predecessor_digests": list(predecessor_digests),
        "sanitizer": {
            "mode": provenance.outcome,
            "redacted_count": (
                provenance.replacement_count + provenance.field_replacement_count
            ),
            "policy_version": provenance.sanitizer_version,
        },
        "calls": calls,
        "usage": _normalize_usage(usage),
        "cost": cost,
        "status": status,
        "limitations": merged_limitations,
    }
