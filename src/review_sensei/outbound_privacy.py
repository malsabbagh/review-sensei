"""Optional in-process privacy verification for final outbound data."""

from __future__ import annotations

import json
import threading
from collections.abc import Callable, Collection, Iterator
from contextlib import AbstractContextManager, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol
from urllib.parse import urlsplit

from .errors import ReviewInputError
from .sanitization import (
    SanitizationSession,
    SanitizationUnavailableError,
    current_sanitization_session,
    current_sanitization_surface,
    sanitize_structured_value,
)

if TYPE_CHECKING:
    from .transport_intent import DispatchGrant

Path = tuple[str | int, ...]


class PrivacySession(Protocol):
    """Host-selected, task-local structured sanitizer."""

    def sanitize(
        self, packet: object, *, native_action: str = "continue"
    ) -> object: ...


class RequireClean(Protocol):
    def __call__(
        self,
        packet: object,
        *,
        policy: object = None,
        native_action: str = "continue",
    ) -> object: ...


class OutboundPrivacyRefused(SanitizationUnavailableError):
    """A static refusal safe to expose to callers and diagnostics."""


# Hosted and publication surfaces that remain explicitly held under protected
# execution until each route has its own qualified end-to-end verification.
HELD_HOSTED_AND_PUBLICATION_PATHS: tuple[dict[str, str], ...] = (
    {
        "path": "review_sensei_github.v6_pilot_runner.V6PilotRunner",
        "category": "hosted_publication",
        "status": "held",
        "reason": "unverified_hosted_writer",
    },
    {
        "path": "review_sensei_github.v6_workflow_event",
        "category": "hosted_publication",
        "status": "held",
        "reason": "unverified_hosted_writer",
    },
    {
        "path": "review_sensei.autofix.publish.invoke_publisher",
        "category": "publication",
        "status": "held",
        "reason": "unverified_external_publisher",
    },
    {
        "path": "review_sensei.autofix.delegation",
        "category": "hosted_publication",
        "status": "held",
        "reason": "unverified_external_publisher",
    },
    {
        "path": "review_sensei.writer_containment.LIVE_CANONICAL_CUTOVER_ENABLED",
        "category": "hosted_writer",
        "status": "held",
        "reason": "live_canonical_cutover_disabled",
    },
    {
        "path": "review_sensei.cli.review_command[transaction|session-ledger|github-session-ledger|local-session|workspace|hosted_hooks]",
        "category": "transactional_and_hosted_cli",
        "status": "held",
        "reason": "opaque_outbound_refused",
    },
    {
        "path": "review_sensei.providers.native_cli.NativeCLIProvider",
        "category": "native_cli",
        "status": "held",
        "reason": "opaque_native_cli_refused_under_privacy",
    },
    {
        "path": "review_sensei.providers.ollama_cli.OllamaCLIDecisionProvider",
        "category": "native_cli",
        "status": "held",
        "reason": "opaque_native_cli_refused_under_privacy",
    },
)


def _refused() -> OutboundPrivacyRefused:
    return OutboundPrivacyRefused("outbound privacy verification refused")


def _encode(packet: object) -> bytes:
    return json.dumps(
        packet,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


@dataclass(eq=False)
class _PrivacyRun:
    session: PrivacySession = field(repr=False)
    require_clean: RequireClean = field(repr=False)
    policy: object = field(repr=False)
    destinations: frozenset[str] = field(repr=False)
    grant_is_current: Callable[[str], bool] = field(repr=False)
    combined_send_is_current: Callable[[str, DispatchGrant], bool] | None = field(
        default=None, repr=False
    )
    active: bool = True
    identity: object = field(default_factory=object, init=False, repr=False)
    _state: threading.Condition = field(
        default_factory=lambda: threading.Condition(threading.Lock()),
        init=False,
        repr=False,
    )
    _closing: bool = field(default=False, init=False, repr=False)
    _in_flight: int = field(default=0, init=False, repr=False)
    _in_flight_threads: dict[int, int] = field(
        default_factory=dict, init=False, repr=False
    )

    def _is_current(self) -> bool:
        return self.active and not self._closing and _CURRENT.get() is self

    @contextmanager
    def _session_lease(self) -> Iterator[PrivacySession]:
        ident = threading.get_ident()
        with self._state:
            if not self._is_current():
                raise _refused()
            self._in_flight += 1
            self._in_flight_threads[ident] = self._in_flight_threads.get(ident, 0) + 1
        try:
            yield self.session
        finally:
            with self._state:
                self._in_flight -= 1
                remaining = self._in_flight_threads[ident] - 1
                if remaining:
                    self._in_flight_threads[ident] = remaining
                else:
                    del self._in_flight_threads[ident]
                self._state.notify_all()

    def _close(self) -> None:
        ident = threading.get_ident()
        with self._state:
            self._closing = True
            self.active = False
            while self._in_flight > self._in_flight_threads.get(ident, 0):
                self._state.wait()

    def check_destination(
        self, endpoint: str, *, dispatch_grant: DispatchGrant | None = None
    ) -> None:
        try:
            with self._state:
                if not self._is_current() or endpoint not in self.destinations:
                    raise _refused()
            if dispatch_grant is None:
                current = self.grant_is_current(endpoint)
            else:
                authorize = self.combined_send_is_current
                current = authorize is not None and authorize(endpoint, dispatch_grant)
            if current is not True:
                raise _refused()
            with self._state:
                if not self._is_current():
                    raise _refused()
        except Exception:
            raise _refused() from None

    def check(self, packet: object, *, endpoint: str | None = None) -> None:
        try:
            if not self.active:
                raise _refused()
            before = _encode(packet)
            native = current_sanitization_session()
            session = (
                SanitizationSession(sanitizers=native.sanitizers)
                if native
                else SanitizationSession()
            )
            # Keep the check's pseudonyms and provenance out of the task's evidence.
            clean, _ = sanitize_structured_value(
                json.loads(before),
                surface=current_sanitization_surface() or "primary_review",
                session=session,
            )
            if _encode(clean) != before:
                raise _refused()
            candidate = json.loads(before)
            if (
                self.require_clean(
                    candidate, policy=self.policy, native_action="continue"
                )
                is not None
                or _encode(candidate) != before
            ):
                raise _refused()
            if endpoint is not None:
                self.check_destination(endpoint)
            if _encode(packet) != before:
                raise _refused()
            with self._state:
                if not self._is_current():
                    raise _refused()
        except Exception:
            raise _refused() from None


_CURRENT: ContextVar[_PrivacyRun | None] = ContextVar(
    "review_outbound_privacy", default=None
)


@contextmanager
def outbound_privacy_scope(
    session: AbstractContextManager[PrivacySession],
    *,
    require_clean: RequireClean,
    destinations: Collection[str],
    grant_is_current: Callable[[str], bool],
    policy: object = None,
    combined_send_is_current: Callable[[str, DispatchGrant], bool] | None = None,
) -> Iterator[None]:
    """Bind a fresh local session, immutable host policy and live grant for one job.

    When composed with a native dispatch grant, the combined callback must
    authorize this scope's destination and that grant as one decision.
    The session context must release its mappings on exit. An enclosing job
    cannot replace its selected adapter or destinations in a nested call.
    """
    if _CURRENT.get() is not None or (
        combined_send_is_current is not None and not callable(combined_send_is_current)
    ):
        raise _refused()
    with session as selected:
        run = _PrivacyRun(
            selected,
            require_clean,
            policy,
            frozenset(destinations),
            grant_is_current,
            combined_send_is_current=combined_send_is_current,
        )
        token = _CURRENT.set(run)
        try:
            yield
        finally:
            try:
                run._close()
            finally:
                _CURRENT.reset(token)


def privacy_run() -> _PrivacyRun | None:
    return _CURRENT.get()


def refuse_opaque_outbound() -> None:
    """Reject operations whose final payload or visibility cannot be verified."""
    if privacy_run() is not None:
        raise _refused()


def require_outbound_clean(payload: object, *, surface: str) -> None:
    """Independently screen already-rendered output without rewriting evidence."""
    if (run := privacy_run()) is not None:
        run.check({"surface": surface, "body": payload})


def require_model_response_clean(
    body: str | bytes | bytearray, *, surface: str
) -> None:
    """Screen both text and decodable nested fields before accepting a response."""
    if (run := privacy_run()) is None:
        return
    from .review_decision_contract import strict_json

    try:
        text = body if isinstance(body, str) else body.decode("utf-8")
    except UnicodeError:
        raise _refused() from None
    try:
        structured = strict_json(text)
    except ReviewInputError:
        # Malformed model content can still be independently screened as text.
        structured = None
    run.check({"surface": surface, "text": text, "body": structured})


def _allows_edit(path: Path, editable: tuple[Path, ...]) -> bool:
    return any(
        len(path) >= len(prefix)
        and all(
            expected == "*" or expected == actual
            for expected, actual in zip(prefix, path)
        )
        for prefix in editable
    )


def _preserves_controls(
    before: object, after: object, editable: tuple[Path, ...], path: Path = ()
) -> bool:
    if type(before) is not type(after):
        return False
    if isinstance(before, dict) and isinstance(after, dict):
        return before.keys() == after.keys() and all(
            _preserves_controls(value, after[key], editable, (*path, key))
            for key, value in before.items()
        )
    if isinstance(before, list) and isinstance(after, list):
        return len(before) == len(after) and all(
            _preserves_controls(a, b, editable, (*path, index))
            for index, (a, b) in enumerate(zip(before, after))
        )
    return before == after or (isinstance(before, str) and _allows_edit(path, editable))


# These are product-owned JSON request envelopes. Decision state below these
# fields is inert data, even if its keys resemble wire options.
_WIRE_FIELDS = frozenset(
    {
        "model",
        "messages",
        "stream",
        "max_completion_tokens",
        "max_tokens",
        "reasoning_effort",
        "response_format",
        "provider",
        "contents",
        "generationConfig",
        "prompt",
        "think",
        "format",
        "options",
        "state",
        "input",
        "questions",
    }
)


def _json_member(payload: dict, path: Path) -> tuple[Any, str | int]:
    value: Any = payload
    for segment in path[:-1]:
        value = value[segment]
    return value, path[-1]


def model_packet(
    provider: str,
    model: str | None,
    endpoint: str,
    body: bytes,
    embedded: tuple[Path, ...],
) -> dict[str, object]:
    # A host grants the exact model URL. Query strings, userinfo and opaque inputs
    # cannot be attested by this transport.
    parsed = urlsplit(endpoint)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or "@" in parsed.netloc
        or parsed.query
        or parsed.fragment
    ):
        raise _refused()
    from .review_decision_contract import strict_json

    payload = strict_json(body.decode("utf-8"))
    if not isinstance(payload, dict) or payload.keys() - _WIRE_FIELDS:
        raise _refused()
    for entry in payload.get("messages", []):
        if (
            not isinstance(entry, dict)
            or entry.keys() != {"role", "content"}
            or not isinstance(entry["content"], str)
        ):
            raise _refused()
    for entry in payload.get("contents", []):
        if not isinstance(entry, dict) or entry.keys() != {"role", "parts"}:
            raise _refused()
        if any(
            not isinstance(part, dict)
            or part.keys() != {"text"}
            or not isinstance(part["text"], str)
            for part in entry["parts"]
        ):
            raise _refused()
    if "input" in payload and ("input",) not in embedded:
        items = payload["input"]
        if not isinstance(items, list) or len(items) != 1:
            raise _refused()
        item = items[0]
        if not isinstance(item, dict) or item.keys() != {"role", "content"}:
            raise _refused()
        contents = item["content"]
        if not isinstance(contents, list) or len(contents) != 1:
            raise _refused()
        data = contents[0]
        if (
            not isinstance(data, dict)
            or data.keys() != {"type", "data"}
            or data["type"] != "input_json"
        ):
            raise _refused()
    for path in embedded:
        parent, key = _json_member(payload, path)
        if not isinstance(parent[key], str):
            raise _refused()
        parent[key] = strict_json(parent[key])
    return {
        "surface": "model_request",
        "destination": {"provider": provider, "model": model, "endpoint": endpoint},
        "body": payload,
    }


def project_model_body(
    run: _PrivacyRun,
    *,
    provider: str,
    model: str | None,
    endpoint: str,
    body: bytes,
    editable: tuple[Path, ...],
    embedded: tuple[Path, ...],
) -> bytes:
    try:
        run.check_destination(endpoint)
        packet = model_packet(provider, model, endpoint, body, embedded)
        before = _encode(packet)
        # Own the result as immutable bytes before making a second backend call.
        with run._session_lease() as session:
            raw = session.sanitize(json.loads(before), native_action="continue")
        with run._state:
            if not run._is_current():
                raise _refused()
        after = _encode(raw)
        projected = json.loads(after)
        slots = tuple(("body", *path) for path in editable)
        if not _preserves_controls(packet, projected, slots):
            raise _refused()
        if before == after:
            return body
        payload = projected["body"]
        for path in reversed(embedded):
            parent, key = _json_member(payload, path)
            parent[key] = _encode(parent[key]).decode("utf-8")
        return _encode(payload)
    except Exception:
        raise _refused() from None
