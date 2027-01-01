"""Versioned provider usage annotations for the existing V6 PR ledger."""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from collections.abc import Callable, Mapping, Sequence
from contextvars import ContextVar
from dataclasses import dataclass, field
from decimal import Decimal, localcontext
from html import escape
from typing import Any, cast

from review_sensei.errors import ReviewInputError
from review_sensei.models import ProviderTokenUsage
from review_sensei.provider_usage import (
    TOKEN_FIELDS,
    DispatchState,
    ProviderCharge,
    ProviderUsageObservation,
    RetryKind,
    inclusive_completion_tokens,
    normalize_usage,
    usage_identifier,
)
from review_sensei.review_decision_contract import strict_json

from .v6_provider_pricing import MONEY_PRECISION, ProviderRateTable
from .v6_recovery_ledger import (
    MAX_MARKER_ENCODED_BYTES,
    ReassessmentPartRecord,
    V6LedgerRecord,
    canonical_sha256,
    extract_v6_record_markers,
    iter_v6_ledger_lines,
    record_to_dict,
    redact_secrets,
)

USAGE_PREFIX = "<!-- reviewsensei:usage:v1 "
USAGE_APPEND_PREFIX = "<!-- reviewsensei:usage-append:v1 "
SUMMARY_SCHEMA = "reviewsensei:usage-summary:v1"
_MARKER = re.compile(
    re.escape(USAGE_PREFIX) + r"sha256=([0-9a-f]{64}) payload=(\{.*\}) -->"
)
_SHA = re.compile(r"[0-9a-f]{64}")
_APPEND_MARKER = re.compile(
    re.escape(USAGE_APPEND_PREFIX)
    + r"repo=([0-9]+) pr=([0-9]+) head=([0-9a-f]{40}) "
    + r"source=([0-9a-f]{64}) part=([0-9]{1,16})/([0-9]{1,16}) sha256=([0-9a-f]{64}) -->"
)
_STATES = {
    "not_dispatched",
    "dispatch_unobserved",
    "outcome_unknown",
    "response_received",
}
_STAGES = {
    "primary",
    "decision",
    "decision-followup",
    "verification",
    "carried-verification",
    "mention",
}
_RETRIES = {"initial", "structural", "transport"}
# A row contains four <=256-byte ASCII identities and bounded primitive fields.
# This keeps a full part below the GitHub comment bound even at maximum widths.
ROWS_PER_PART = 32
_PART_FIELDS = {
    "repository_id",
    "pull_request",
    "head",
    "source",
    "count",
    "part",
    "parts",
    "digest",
    "rows",
}
_ROW_FIELDS = {
    "ordinal",
    "stage",
    "retry",
    "state",
    "dispatched_at_ms",
    "requested_provider",
    "requested_model",
    "observed_provider",
    "observed_model",
    "tokens",
    "charge",
}


def standalone_usage_marker(body: str) -> str | None:
    """Recognize the single-line bodies that older writers count toward the cap."""
    if "\n" in body or not body.startswith((USAGE_PREFIX, USAGE_APPEND_PREFIX)):
        return None
    marker, _, summary = body.partition(" --> ")
    if summary.startswith("<strong>") and "<!--" not in summary:
        return f"{marker} -->"
    return body


def source_digest(record: V6LedgerRecord) -> str:
    return canonical_sha256(record_to_dict(record))


def adoption_digest(outcome: V6LedgerRecord, origin: V6LedgerRecord) -> str:
    return canonical_sha256(
        {
            "kind": "deferred-provider-usage-adoption-v1",
            "outcome": source_digest(outcome),
            "origin": source_digest(origin),
        }
    )


def _identifier(raw: object, maximum: int) -> str | None:
    ident = usage_identifier(raw, maximum)
    return ident if ident is not None and redact_secrets(ident) == ident else None


def _row_doc(row: ProviderUsageObservation) -> dict[str, Any]:
    charge = row.charge
    if charge is not None:
        charge = ProviderCharge.from_report(charge.amount, charge.currency)
    tokens = row.tokens
    if tokens is not None:
        tokens = normalize_usage(
            prompt=tokens.prompt_tokens,
            output=tokens.completion_tokens,
            total=tokens.total_tokens,
            cached=tokens.cached_prompt_tokens,
            reasoning=tokens.reasoning_tokens,
            reasoning_in_completion=tokens.reasoning_in_completion,
        )
    return {
        "ordinal": row.ordinal,
        "stage": row.stage,
        "retry": row.retry,
        "state": row.state,
        "dispatched_at_ms": row.dispatched_at_ms,
        "requested_provider": _identifier(row.requested_provider, 128),
        "requested_model": _identifier(row.requested_model, 256),
        "observed_provider": _identifier(row.observed_provider, 128),
        "observed_model": _identifier(row.observed_model, 256),
        "tokens": {
            key: getattr(tokens, key)
            for key in (*TOKEN_FIELDS, "reasoning_in_completion")
        }
        if tokens is not None
        else None,
        "charge": {
            "amount": format(charge.amount, "f"),
            "currency": charge.currency,
        }
        if charge is not None
        else None,
    }


def _strict_int(value: object, low: int = 0) -> bool:
    return type(value) is int and low <= value < 2**53


def _row_from_doc(doc: object) -> ProviderUsageObservation | None:
    if (
        not isinstance(doc, dict)
        or set(doc) != _ROW_FIELDS
        or not _strict_int(doc["ordinal"], 1)
    ):
        return None
    stage, retry, state, timestamp = (
        doc[k] for k in ("stage", "retry", "state", "dispatched_at_ms")
    )
    if (
        not isinstance(stage, str)
        or stage not in _STAGES
        or not isinstance(retry, str)
        or retry not in _RETRIES
        or not isinstance(state, str)
        or state not in _STATES
        or (state == "outcome_unknown" and timestamp is None)
        or (
            timestamp is not None
            and (
                state in ("not_dispatched", "dispatch_unobserved")
                or not _strict_int(timestamp)
            )
        )
    ):
        return None
    identities = {}
    for key in (
        "requested_provider",
        "requested_model",
        "observed_provider",
        "observed_model",
    ):
        value = doc[key]
        ident = _identifier(value, 128 if key.endswith("_provider") else 256)
        if value is not None and ident is None:
            return None
        identities[key] = ident
    tokens = _tokens_from_doc(doc["tokens"])
    charge = _charge_from_doc(doc["charge"])
    if (
        (doc["tokens"] is not None and tokens is None)
        or (doc["charge"] is not None and charge is None)
        or (
            state != "response_received"
            and (
                tokens is not None
                or charge is not None
                or identities["observed_provider"] is not None
                or identities["observed_model"] is not None
            )
        )
    ):
        return None
    return ProviderUsageObservation(
        ordinal=doc["ordinal"],
        stage=stage,
        retry=cast(RetryKind, retry),
        state=cast(DispatchState, state),
        dispatched_at_ms=timestamp,
        tokens=tokens,
        charge=charge,
        **identities,
    )


def _tokens_from_doc(doc: object) -> ProviderTokenUsage | None:
    if not isinstance(doc, dict) or set(doc) != {
        *TOKEN_FIELDS,
        "reasoning_in_completion",
    }:
        return None
    basis = doc["reasoning_in_completion"]
    if basis is not None and type(basis) is not bool:
        return None
    tokens = normalize_usage(
        prompt=doc["prompt_tokens"],
        output=doc["completion_tokens"],
        total=doc["total_tokens"],
        cached=doc["cached_prompt_tokens"],
        reasoning=doc["reasoning_tokens"],
        reasoning_in_completion=basis,
    )
    return (
        tokens
        if tokens is not None
        and all(
            getattr(tokens, k) == v and type(getattr(tokens, k)) is type(v)
            for k, v in doc.items()
        )
        else None
    )


def _charge_from_doc(doc: object) -> ProviderCharge | None:
    if (
        not isinstance(doc, dict)
        or set(doc) != {"amount", "currency"}
        or not isinstance(doc["amount"], str)
    ):
        return None
    return ProviderCharge.from_report(doc["amount"], doc["currency"])


@dataclass(frozen=True)
class UsageSubject:
    repository_id: int
    pull_request: int
    head: str

    def parts(
        self,
        source: str,
        rows: Sequence[ProviderUsageObservation],
        *,
        adoption: str | None = None,
        decision_policy: str | None = None,
    ) -> tuple[str, ...]:
        payload = [_row_doc(row) for row in rows]
        total_parts = (len(payload) + ROWS_PER_PART - 1) // ROWS_PER_PART
        doc: dict[str, Any] = {
            "repository_id": self.repository_id,
            "pull_request": self.pull_request,
            "head": self.head,
            "source": source,
            "count": len(payload),
            "parts": total_parts,
            "digest": canonical_sha256(payload),
        }
        if adoption is not None:
            doc["adoption"] = adoption
        if decision_policy is not None:
            doc["decision_policy"] = decision_policy
        markers = []
        for index in range(total_parts):
            start = index * ROWS_PER_PART
            part = {
                **doc,
                "part": index,
                "rows": payload[start : start + ROWS_PER_PART],
            }
            encoded = json.dumps(part, sort_keys=True, separators=(",", ":"))
            line = (
                f"{USAGE_PREFIX}sha256={canonical_sha256(part)} payload={encoded} -->"
            )
            if len(line.encode("utf-8")) > MAX_MARKER_ENCODED_BYTES:
                return ()
            markers.append(line)
        return tuple(markers)

    def parse(self, line: str) -> _Part | None:
        matched = (
            _MARKER.fullmatch(line) if len(line) <= MAX_MARKER_ENCODED_BYTES else None
        )
        if matched is None:
            return None
        try:
            doc = strict_json(matched[2])
            if not isinstance(doc, dict) or not (
                _PART_FIELDS
                <= doc.keys()
                <= _PART_FIELDS | {"adoption", "decision_policy"}
            ):
                return None
            adoption = doc.get("adoption")
            decision_policy = doc.get("decision_policy")
            if any(
                key in doc and (not isinstance(value, str) or not _SHA.fullmatch(value))
                for key, value in (
                    ("adoption", adoption),
                    ("decision_policy", decision_policy),
                )
            ):
                return None
            if (
                type(doc["repository_id"]) is not int
                or doc["repository_id"] != self.repository_id
                or type(doc["pull_request"]) is not int
                or doc["pull_request"] != self.pull_request
                or doc["head"] != self.head
                or not isinstance(doc["source"], str)
                or not _SHA.fullmatch(doc["source"])
                or not isinstance(doc["digest"], str)
                or not _SHA.fullmatch(doc["digest"])
                or not _strict_int(doc["count"], 1)
                or not _strict_int(doc["part"])
                or not _strict_int(doc["parts"], 1)
                or doc["parts"] != (doc["count"] + ROWS_PER_PART - 1) // ROWS_PER_PART
                or doc["part"] >= doc["parts"]
                or not isinstance(doc["rows"], list)
                or canonical_sha256(doc) != matched[1]
            ):
                return None
        except (ReviewInputError, ValueError, RecursionError):
            return None
        start = doc["part"] * ROWS_PER_PART
        if len(doc["rows"]) != min(ROWS_PER_PART, doc["count"] - start):
            return None
        valid = []
        for ordinal, row in enumerate(doc["rows"], start=start + 1):
            observation = _row_from_doc(row)
            if observation is None or observation.ordinal != ordinal:
                return None
            valid.append(observation)
        return _Part(
            doc["source"],
            doc["digest"],
            doc["count"],
            doc["part"],
            doc["parts"],
            tuple(valid),
            adoption,
            decision_policy,
        )

    def append_comments(self, line: str) -> tuple[str, str] | None:
        """Render single-line comments so rollback writers still count them."""
        part = self.parse(line)
        if part is None:
            return None
        intent_marker = (
            f"{USAGE_APPEND_PREFIX}repo={self.repository_id} pr={self.pull_request} "
            f"head={self.head} source={part.source} part={part.index}/{part.parts} "
            f"sha256={canonical_sha256(line)} -->"
        )
        context = (
            f"for commit <code>{escape(self.head[:12])}</code> "
            f"(part {part.index + 1} of {part.parts})."
        )
        # GitHub renders the trailing text as HTML on the HTML comment's line.
        intent_body = (
            f"{intent_marker} <strong>ReviewSensei usage tracking</strong> {context} "
            "This entry records the attempt to save usage for this part."
        )
        totals = _Totals()
        for row in part.rows:
            totals.add(row, None)
        part_body = (
            f"{line} <strong>ReviewSensei provider usage</strong> {context} "
            f"{totals.describe_reported_tokens('prompt')} "
            f"{totals.describe_reported_tokens('completion')}"
        )
        return intent_body, part_body

    def parse_append_intent(self, line: str) -> tuple[str, int, int, str] | None:
        matched = _APPEND_MARKER.fullmatch(line)
        if matched is None or matched.group(1, 2, 3) != (
            str(self.repository_id),
            str(self.pull_request),
            self.head,
        ):
            return None
        source, index, parts, digest = matched.group(4, 5, 6, 7)
        if not 0 <= int(index) < int(parts) < 2**53:
            return None
        return source, int(index), int(parts), digest


@dataclass(frozen=True)
class _Part:
    source: str
    digest: str
    count: int
    index: int
    parts: int
    rows: tuple[ProviderUsageObservation, ...]
    adoption: str | None
    decision_policy: str | None


@dataclass
class UsageJournal:
    """Reporting state for one authenticated PR ledger scan and its confirmed appends."""

    subject: UsageSubject
    operation: str
    records: list[V6LedgerRecord] = field(default_factory=list)
    comment_ids_by_digest: dict[str, int] = field(default_factory=dict)
    updated_mention_cursors: dict[str, tuple[int, ReassessmentPartRecord]] = field(
        default_factory=dict
    )
    lines: set[str] = field(default_factory=set)
    standalone: dict[str, set[int]] = field(default_factory=dict)
    inline_sources: dict[str, set[str]] = field(default_factory=dict)
    overflow: list[str] = field(default_factory=list)
    incomplete_operations: set[str] = field(default_factory=set)
    scanned: bool = False
    inline_allowed: Callable[[], bool] | None = field(default=None, repr=False)

    def read_body(self, body: str, *, comment_id: int | None = None) -> bool:
        """Read an authenticated comment and return whether it is standalone."""
        if (marker := standalone_usage_marker(body)) is not None:
            self.lines.add(marker)
            positions = self.standalone.setdefault(marker, set())
            if comment_id is not None:
                positions.add(comment_id)
            return True
        lines = tuple(
            line
            for line in iter_v6_ledger_lines(body)
            if line.startswith((USAGE_PREFIX, USAGE_APPEND_PREFIX))
        )
        if not lines:
            return False
        self.lines.update(lines)
        records = extract_v6_record_markers(body, strict=False)
        if len(records) == 1:
            origin = source_digest(records[0])
            for line in lines:
                if line.startswith(USAGE_PREFIX):
                    self.inline_sources.setdefault(line, set()).add(origin)
        return False

    def decorate(
        self,
        body: str,
        record: V6LedgerRecord,
        rows: Sequence[ProviderUsageObservation],
        *,
        keep_body: bool = False,
        adoption: str | None = None,
        decision_policy: str | None = None,
    ) -> tuple[str, tuple[str, ...]]:
        parts = self.subject.parts(
            source_digest(record),
            rows,
            adoption=adoption,
            decision_policy=decision_policy,
        )
        if keep_body or (self.inline_allowed is not None and not self.inline_allowed()):
            return body, parts
        overflow = []
        for line in parts:
            candidate = body + "\n" + line
            if len(candidate.encode("utf-8")) <= MAX_MARKER_ENCODED_BYTES:
                body = candidate
            else:
                overflow.append(line)
        return body, tuple(overflow)

    def confirm(
        self,
        record: V6LedgerRecord,
        body: object,
        overflow: Sequence[str] = (),
        *,
        comment_id: int | None = None,
    ) -> None:
        self.records.append(record)
        if comment_id is not None:
            digest = source_digest(record)
            self.comment_ids_by_digest[digest] = min(
                comment_id, self.comment_ids_by_digest.get(digest, comment_id)
            )
        if isinstance(body, str) and USAGE_PREFIX in body:
            self.read_body(body, comment_id=comment_id)
        self.overflow.extend(overflow)

    def observations(
        self,
        sources: Mapping[str, UsageSource],
    ) -> tuple[dict[UsageSource, tuple[ProviderUsageObservation, ...]], set[str], bool]:
        by_source: dict[str, set[_Part]] = defaultdict(set)
        intended: dict[tuple[str, int, int, str], set[int]] = defaultdict(set)
        for line, positions in self.standalone.items():
            if (append := self.subject.parse_append_intent(line)) is not None:
                intended[append].update(positions)
        settled: dict[tuple[str, int, int, str], set[int]] = {}
        unbound: set[str] = set()
        for line in self.lines:
            part = self.subject.parse(line)
            if part is not None:
                source = sources.get(part.source)
                if source is not None and (
                    part.adoption != source.adoption
                    or (
                        not source.matches_decision_policy(part.decision_policy)
                        if source.matches_decision_policy is not None
                        else part.decision_policy is not None
                    )
                ):
                    unbound.add(part.source)
                    continue
                identity = (part.source, part.index, part.parts, canonical_sha256(line))
                last_part = max(self.standalone.get(line, ()), default=0)
                source_id = source.comment_id if source is not None else None
                matched_intents = {
                    intent
                    for intent in intended.get(identity, ())
                    if source_id is not None and source_id < intent < last_part
                }
                if matched_intents:
                    settled[identity] = matched_intents
                if part.source in self.inline_sources.get(line, ()) or matched_intents:
                    by_source[part.source].add(part)
                else:
                    unbound.add(part.source)
        grouped: dict[UsageSource, tuple[ProviderUsageObservation, ...]] = {}
        incomplete: set[str] = set(self.incomplete_operations)
        conflicted: set[UsageSource] = set()
        pending_sources = unbound | {
            identity[0]
            for identity, intents in intended.items()
            if not intents or intents != settled.get(identity)
        }
        orphan = any(
            source not in sources for source in set(by_source) | pending_sources
        )
        incomplete.update(
            sources[source].operation for source in pending_sources if source in sources
        )
        for digest, source in sources.items():
            parts = by_source.get(digest)
            if not parts:
                if source.expected:
                    incomplete.add(source.operation)
                continue
            ordered = sorted(parts, key=lambda p: p.index)
            first = ordered[0]
            indexes = {p.index for p in ordered}
            complete = len(indexes) == first.parts
            rows = tuple(row for part in ordered for row in part.rows)
            conflict = (
                len(indexes) != len(ordered)
                or any(
                    (p.digest, p.count, p.parts)
                    != (first.digest, first.count, first.parts)
                    for p in ordered
                )
                or (source.expected is not None and first.count > source.expected)
                or (
                    complete
                    and canonical_sha256([_row_doc(row) for row in rows])
                    != first.digest
                )
                or (source in grouped and rows != grouped[source])
            )
            if conflict:
                conflicted.add(source)
                incomplete.add(source.operation)
            elif not complete or (
                source.expected is not None and len(rows) != source.expected
            ):
                incomplete.add(source.operation)
            grouped[source] = rows
        for source in conflicted:
            grouped.pop(source, None)
        return grouped, incomplete, orphan


usage_journal: ContextVar[UsageJournal | None] = ContextVar(
    "v6_usage_journal", default=None
)


@dataclass(frozen=True)
class UsageSource:
    operation: str
    identity: tuple[str | int, ...]
    expected: int | None = field(compare=False)
    adoption: str | None = field(default=None, compare=False)
    comment_id: int | None = field(default=None, compare=False)
    matches_decision_policy: Callable[[str | None], bool] | None = field(
        default=None, compare=False, repr=False
    )


@dataclass
class _Totals:
    accounted: int = 0
    refused: int = 0
    unobserved: int = 0
    uncertain: int = 0
    unknown_cost: int = 0
    token_subtotal: Counter[str] = field(default_factory=Counter)
    token_reports: Counter[str] = field(default_factory=Counter)
    actual: dict[str, Decimal] = field(default_factory=dict)
    estimated: dict[str, Decimal] = field(default_factory=dict)

    def add(self, row: ProviderUsageObservation, priced: _Price | None) -> None:
        self.accounted += 1
        if row.state == "not_dispatched":
            self.refused += 1
            return
        if row.state == "dispatch_unobserved":
            self.unobserved += 1
            return
        self.uncertain += int(row.state == "outcome_unknown")
        for name, count in _rollup_counts(row).items():
            if count is not None:
                self.token_subtotal[name] += count
                self.token_reports[name] += 1
        if priced is None:
            self.unknown_cost += 1
        else:
            target = self.estimated if priced.estimated else self.actual
            with localcontext() as ctx:
                ctx.prec = MONEY_PRECISION
                target[priced.currency] = (
                    target.get(priced.currency, Decimal(0)) + priced.amount
                )

    def describe_reported_tokens(self, kind: str) -> str:
        key = f"{kind}_tokens"
        reported = self.token_reports[key]
        if not reported:
            return f"{kind.capitalize()} token counts are unavailable."
        description = f"{self.token_subtotal[key]:,} reported {kind} tokens"
        if reported < self.accounted:
            description += f" ({reported} of {self.accounted} records)"
        return description + "."

    def document(self, complete: bool) -> dict[str, Any]:
        calls = self.accounted - self.refused - self.unobserved
        tokens = {}
        for key in (*TOKEN_FIELDS, "uncached_prompt_tokens", "inclusive_output_tokens"):
            subtotal = self.token_subtotal[key] if self.token_reports[key] else None
            known = complete and self.token_reports[key] == calls
            tokens[key] = {
                "known_subtotal": subtotal,
                "complete_total": (self.token_subtotal[key] if known else None),
                "measured_attempts": self.token_reports[key],
            }
        actual = {
            code: format(amount, "f") for code, amount in sorted(self.actual.items())
        }
        estimated = {
            code: format(amount, "f") for code, amount in sorted(self.estimated.items())
        }
        return {
            "dispatch_inventory_complete": complete,
            "dispatched_attempts": calls,
            "preflight_refusals": self.refused,
            "unobserved_dispatch_attempts": self.unobserved,
            "unknown_response_attempts": self.uncertain,
            "tokens": tokens,
            "cost": {
                "actual_known_subtotals": actual,
                "estimated_known_subtotals": estimated,
                "unpriced_observed_attempts": self.unknown_cost,
                "all_attempts_priced": complete and self.unknown_cost == 0,
                "actual_complete_totals": actual
                if complete and not self.unknown_cost and not estimated
                else None,
                "estimated_complete_totals": estimated
                if complete and not self.unknown_cost and not actual
                else None,
            },
        }


def _rollup_counts(row: ProviderUsageObservation) -> dict[str, int | None]:
    counts = row.token_counts()
    counts["inclusive_output_tokens"] = inclusive_completion_tokens(row.tokens)
    prompt, cached = counts["prompt_tokens"], counts["cached_prompt_tokens"]
    counts["uncached_prompt_tokens"] = (
        prompt - cached if prompt is not None and cached is not None else None
    )
    return counts


@dataclass(frozen=True)
class _Price:
    currency: str
    amount: Decimal
    estimated: bool
    rate_effective_at_ms: int | None = None


def _price(
    row: ProviderUsageObservation, rates: ProviderRateTable | None
) -> _Price | None:
    if row.charge is not None:
        return _Price(row.charge.currency, row.charge.amount, False)
    rate = rates.match(row) if rates is not None else None
    amount = rate.estimate(row) if rate is not None else None
    return (
        _Price(rate.currency, amount, True, rate.effective_at_ms)
        if rate is not None and amount is not None
        else None
    )


def summarize_usage(
    journal: UsageJournal,
    sources: Mapping[str, UsageSource],
    expected: Mapping[str, tuple[int | None, bool]],
    *,
    rates: ProviderRateTable | None = None,
) -> dict[str, Any]:
    grouped, incomplete, orphan = journal.observations(sources)
    keys = {*expected, *(s.operation for s in sources.values())}
    operations = {op: _Totals() for op in sorted(keys)}
    total = _Totals()
    stages: dict[str, _Totals] = defaultdict(_Totals)
    retries: dict[str, _Totals] = defaultdict(_Totals)
    routes: dict[tuple[str | None, ...], _Totals] = defaultdict(_Totals)
    applied_rates: set[tuple[str, str, str, int]] = set()
    for source, rows in grouped.items():
        for row in rows:
            route = (
                row.requested_provider,
                row.requested_model,
                row.observed_provider,
                row.observed_model,
            )
            price = _price(row, rates)
            if (
                price is not None
                and price.rate_effective_at_ms is not None
                and row.observed_provider
                and row.observed_model
            ):
                applied_rates.add(
                    (
                        row.observed_provider,
                        row.observed_model,
                        price.currency,
                        price.rate_effective_at_ms,
                    )
                )
            for group in (
                total,
                operations[source.operation],
                stages[row.stage],
                retries[row.retry],
                routes[route],
            ):
                group.add(row, price)
    complete = {
        op: journal.scanned
        and op not in incomplete
        and counts.unobserved == 0
        and expected.get(op) == (counts.accounted, False)
        for op, counts in operations.items()
    }
    full = journal.scanned and not orphan and all(complete.values())
    # A clean, empty authenticated scan and a proven zero-call replay can
    # report zero. An operation with unknown history stays incomplete.
    return {
        "schema": SUMMARY_SCHEMA,
        "repository_id": journal.subject.repository_id,
        "pull_request": journal.subject.pull_request,
        "head_sha": journal.subject.head,
        "operation_id": journal.operation,
        "rate_table_version": rates.version if rates else None,
        "rate_table_sha256": rates.digest() if rates else None,
        "applied_rates": [
            {
                "provider": provider,
                "model": model,
                "currency": currency,
                "effective_at_ms": starts,
            }
            for provider, model, currency, starts in sorted(applied_rates)
        ],
        **total.document(full),
        "orphan_usage": orphan,
        "by_operation": {
            op: {
                **totals.document(complete[op]),
                "unobserved_resource_attempts": max(0, count - totals.accounted)
                if count is not None
                else None,
            }
            for op, totals in operations.items()
            for count, _ in (expected.get(op, (None, True)),)
        },
        "by_stage": {
            key: value.document(full) for key, value in sorted(stages.items())
        },
        "by_retry": {
            key: value.document(full) for key, value in sorted(retries.items())
        },
        "by_route": [
            {
                "requested_provider": route[0],
                "requested_model": route[1],
                "observed_provider": route[2],
                "observed_model": route[3],
                **totals.document(full),
            }
            for route, totals in sorted(
                routes.items(), key=lambda item: tuple(v or "" for v in item[0])
            )
        ],
    }
