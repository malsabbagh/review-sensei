"""Part of the ReviewSensei v6 GitHub-governed recovery engine."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from review_sensei.bounded_evidence import (
    AuthenticatedPart,
    EvidenceReadBudget,
    read_partitioned_evidence,
)
from review_sensei.diff import DiffFileRecord
from review_sensei.errors import ReviewInputError

from ..review_guidance import unsupported_hunk_guidance
from ..v6_finding_history import (
    PriorFinding,
    merge_carried_forward_into_review_body,
    parse_carried_forward_findings,
)
from ..v6_finding_targets import FindingTarget, FindingTargets
from ..v6_fresh_analysis import (
    v6_review_envelope_from_payloads,
)
from ..v6_native_review_placement import place_review_comments
from ..v6_recovery_ledger import (
    MAX_MARKER_ENCODED_BYTES,
    BatchOutputRecord,
    BatchPlanManifestRecord,
    BatchPlanPartRecord,
    BatchPlanRecord,
    ResultManifestRecord,
    ResultPartRecord,
    UnresolvedResultRecord,
    V6LedgerIntegrityError,
    _to_json_compatible,
    canonical_json_dumps,
    canonical_sha256,
    format_v6_record_comment,
    record_to_dict,
)
from ..v6_recovery_ledger import effect_tag as _effect_tag
from ..v6_remaining_review import (
    reconstruct_split_batch_plan,
)
from ..v6_review_details import (
    detail_content_sha256,
)
from ..v6_review_presentation import ReviewStyle, github_review_body
from .ledger_window import (
    _POST_BATCH_CALLS,
    _POST_BATCH_PRIMARY_CALLS,
)
from .models import (
    DEFAULT_MAX_NATIVE_REVIEW_BODY_BYTES,
    RecoveryRequest,
    _default_trusted_digests,
)


def _effective_binding_inputs(
    request: RecoveryRequest, *, pr_head_sha: str
) -> tuple[str, str, str, str, str]:
    base_sha = (
        request.base_sha
        or request.merge_base_sha
        or canonical_sha256(
            {
                "repository": f"{request.owner}/{request.repo}",
                "pull_request": request.pull_request,
                "head_sha": pr_head_sha,
            }
        )[:40]
    )
    merge_base_sha = request.merge_base_sha or base_sha
    inventory_sha256 = request.inventory_sha256 or canonical_sha256(
        {"head_sha": pr_head_sha, "base_sha": merge_base_sha}
    )
    default_policy_digest, default_config_digest = _default_trusted_digests()
    policy_digest = request.policy_digest or default_policy_digest
    configuration_digest = request.configuration_digest or default_config_digest
    return (
        base_sha,
        merge_base_sha,
        inventory_sha256,
        policy_digest,
        configuration_digest,
    )


def _request_has_explicit_inputs(request: RecoveryRequest) -> bool:
    return any(
        val is not None
        for val in (
            request.base_sha,
            request.merge_base_sha,
            request.inventory_sha256,
            request.policy_digest,
            request.configuration_digest,
        )
    )


def _request_input_digest(request: RecoveryRequest, *, pr_head_sha: str) -> str:
    return _bound_input_digest(
        pr_head_sha, _effective_binding_inputs(request, pr_head_sha=pr_head_sha)
    )


def _bound_input_digest(
    pr_head_sha: str, inputs: tuple[str, str, str, str, str]
) -> str:
    base_sha, merge_base_sha, inventory_sha256, policy_digest, configuration_digest = (
        inputs
    )
    return canonical_sha256(
        {
            "base_sha": base_sha,
            "merge_base_sha": merge_base_sha,
            "head_sha": pr_head_sha,
            "inventory_sha256": inventory_sha256,
            "policy_digest": policy_digest,
            "configuration_digest": configuration_digest,
        }
    )[:12]


def _input_binding_tags(
    request: RecoveryRequest, *, pr_head_sha: str
) -> tuple[str, ...]:
    base_sha, merge_base_sha, inventory_sha256, policy_digest, configuration_digest = (
        _effective_binding_inputs(request, pr_head_sha=pr_head_sha)
    )
    return (
        f"v6:base:{base_sha}",
        f"v6:merge_base:{merge_base_sha}",
        f"v6:inventory:{inventory_sha256}",
        f"v6:policy:{policy_digest}",
        f"v6:config:{configuration_digest}",
    )


def _has_exact_result_tags(digests: Sequence[str], expected: Sequence[str]) -> bool:
    """Each binding must appear once, with no conflicting value under its prefix."""
    return all(
        [item for item in digests if item.startswith(tag.rsplit(":", 1)[0] + ":")]
        == [tag]
        for tag in expected
    )


def _split_v6_binding_tags(
    digests: Sequence[str],
) -> tuple[dict[str, str], tuple[str, ...]]:
    binding_map: dict[str, str] = {}
    plain: list[str] = []
    for item in digests:
        if item.startswith((_POST_BATCH_CALLS, _POST_BATCH_PRIMARY_CALLS)):
            continue
        if item.startswith("v6:"):
            parts = item.split(":", 2)
            if len(parts) == 3 and parts[1] in {
                "base",
                "merge_base",
                "inventory",
                "policy",
                "config",
            }:
                binding_map[parts[1]] = parts[2]
                continue
        plain.append(item)
    return binding_map, tuple(plain)


def _result_matches_request_inputs(
    request: RecoveryRequest,
    *,
    required_digests: Sequence[str],
    pr_head_sha: str,
) -> bool:
    stored_tags, _ = _split_v6_binding_tags(required_digests)
    if not stored_tags:
        return True
    base_sha, merge_base_sha, inventory_sha256, policy_digest, configuration_digest = (
        _effective_binding_inputs(request, pr_head_sha=pr_head_sha)
    )
    expected: dict[str, str] = {}
    if request.base_sha is not None:
        expected["base"] = base_sha
    if request.merge_base_sha is not None:
        expected["merge_base"] = merge_base_sha
    if request.inventory_sha256 is not None:
        expected["inventory"] = inventory_sha256
    if request.policy_digest is not None:
        expected["policy"] = policy_digest
    if request.configuration_digest is not None:
        expected["config"] = configuration_digest
    if not expected:
        # Even without explicit overrides, mismatched non-default stored config/policy must fail closed.
        expected = {
            "policy": policy_digest,
            "config": configuration_digest,
        }
    for key, expected_val in expected.items():
        if key in stored_tags and stored_tags[key] != expected_val:
            return False
    return True


def _evidence_binding_for_request(
    request: RecoveryRequest, *, pr_head_sha: str
) -> dict[str, Any]:
    base_sha, _, _, policy_digest, configuration_digest = _effective_binding_inputs(
        request, pr_head_sha=pr_head_sha
    )
    return _evidence_binding(
        repository=f"{request.owner}/{request.repo}",
        repository_id=request.repository_id,
        pull_request=request.pull_request,
        pr_head_sha=pr_head_sha,
        base_sha=base_sha,
        policy_digest=policy_digest,
        configuration_digest=configuration_digest,
        expected_app_id=request.expected_app_id,
    )


def _evidence_binding(
    *,
    repository: str,
    repository_id: int,
    pull_request: int,
    pr_head_sha: str,
    base_sha: str,
    policy_digest: str,
    configuration_digest: str,
    expected_app_id: int | None,
) -> dict[str, Any]:
    producer = (
        f"github-bot:{expected_app_id}"
        if type(expected_app_id) is int and expected_app_id > 0
        else "local-ledger"
    )
    return {
        "repository": repository,
        "repository_id": repository_id,
        "pull_request": pull_request,
        "base_sha": base_sha,
        "head_sha": pr_head_sha,
        "policy_digest": policy_digest,
        "configuration_digest": configuration_digest,
        "generation": 0,
        "producer": producer,
        "purpose": "evidence",
        "schema_version": "1.0",
    }


def _partition_storage_id(idx: int, part_record_id: str) -> str:
    digest = hashlib.sha256(part_record_id.encode("utf-8")).hexdigest()[:48]
    return f"part_{idx:03d}_{digest}"


def _read_partitioned_batch_output(
    output: BatchOutputRecord,
    parts: Sequence[ResultPartRecord],
    request: RecoveryRequest,
    input_digest: str,
    *,
    original_window: tuple[Mapping[str, int], int, int] | None = None,
) -> Mapping[str, Any]:
    """Verify the authenticated batch parts against their plan, manifest and output."""
    return _read_bound_partitioned_batch_output(
        output,
        parts,
        input_digest,
        binding=_evidence_binding_for_request(
            request, pr_head_sha=request.ownership_proof.pr_head_sha
        ),
        original_window=original_window,
    )


def _read_partitioned_batch_output_for_plan(
    output: BatchOutputRecord,
    parts: Sequence[ResultPartRecord],
    plan: BatchPlanRecord,
    *,
    repository: str,
    repository_id: int,
    pull_request: int,
    expected_app_id: int | None,
) -> Mapping[str, Any]:
    """Read reporting evidence with the original verified plan's bindings."""
    return _read_bound_partitioned_batch_output(
        output,
        parts,
        _bound_input_digest(
            plan.pr_head_sha,
            (
                plan.base_sha,
                plan.merge_base_sha,
                plan.inventory_sha256,
                plan.policy_digest,
                plan.configuration_digest,
            ),
        ),
        binding=_evidence_binding(
            repository=repository,
            repository_id=repository_id,
            pull_request=pull_request,
            pr_head_sha=plan.pr_head_sha,
            base_sha=plan.base_sha,
            policy_digest=plan.policy_digest,
            configuration_digest=plan.configuration_digest,
            expected_app_id=expected_app_id,
        ),
    )


def _read_bound_partitioned_batch_output(
    output: BatchOutputRecord,
    parts: Sequence[ResultPartRecord],
    input_digest: str,
    *,
    binding: Mapping[str, Any],
    original_window: tuple[Mapping[str, int], int, int] | None = None,
) -> Mapping[str, Any]:
    _, expected_sha, count = output.summary.split(":", 2)
    expected_count = int(count)
    head = str(binding["head_sha"])
    prefix = f"batch-part:{output.operation_id}:{head[:12]}:{input_digest}:{output.batch_id}:"
    ordered = sorted(
        (
            part
            for part in parts
            if part.operation_id == output.operation_id
            and part.pr_head_sha == head
            and part.payload_sha256 == expected_sha
            and part.record_id.startswith(prefix)
        ),
        key=lambda part: part.part_index,
    )
    if original_window is not None:
        positions, start, end = original_window
        physical = [positions.get(p.record_id, 0) for p in ordered]
        if len(ordered) != sum(
            p.operation_id == output.operation_id and p.record_id.startswith(prefix)
            for p in parts
        ) or not all(
            a < b for a, b in zip((start, *physical), (*physical, end), strict=True)
        ):
            raise ReviewInputError(
                "Batch parts do not precede their originating output"
            )
    if not ordered or len(ordered) != expected_count:
        raise ReviewInputError("missing batch output part(s)")
    documents: dict[str, AuthenticatedPart] = {}
    for index, part in enumerate(ordered):
        if (
            part.part_index != index
            or part.part_count != expected_count
            or part.record_id != f"{prefix}{index:03d}"
            or canonical_sha256(part.part_payload) != part.part_sha256
        ):
            raise ReviewInputError("corrupted batch output part")
        chunk = dict(part.part_payload)
        chunk.pop("_batch_manifest", None)
        documents[_partition_storage_id(index, part.record_id)] = AuthenticatedPart(
            document=_to_json_compatible(chunk), producer=str(binding["producer"])
        )
    manifest = ordered[0].part_payload.get("_batch_manifest")
    if (
        not isinstance(manifest, Mapping)
        or not isinstance(manifest.get("parts"), list)
        or len(manifest["parts"]) != expected_count
    ):
        raise ReviewInputError("missing or incomplete batch output manifest")
    restored = read_partitioned_evidence(
        manifest,
        reader=documents.__getitem__,
        expected_binding=binding,
        budget=EvidenceReadBudget(),
    )
    if (
        not isinstance(restored, Mapping)
        or canonical_sha256(dict(restored)) != expected_sha
    ):
        raise ReviewInputError("batch output digest mismatch")
    return restored


def _reconstruct_partitioned_result(
    *,
    request: RecoveryRequest,
    manifest_rec: ResultManifestRecord,
    result_parts: Sequence[ResultPartRecord],
    comment_ids_by_record_id: Mapping[str, int] | None,
) -> UnresolvedResultRecord:
    expected_binding = _evidence_binding_for_request(
        request, pr_head_sha=manifest_rec.pr_head_sha
    )
    matching_parts = [
        part
        for part in result_parts
        if part.operation_id == manifest_rec.operation_id
        and part.pr_head_sha == manifest_rec.pr_head_sha
        and part.payload_sha256 == manifest_rec.payload_sha256
    ]
    part_counts = Counter(part.record_id for part in matching_parts)
    parts_by_record_id = {part.record_id: part for part in matching_parts}
    manifest_dict = _to_json_compatible(manifest_rec.manifest)
    manifest_parts = (
        manifest_dict.get("parts") if isinstance(manifest_dict, Mapping) else None
    )
    if not isinstance(manifest_parts, list) or len(manifest_parts) != len(
        manifest_rec.part_record_ids
    ):
        raise ReviewInputError(
            "partition manifest parts length mismatch",
            diagnostic="corrupted_pr_unresolved_result_digest",
        )

    storage_to_part: dict[str, ResultPartRecord] = {}
    for idx, (part_rec_id, expected_cid, manifest_part_ref) in enumerate(
        zip(
            manifest_rec.part_record_ids,
            manifest_rec.part_comment_ids,
            manifest_parts,
        )
    ):
        if not isinstance(manifest_part_ref, Mapping):
            raise ReviewInputError(
                "partition manifest entry is not a mapping",
                diagnostic="corrupted_pr_unresolved_result_digest",
            )
        storage_id = manifest_part_ref.get("storage_id")
        part_rec = parts_by_record_id.get(part_rec_id)
        if (
            not isinstance(storage_id, str)
            or part_rec is None
            or part_counts.get(part_rec_id, 0) != 1
        ):
            raise ReviewInputError(
                f"missing or duplicate result part {part_rec_id!r} referenced by manifest",
                diagnostic="corrupted_pr_unresolved_result_digest",
            )
        if part_rec.part_index != idx or part_rec.part_count != len(
            manifest_rec.part_record_ids
        ):
            raise ReviewInputError(
                f"result part {part_rec_id!r} index/count mismatch",
                diagnostic="corrupted_pr_unresolved_result_digest",
            )
        part_payload_plain = _to_json_compatible(part_rec.part_payload)
        if canonical_sha256(part_payload_plain) != part_rec.part_sha256:
            raise ReviewInputError(
                f"result part {part_rec_id!r} SHA-256 mismatch",
                diagnostic="corrupted_pr_unresolved_result_digest",
            )
        if comment_ids_by_record_id is not None:
            observed_cid = comment_ids_by_record_id.get(part_rec_id)
            if observed_cid is not None and observed_cid != expected_cid:
                raise ReviewInputError(
                    f"result part {part_rec_id!r} comment ID mismatch",
                    diagnostic="corrupted_pr_unresolved_result_digest",
                )
        storage_to_part[storage_id] = part_rec

    def _read_part(sid: str) -> AuthenticatedPart:
        part_rec = storage_to_part.get(sid)
        if part_rec is None:
            raise ReviewInputError(
                f"missing storage part {sid!r}",
                diagnostic="corrupted_pr_unresolved_result_digest",
            )
        return AuthenticatedPart(
            document=_to_json_compatible(part_rec.part_payload),
            producer=str(expected_binding["producer"]),
        )

    restored = read_partitioned_evidence(
        manifest_dict,
        reader=_read_part,
        expected_binding=expected_binding,
        budget=EvidenceReadBudget(),
    )
    if not isinstance(restored, Mapping) or not isinstance(
        restored.get("findings_payload"), list
    ):
        raise ReviewInputError(
            "reconstructed partitioned result missing findings_payload list",
            diagnostic="corrupted_pr_unresolved_result_digest",
        )
    restored_findings = tuple(dict(item) for item in restored["findings_payload"])
    if canonical_sha256(restored_findings) != manifest_rec.payload_sha256:
        raise ReviewInputError(
            "reconstructed partitioned findings digest mismatch",
            diagnostic="corrupted_pr_unresolved_result_digest",
        )
    return UnresolvedResultRecord(
        record_id=manifest_rec.record_id,
        operation_id=manifest_rec.operation_id,
        pr_head_sha=manifest_rec.pr_head_sha,
        payload_sha256=manifest_rec.payload_sha256,
        findings_payload=restored_findings,
        required_evidence_digests=manifest_rec.required_evidence_digests,
        artifact_cache_sha256=manifest_rec.artifact_cache_sha256,
    )


def _escaped_json_string_content_bytes(text: str) -> int:
    """Return UTF-8 byte length of ``text`` after JSON string and HTML-comment escaping."""

    escaped = (
        json.dumps(text, ensure_ascii=False, allow_nan=False)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
    )
    return len(escaped.encode("utf-8")) - 2


def _split_json_into_escaped_chunks(
    plan_json: str, *, max_escaped_bytes: int
) -> tuple[str, ...]:
    """Split ``plan_json`` deterministically into substrings bounded after escaping."""

    if max_escaped_bytes < 16:
        raise V6LedgerIntegrityError(
            "insufficient remaining marker budget for batch-plan part chunk",
            diagnostic="v6_marker_too_large",
        )
    if not plan_json:
        return ("",)
    chunks: list[str] = []
    start = 0
    total_len = len(plan_json)
    while start < total_len:
        hi = min(total_len, start + max_escaped_bytes)
        if _escaped_json_string_content_bytes(plan_json[start:hi]) <= max_escaped_bytes:
            best = hi
        else:
            lo = start + 1
            if (
                _escaped_json_string_content_bytes(plan_json[start:lo])
                > max_escaped_bytes
            ):
                raise V6LedgerIntegrityError(
                    "single character exceeded remaining batch-plan marker budget",
                    diagnostic="v6_marker_too_large",
                )
            best = lo
            while lo <= hi:
                mid = (lo + hi) // 2
                if (
                    _escaped_json_string_content_bytes(plan_json[start:mid])
                    <= max_escaped_bytes
                ):
                    best = mid
                    lo = mid + 1
                else:
                    hi = mid - 1
        chunks.append(plan_json[start:best])
        start = best
    return tuple(chunks)


def _split_batch_plan_into_parts(
    plan_rec: BatchPlanRecord,
    *,
    input_digest: str,
) -> tuple[str, tuple[BatchPlanPartRecord, ...], BatchPlanManifestRecord]:
    """Split an oversized ``BatchPlanRecord`` deterministically into bounded parts + manifest."""

    plan_dict = record_to_dict(plan_rec)
    plan_sha256 = canonical_sha256(plan_dict)
    plan_json = canonical_json_dumps(plan_dict)
    part_prefix = (
        f"batch-plan-part:{plan_rec.operation_id}:"
        f"{plan_rec.pr_head_sha[:12]}:{input_digest}"
    )
    probe_part = BatchPlanPartRecord(
        record_id=f"{part_prefix}:999999",
        operation_id=plan_rec.operation_id,
        pr_head_sha=plan_rec.pr_head_sha,
        plan_sha256=plan_sha256,
        part_index=999_998,
        total_parts=999_999,
        part_sha256=canonical_sha256({"chunk": ""}),
        part_payload={"chunk": ""},
    )
    overhead_bytes = len(format_v6_record_comment(probe_part).encode("utf-8"))
    max_escaped_chunk_bytes = MAX_MARKER_ENCODED_BYTES - overhead_bytes - 16
    chunks = _split_json_into_escaped_chunks(
        plan_json, max_escaped_bytes=max_escaped_chunk_bytes
    )
    total_parts = len(chunks)

    parts: list[BatchPlanPartRecord] = []
    for idx, chunk in enumerate(chunks):
        part_payload = {"chunk": chunk}
        part_sha256 = canonical_sha256(part_payload)
        part_rec = BatchPlanPartRecord(
            record_id=f"{part_prefix}:{idx:04d}",
            operation_id=plan_rec.operation_id,
            pr_head_sha=plan_rec.pr_head_sha,
            plan_sha256=plan_sha256,
            part_index=idx,
            total_parts=total_parts,
            part_sha256=part_sha256,
            part_payload=part_payload,
        )
        format_v6_record_comment(part_rec)
        parts.append(part_rec)

    manifest_rec = BatchPlanManifestRecord(
        record_id=(
            f"batch-plan-manifest:{plan_rec.operation_id}:"
            f"{plan_rec.pr_head_sha[:12]}:{input_digest}"
        ),
        operation_id=plan_rec.operation_id,
        base_sha=plan_rec.base_sha,
        merge_base_sha=plan_rec.merge_base_sha,
        pr_head_sha=plan_rec.pr_head_sha,
        inventory_sha256=plan_rec.inventory_sha256,
        policy_digest=plan_rec.policy_digest,
        configuration_digest=plan_rec.configuration_digest,
        max_provider_calls=plan_rec.max_provider_calls,
        primary_call_budget=plan_rec.primary_call_budget,
        provider_call_reserve=plan_rec.provider_call_reserve,
        exclude_prior_findings=plan_rec.exclude_prior_findings,
        plan_sha256=plan_sha256,
        total_parts=total_parts,
        part_record_ids=tuple(part.record_id for part in parts),
        part_sha256s=tuple(part.part_sha256 for part in parts),
        batch_count=len(plan_rec.batches),
    )
    format_v6_record_comment(manifest_rec)
    return plan_sha256, tuple(parts), manifest_rec


_reconstruct_split_batch_plan = reconstruct_split_batch_plan


@dataclass(frozen=True)
class _PlannedDetailComment:
    """Single bounded, deterministically addressable PR issue detail comment."""

    index: int
    operation_id: str
    payload_sha256: str
    content_markdown: str
    posted_body: str
    effect_path: str


_FindingReviewEvent = Literal["COMMENT", "REQUEST_CHANGES"]


@dataclass(frozen=True)
class _PlannedDelivery:
    """Preflighted delivery plan: K>=0 detail comments + 1 bounded native review."""

    detail_comments: tuple[_PlannedDetailComment, ...]
    native_lead_body: str
    native_inline_comments: tuple[Mapping[str, Any], ...]
    payload_sha256: str
    review_event: _FindingReviewEvent


def _utf8_prefix(text: str, max_bytes: int) -> str:
    """Take a byte-bounded prefix, preferring a newline in its latter half."""
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    prefix = raw[: max(0, max_bytes)].decode("utf-8", errors="ignore")
    newline = prefix.rfind("\n")
    return prefix[: newline + 1] if newline > len(prefix) // 2 else prefix


def _utf8_split_chunks(text: str, max_bytes: int) -> list[str]:
    """Split ``text`` losslessly into UTF-8 chunks each at most ``max_bytes``."""

    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive")
    chunks: list[str] = []
    while text:
        chunk = _utf8_prefix(text, max_bytes)
        if not chunk:
            raise ValueError("max_bytes is too small for the next UTF-8 character")
        chunks.append(chunk)
        text = text[len(chunk) :]
    return chunks


def _extract_detail_comment_url(
    payload: Mapping[str, Any] | None,
    *,
    owner: str,
    repo: str,
    pull_request: int,
    comment_id: str | int,
) -> str:
    if isinstance(payload, Mapping):
        raw_url = payload.get("html_url")
        if isinstance(raw_url, str) and raw_url.strip():
            return raw_url.strip()
    return f"https://github.com/{owner}/{repo}/pull/{pull_request}#issuecomment-{comment_id}"


def _format_overflow_finding_section(
    idx: int,
    comment: Mapping[str, Any],
) -> str:
    path = str(comment.get("path") or "<general>")
    line = comment.get("line")
    side = comment.get("side")
    loc = f"`{path}:{line}`" if isinstance(line, int) and line > 0 else f"`{path}`"
    if isinstance(side, str) and side:
        loc = f"{loc} ({side})"
    body = str(comment.get("body") or "").strip()
    return f"### Finding {idx + 1} — {loc}\n\n{body}\n"


def _extract_review_components(
    pr_result: UnresolvedResultRecord,
) -> tuple[str, list[dict[str, Any]], Mapping[str, Any]]:
    findings = pr_result.findings_payload
    envelope = v6_review_envelope_from_payloads(findings)
    if envelope is not None:
        if (
            not isinstance(envelope.get("review_body"), str)
            or not isinstance(envelope.get("comments"), Sequence)
            or isinstance(envelope.get("comments"), (str, bytes, bytearray))
        ):
            raise ReviewInputError(
                "malformed v6 review envelope",
                diagnostic="v6_invalid_review_envelope",
            )
        raw_comments = envelope["comments"]
        if not all(isinstance(c, Mapping) for c in raw_comments):
            raise ReviewInputError(
                "review envelope comments must be JSON objects",
                diagnostic="v6_invalid_review_envelope",
            )
        raw_event = envelope.get("event")
        if raw_event is not None and raw_event != "COMMENT":
            raise ReviewInputError(
                f"v6 pilot publisher forbids non-COMMENT review event {raw_event!r}",
                diagnostic="v6_unsupported_review_event",
            )
        review_body = str(envelope["review_body"]).rstrip()
        raw_carried = envelope.get("carried_forward_findings")
        if isinstance(raw_carried, Sequence) and not isinstance(
            raw_carried, (str, bytes, bytearray)
        ):
            raw_current = envelope.get("findings")
            if not isinstance(raw_current, Sequence) or isinstance(
                raw_current, (str, bytes, bytearray)
            ):
                raw_current = raw_comments
            targets = [
                FindingTarget.for_comment(pf.comment, item)
                for pf, item in parse_carried_forward_findings(raw_carried)
            ]
            for item in raw_current:
                if isinstance(item, Mapping):
                    pf = PriorFinding.from_mapping(item, prior_head_sha="")
                    if pf is not None:
                        targets.append(FindingTarget.for_comment(pf.comment, item))
            review_body = merge_carried_forward_into_review_body(
                review_body,
                [item for item in raw_carried if isinstance(item, Mapping)],
                identifiers=FindingTargets(targets).identifiers(),
            ).rstrip()
        return review_body, [dict(c) for c in raw_comments], envelope

    return (
        f"ReviewSensei recovery publication ({len(findings)} finding(s)).",
        [dict(entry) for entry in findings],
        {},
    )


def _build_detail_comment_bodies(
    sections: Sequence[str],
    *,
    max_content_bytes: int,
) -> list[str]:
    """Pack markdown sections into detail comments <= ``max_content_bytes`` losslessly."""

    if not sections:
        return []
    items: list[str] = []
    for section in sections:
        if len(section.encode("utf-8")) <= max_content_bytes:
            items.append(section)
            continue
        sub_chunks = _utf8_split_chunks(section, max(512, max_content_bytes - 128))
        for part_idx, sub in enumerate(sub_chunks):
            items.append(
                f"_(Continued chunk {part_idx + 1}/{len(sub_chunks)})_\n\n{sub.rstrip()}\n"
            )

    grouped: list[str] = []
    current_parts: list[str] = []
    current_bytes = 0
    for item in items:
        sep = "\n\n---\n\n" if current_parts else ""
        candidate_bytes = len((sep + item).encode("utf-8"))
        if current_parts and current_bytes + candidate_bytes > max_content_bytes:
            grouped.append("\n\n---\n\n".join(current_parts).rstrip())
            current_parts = [item]
            current_bytes = len(item.encode("utf-8"))
        else:
            current_parts.append(item)
            current_bytes += candidate_bytes
    if current_parts:
        grouped.append("\n\n---\n\n".join(current_parts).rstrip())
    return grouped


def _native_review_body_limit(request: RecoveryRequest) -> int:
    return min(
        request.max_native_review_body_bytes, DEFAULT_MAX_NATIVE_REVIEW_BODY_BYTES
    )


_CONTINUATION_NOTE = "\n\n_(Review output exceeded native review limits; full details continue in linked PR detail comment(s) below.)_"


def _detail_content_budget(operation_id: str) -> int:
    marker = _effect_tag(f"{operation_id}:detail:999", "0" * 64)
    return max(1024, MAX_MARKER_ENCODED_BYTES - len(marker.encode("utf-8")) - 64)


def confirmed_continued_review_body(
    record: UnresolvedResultRecord, native_text: str, details: Sequence[str]
) -> str | None:
    """Recover split rows only by proving the writer emitted the complete report.

    The native byte cut and further UTF-8 detail cuts can fall inside a row.
    Guessing the stripped whitespace (or trusting an unseen ledger row) is not
    sufficient. Replay the original packing against the authenticated, ordered
    readback; only surplus, separately delimited overflow sections may follow.
    """
    native, sep, _ = ("\n\n" + native_text).rpartition("\n\n### Detail Comments\n")
    if not sep or not details:
        return None
    native = native.removeprefix("\n\n")
    lead = native.removesuffix(_CONTINUATION_NOTE).rstrip()
    if native == _CONTINUATION_NOTE.strip():
        lead = ""
    raw, comments, envelope = _extract_review_components(record)
    style = ReviewStyle.from_envelope(envelope)
    guidance = unsupported_hunk_guidance(envelope.get("file_inventory"))
    if style is ReviewStyle.PLAIN and guidance:
        raw = f"{guidance}\n\n{raw}"

    def verify(body: str) -> str | None:
        rendered = github_review_body(envelope, body, guidance)
        if not rendered.startswith(lead):
            return None
        remainder = rendered[len(lead) :].lstrip()
        if not remainder:
            return None
        chunks = _build_detail_comment_bodies(
            [f"### Review Body (Continued)\n\n{remainder}\n"],
            max_content_bytes=_detail_content_budget(record.operation_id),
        )
        if len(chunks) > len(details):
            return None
        for index, chunk in enumerate(chunks):
            content = details[index].partition("\n\n")[2]
            if content != chunk and not (
                index == len(chunks) - 1
                and content.startswith((chunk + "\n\n---\n\n", chunk + "\n\n\n---\n\n"))
            ):
                return None
        return rendered

    if verified := verify(raw):
        return verified
    if comments:
        # Placement can append unanchored candidates absent from older summaries.
        # This is only a proposed rendering: every byte must still pass readback.
        unanchored, _, _ = place_review_comments(
            raw,
            comments,
            saved_findings=envelope.get("findings"),
            load_diff_files=None,
            max_inline=0,
            style=style,
        )
        if raw != unanchored:
            return verify(unanchored)
    return None


def _render_native_review_with_detail_links(
    *,
    request: RecoveryRequest,
    lead_body: str,
    inline_comments: Sequence[Mapping[str, Any]],
    payload_sha256: str,
    detail_links: Sequence[tuple[int, str]],
    review_event: str,
) -> dict[str, Any]:
    effect_tag = _effect_tag(request.operation_id, payload_sha256)
    parts: list[str] = []
    cleaned_lead = lead_body.rstrip()
    if cleaned_lead:
        parts.append(cleaned_lead)
    if detail_links:
        total = len(detail_links)
        link_lines = [
            f"- [Detail comment {idx + 1}/{total}]({url})" for idx, url in detail_links
        ]
        parts.append("### Detail Comments\n" + "\n".join(link_lines))
    joined = "\n\n".join(parts).rstrip()
    if effect_tag not in joined.splitlines():
        joined = f"{joined}\n\n{effect_tag}" if joined else effect_tag
    if request.effect_endpoint_id in {"issue_reply", "inline_reply"}:
        return {"body": joined}
    if len(joined.encode("utf-8")) > _native_review_body_limit(request):
        raise ReviewInputError(
            "bounded native review body exceeded max_native_review_body_bytes",
            diagnostic="v6_native_review_too_large",
        )
    return {
        "commit_id": request.ownership_proof.pr_head_sha,
        "event": review_event,
        "body": joined,
        "comments": [dict(c) for c in inline_comments],
    }


def _plan_review_and_detail_comments(
    request: RecoveryRequest,
    *,
    pr_result: UnresolvedResultRecord,
    payload_sha256: str,
    load_diff_files: Callable[[], Mapping[str, DiffFileRecord]] | None = None,
) -> _PlannedDelivery:
    """Partition findings/body into K>=0 bounded detail comments + 1 bounded native review."""

    if request.effect_endpoint_id in {"issue_reply", "inline_reply"}:
        kind = request.effect_endpoint_id
        items = pr_result.findings_payload
        item = items[0] if len(items) == 1 and isinstance(items[0], Mapping) else {}
        source, root, body = (
            item.get("source_id"),
            item.get("root_id"),
            item.get("body"),
        )
        prefix = f"/repos/{request.owner}/{request.repo}"
        target = (
            f"{prefix}/pulls/{request.pull_request}/comments/{root}/replies"
            if kind == "inline_reply"
            else f"{prefix}/issues/{request.pull_request}/comments"
        )
        if (
            item.get("schema") != "reviewsensei:v6:mention-reply:v1"
            or request.effect_kind != kind
            or item.get("kind") != kind
            or type(root) is not int
            or root <= 0
            or type(source) is not int
            or source <= 0
            or request.effect_path != target
            or request.observed_evidence_digests != (item.get("source"),)
            or request.operation_id
            != f"v6:{request.repository_id}:{request.pull_request}:{kind}:{source}"
            or not isinstance(body, str)
            or not body.strip()
            or len(body.encode("utf-8")) > 60_000
        ):
            raise ReviewInputError(
                "reply evidence differs from the authenticated event",
                diagnostic="v6_mention_binding_invalid",
            )
        reassessment = item.get("reassessment")
        targeted = isinstance(reassessment, Mapping) and "target" in reassessment
        if targeted != request.targeted_reassessment:
            raise ReviewInputError(
                "reply target scope differs from the authenticated event",
                diagnostic="v6_reassessment_target_result_unverified",
            )
        fair = isinstance(reassessment, Mapping) and "progress" in reassessment
        if targeted or fair:
            if request.verify_targeted_reassessment is None:
                raise ReviewInputError(
                    "scoped reply verifier is missing",
                    diagnostic="v6_reassessment_queue_unverified"
                    if fair
                    else "v6_reassessment_target_result_unverified",
                )
            request.verify_targeted_reassessment(item)
        return _PlannedDelivery((), body, (), payload_sha256, review_event="COMMENT")
    max_review_bytes = _native_review_body_limit(request)
    max_inline = max(0, request.max_native_review_inline_comments)
    raw_review_body, raw_comments, envelope = _extract_review_components(pr_result)
    style = ReviewStyle.from_envelope(envelope)
    guidance = unsupported_hunk_guidance(envelope.get("file_inventory"))
    if style is ReviewStyle.PLAIN and guidance:
        # Older persisted reviews already included this prefix during placement.
        raw_review_body = f"{guidance}\n\n{raw_review_body}"
    raw_review_body, inline_kept, overflow_comments = place_review_comments(
        raw_review_body,
        raw_comments,
        saved_findings=envelope.get("findings"),
        load_diff_files=load_diff_files
        if pr_result.pr_head_sha == request.ownership_proof.pr_head_sha
        else None,
        max_inline=max_inline,
        style=style,
    )
    raw_review_body = github_review_body(envelope, raw_review_body, guidance)

    effect_tag = _effect_tag(request.operation_id, payload_sha256)
    effect_tag_bytes = len(effect_tag.encode("utf-8"))
    worst_link_len = len(
        f"- [Detail comment 999/999](https://github.com/{request.owner}/{request.repo}/pull/{request.pull_request}#issuecomment-999999999999)\n".encode(
            "utf-8"
        )
    )
    max_detail_content_bytes = _detail_content_budget(request.operation_id)
    issue_comments_path = (
        f"/repos/{request.owner}/{request.repo}/issues/{request.pull_request}/comments"
    )
    head_sha = request.ownership_proof.pr_head_sha

    overflow_sections = [
        _format_overflow_finding_section(idx, c) for idx, c in overflow_comments
    ]

    # Converge lead body prefix + detail comments so final native review fits even with all links.
    continuation_note = _CONTINUATION_NOTE
    note_bytes = len(continuation_note.encode("utf-8"))
    raw_body_bytes = len(raw_review_body.encode("utf-8"))
    estimated_detail_count = len(overflow_sections)
    for _ in range(4):
        links_overhead = (
            len("\n\n### Detail Comments\n".encode("utf-8"))
            + (estimated_detail_count * worst_link_len)
            if estimated_detail_count > 0
            else 0
        )
        separator_bytes = 4 if estimated_detail_count else 2
        lead_budget = (
            max_review_bytes - effect_tag_bytes - links_overhead - separator_bytes
        )
        detail_sections: list[str] = []
        lead_body = raw_review_body
        if raw_body_bytes > lead_budget or (
            overflow_sections and continuation_note not in raw_review_body
        ):
            # The links identify the rest of the report even when the optional
            # continuation note, or the first whole character, cannot fit.
            note = continuation_note if note_bytes <= lead_budget else ""
            prefix = _utf8_prefix(
                raw_review_body, lead_budget - (note_bytes if note else 0)
            )
            lead_body = f"{prefix.rstrip()}{note}" if prefix else note.strip()
            remainder = (
                raw_review_body[len(prefix) :].lstrip() if prefix else raw_review_body
            )
            if remainder:
                detail_sections.append(f"### Review Body (Continued)\n\n{remainder}\n")

        detail_sections.extend(overflow_sections)
        grouped_contents = _build_detail_comment_bodies(
            detail_sections, max_content_bytes=max_detail_content_bytes
        )
        if len(grouped_contents) <= estimated_detail_count:
            break
        estimated_detail_count = len(grouped_contents)

    detail_records: list[_PlannedDetailComment] = []
    total_details = len(grouped_contents)
    for idx, content in enumerate(grouped_contents):
        header = f"## ReviewSensei Detail ({idx + 1}/{total_details})\n\n"
        full_content = f"{header}{content.rstrip()}"
        d_op_id = f"{request.operation_id}:detail:{idx}"
        d_sha = detail_content_sha256(
            parent=request.operation_id,
            head_sha=head_sha,
            index=idx,
            count=total_details,
            content=full_content,
        )
        d_tag = _effect_tag(d_op_id, d_sha)
        posted_body = f"{full_content}\n\n{d_tag}"
        if len(posted_body.encode("utf-8")) > MAX_MARKER_ENCODED_BYTES:
            raise ReviewInputError(
                f"detail comment {idx} exceeded 65536 byte ceiling after splitting",
                diagnostic="v6_detail_comment_too_large",
            )
        detail_records.append(
            _PlannedDetailComment(
                index=idx,
                operation_id=d_op_id,
                payload_sha256=d_sha,
                content_markdown=full_content,
                posted_body=posted_body,
                effect_path=issue_comments_path,
            )
        )

    # Verify worst-case native review payload strictly respects bounds upfront.
    review_event: _FindingReviewEvent = (
        "REQUEST_CHANGES"
        if request.effect_kind == "pr_review_publish"
        and request.effect_endpoint_id == "pr_review_publish"
        and request.requests_changes is not None
        and request.requests_changes(pr_result, request.review_plan)
        else "COMMENT"
    )
    worst_links = [
        (
            d.index,
            f"https://github.com/{request.owner}/{request.repo}/pull/{request.pull_request}#issuecomment-999999999999",
        )
        for d in detail_records
    ]
    _render_native_review_with_detail_links(
        request=request,
        lead_body=lead_body,
        inline_comments=inline_kept,
        payload_sha256=payload_sha256,
        detail_links=worst_links,
        review_event=review_event,
    )
    if len(inline_kept) > request.max_native_review_inline_comments:
        raise ReviewInputError(
            "bounded native COMMENT review exceeded max_native_review_inline_comments",
            diagnostic="v6_native_review_too_many_comments",
        )

    return _PlannedDelivery(
        detail_comments=tuple(detail_records),
        native_lead_body=lead_body,
        native_inline_comments=tuple(inline_kept),
        payload_sha256=payload_sha256,
        review_event=review_event,
    )


def _build_review_effect_payload(
    request: RecoveryRequest,
    *,
    pr_result: UnresolvedResultRecord,
    payload_sha256: str,
    detail_links: Sequence[tuple[int, str]] = (),
) -> dict[str, Any]:
    """Validate the result and build a bounded GitHub finding review or reply."""

    planned = _plan_review_and_detail_comments(
        request,
        pr_result=pr_result,
        payload_sha256=payload_sha256,
    )
    effective_links = detail_links
    if planned.detail_comments and not effective_links:
        effective_links = tuple(
            (
                d.index,
                _extract_detail_comment_url(
                    None,
                    owner=request.owner,
                    repo=request.repo,
                    pull_request=request.pull_request,
                    comment_id=0,
                ),
            )
            for d in planned.detail_comments
        )
    return _render_native_review_with_detail_links(
        request=request,
        lead_body=planned.native_lead_body,
        inline_comments=planned.native_inline_comments,
        payload_sha256=payload_sha256,
        detail_links=effective_links,
        review_event=planned.review_event,
    )


def _definitive_rejection_diagnostic(status: int, body: Any = None) -> str:
    if status == 413:
        return "github_native_review_size_refused"
    if status == 422 and body is not None:
        text = str(body).lower()
        if any(
            token in text
            for token in (
                "too large",
                "exceed",
                "size",
                "limit",
                "length",
                "characters",
                "bytes",
                "maximum",
            )
        ):
            return "github_native_review_size_refused"
    return f"definitive_github_rejection_{status}"
