"""Opt-in hosted v6 delivery-integrity seam (#864).

Joins exact v6 pull-request ``base_sha`` / ``head_sha`` identity, Git diff-tree
inventory, native ReviewSensei review/check receipts (explicitly distinct from
CI checks), and an optional trusted delivery contract into
``assess_delivery_integrity``.

Default v6 reviews without a delivery contract remain completely unchanged.

NOTE: ``V6DeliveryIntegrityCoordinator`` maintains an **in-memory single-process
reference cache only**. It is not durable across process restarts or concurrent
workers. Production callers MUST supply durable ledger reconciliation and
writer fencing before enabling automated writes.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

from review_sensei.delivery_integrity import (
    DIFF_TREE_INVENTORY_SCHEMA,
    DIFF_TREE_INVENTORY_SCHEMA_NAME,
    assess_delivery_integrity,
    build_delivery_integrity_receipt,
    build_git_diff_tree_inventory,
    replay_delivery_integrity_assessment,
)
from review_sensei.errors import ReviewInputError
from review_sensei.models import ReviewComment, ReviewResult
from review_sensei.schemas import validate_public_document

from .v6_credential_matrix import (
    CredentialKind,
    GitHubEventKind,
    RepositoryVisibility,
)

PublicationKey = tuple[str, int, str, str]

_HEX_40 = re.compile(r"^[0-9a-f]{40}$")
_ZERO_OID = "0" * 40
_GITHUB_COMPARE_FILE_CAP = 300
_GITHUB_STATUS_MAP: dict[str, str] = {
    "added": "A",
    "modified": "M",
    "removed": "D",
    "renamed": "R",
    "copied": "C",
    "changed": "M",
}


def _canonical_sha256(value: object) -> str:
    raw = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _is_hex40(value: object) -> bool:
    return isinstance(value, str) and bool(_HEX_40.match(value))


def _is_reviewsensei_check_run(
    run: Mapping[str, Any],
    *,
    expected_app_id: int | None,
) -> bool:
    app = run.get("app")
    app_id = app.get("id") if isinstance(app, Mapping) else None
    if expected_app_id is not None:
        return (
            isinstance(app_id, int)
            and not isinstance(app_id, bool)
            and app_id == expected_app_id
        )
    app_slug = app.get("slug") if isinstance(app, Mapping) else None
    if isinstance(app_slug, str):
        normalized_slug = app_slug.strip().lower()
        if normalized_slug in {"reviewsensei", "review-sensei"}:
            return True
    raw_name = run.get("name")
    if isinstance(raw_name, str) and raw_name.strip().lower() == "reviewsensei":
        return True
    return False


def _fetch_git_tree_blobs(
    *,
    dual_client: Any,
    owner: str,
    repo: str,
    commit_sha: str,
    event: GitHubEventKind,
    visibility: RepositoryVisibility,
    granted_scopes: Collection[str],
    label: str,
) -> tuple[str, dict[str, tuple[str, str]]]:
    """Fetch commit tree SHA and complete ``{path: (mode, oid)}`` blob map."""
    commit_resp = dual_client.execute(
        "git_commit",
        method="GET",
        path=f"/repos/{owner}/{repo}/git/commits/{commit_sha}",
        event=event,
        visibility=visibility,
        granted_scopes=granted_scopes,
        credential_kind=CredentialKind.WORKFLOW_GITHUB_TOKEN,
    )
    tree_sha = (
        commit_resp.body.get("tree", {}).get("sha")
        if commit_resp.status == 200
        and isinstance(commit_resp.body, Mapping)
        and isinstance(commit_resp.body.get("tree"), Mapping)
        else None
    )
    if not _is_hex40(tree_sha):
        raise ReviewInputError(
            f"failed to resolve 40-char {label} tree SHA for delivery integrity",
            diagnostic="v6_delivery_integrity_incomplete_inventory",
        )
    assert isinstance(tree_sha, str)
    tree_resp = dual_client.execute(
        "git_tree",
        method="GET",
        path=f"/repos/{owner}/{repo}/git/trees/{tree_sha}?recursive=1",
        event=event,
        visibility=visibility,
        granted_scopes=granted_scopes,
        credential_kind=CredentialKind.WORKFLOW_GITHUB_TOKEN,
    )
    if tree_resp.status != 200 or not isinstance(tree_resp.body, Mapping):
        raise ReviewInputError(
            f"failed to fetch recursive {label} git tree (HTTP {tree_resp.status})",
            diagnostic="v6_delivery_integrity_incomplete_inventory",
        )
    if tree_resp.body.get("truncated") is not False:
        raise ReviewInputError(
            f"recursive {label} git tree is truncated or missing truncated=false",
            diagnostic="v6_delivery_integrity_incomplete_inventory",
        )
    raw_entries = tree_resp.body.get("tree")
    if not isinstance(raw_entries, list):
        raise ReviewInputError(
            f"recursive {label} git tree missing tree list",
            diagnostic="v6_delivery_integrity_incomplete_inventory",
        )
    blobs: dict[str, tuple[str, str]] = {}
    for item in raw_entries:
        if not isinstance(item, Mapping):
            raise ReviewInputError(
                f"{label} git tree entry is not an object",
                diagnostic="v6_delivery_integrity_incomplete_inventory",
            )
        item_type = item.get("type")
        if item_type == "tree":
            continue
        item_path = item.get("path")
        item_mode = item.get("mode")
        item_sha = item.get("sha")
        if (
            not isinstance(item_path, str)
            or not item_path
            or not isinstance(item_mode, str)
            or not re.fullmatch(r"[0-7]{6}", item_mode)
            or not isinstance(item_sha, str)
            or not _is_hex40(item_sha)
        ):
            raise ReviewInputError(
                f"{label} git tree entry has invalid path/mode/sha",
                diagnostic="v6_delivery_integrity_incomplete_inventory",
            )
        blobs[item_path] = (item_mode, item_sha)
    return tree_sha, blobs


def build_github_api_diff_tree_inventory(
    *,
    dual_client: Any,
    owner: str,
    repo: str,
    pull_number: int,
    base_sha: str,
    head_sha: str,
    event: GitHubEventKind,
    visibility: RepositoryVisibility,
    granted_scopes: Collection[str],
) -> dict[str, Any]:
    """Build a ``sensei.review.diff-tree-inventory/1.0`` via read-only GitHub API.

    Fetches real recursive Git trees for both ``merge_base_sha`` and ``head_sha``
    alongside compare metadata/diff so ``old_mode``, ``new_mode``, ``old_oid``,
    ``new_oid``, ``mode_changed``, ``type_changed``, and ``content_changed`` are
    derived from actual Git objects without checking out PR head code. Fails
    closed on head mismatch, truncated trees/compare, or unsupported status.
    """
    if not _is_hex40(base_sha) or not _is_hex40(head_sha):
        raise ReviewInputError(
            "hosted delivery integrity requires 40-char hex base_sha and head_sha",
            diagnostic="v6_delivery_integrity_subject_mismatch",
        )

    pr_resp = dual_client.execute(
        "pr_metadata",
        method="GET",
        path=f"/repos/{owner}/{repo}/pulls/{pull_number}",
        event=event,
        visibility=visibility,
        granted_scopes=granted_scopes,
        credential_kind=CredentialKind.WORKFLOW_GITHUB_TOKEN,
    )
    if pr_resp.status != 200 or not isinstance(pr_resp.body, Mapping):
        raise ReviewInputError(
            f"failed to fetch PR metadata for delivery integrity (HTTP {pr_resp.status})",
            diagnostic="v6_delivery_integrity_incomplete_inventory",
        )
    live_base = (
        pr_resp.body.get("base", {}).get("sha")
        if isinstance(pr_resp.body.get("base"), Mapping)
        else None
    )
    live_head = (
        pr_resp.body.get("head", {}).get("sha")
        if isinstance(pr_resp.body.get("head"), Mapping)
        else None
    )
    if live_base != base_sha or live_head != head_sha:
        raise ReviewInputError(
            "live PR base/head differs from delivery-integrity subject",
            diagnostic="v6_delivery_integrity_head_mismatch",
        )
    expected_changed_files = pr_resp.body.get("changed_files")
    if (
        not isinstance(expected_changed_files, int)
        or isinstance(expected_changed_files, bool)
        or expected_changed_files < 0
    ):
        raise ReviewInputError(
            "PR metadata missing integer changed_files count",
            diagnostic="v6_delivery_integrity_incomplete_inventory",
        )

    compare_resp = dual_client.execute(
        "pr_compare",
        method="GET",
        path=f"/repos/{owner}/{repo}/compare/{base_sha}...{head_sha}",
        event=event,
        visibility=visibility,
        granted_scopes=granted_scopes,
        credential_kind=CredentialKind.WORKFLOW_GITHUB_TOKEN,
    )
    if compare_resp.status != 200 or not isinstance(compare_resp.body, Mapping):
        raise ReviewInputError(
            f"failed to fetch PR compare metadata (HTTP {compare_resp.status})",
            diagnostic="v6_delivery_integrity_incomplete_inventory",
        )
    merge_base_sha = (
        compare_resp.body.get("merge_base_commit", {}).get("sha")
        if isinstance(compare_resp.body.get("merge_base_commit"), Mapping)
        else None
    )
    raw_files = compare_resp.body.get("files")
    if not _is_hex40(merge_base_sha) or not isinstance(raw_files, list):
        raise ReviewInputError(
            "PR compare response missing merge_base_commit or files list",
            diagnostic="v6_delivery_integrity_incomplete_inventory",
        )
    assert isinstance(merge_base_sha, str)
    if len(raw_files) > _GITHUB_COMPARE_FILE_CAP or (
        len(raw_files) == _GITHUB_COMPARE_FILE_CAP
        and expected_changed_files > _GITHUB_COMPARE_FILE_CAP
    ):
        raise ReviewInputError(
            "PR compare file list reached GitHub REST cap; inventory may be truncated",
            diagnostic="v6_delivery_integrity_incomplete_inventory",
        )
    if len(raw_files) != expected_changed_files:
        raise ReviewInputError(
            f"PR compare file count ({len(raw_files)}) != PR changed_files ({expected_changed_files})",
            diagnostic="v6_delivery_integrity_incomplete_inventory",
        )

    _, base_blobs = _fetch_git_tree_blobs(
        dual_client=dual_client,
        owner=owner,
        repo=repo,
        commit_sha=merge_base_sha,
        event=event,
        visibility=visibility,
        granted_scopes=granted_scopes,
        label="merge-base",
    )
    head_tree_sha, head_blobs = _fetch_git_tree_blobs(
        dual_client=dual_client,
        owner=owner,
        repo=repo,
        commit_sha=head_sha,
        event=event,
        visibility=visibility,
        granted_scopes=granted_scopes,
        label="head",
    )

    diff_resp = dual_client.execute(
        "pr_compare",
        method="GET",
        path=f"/repos/{owner}/{repo}/compare/{base_sha}...{head_sha}",
        event=event,
        visibility=visibility,
        granted_scopes=granted_scopes,
        credential_kind=CredentialKind.WORKFLOW_GITHUB_TOKEN,
        headers={"Accept": "application/vnd.github.v3.diff"},
    )
    if diff_resp.status != 200 or not isinstance(diff_resp.body, (str, bytes)):
        raise ReviewInputError(
            f"failed to fetch PR compare unified diff (HTTP {diff_resp.status})",
            diagnostic="v6_delivery_integrity_incomplete_inventory",
        )
    diff_bytes = (
        diff_resp.body
        if isinstance(diff_resp.body, bytes)
        else diff_resp.body.encode("utf-8")
    )
    diff_sha256 = hashlib.sha256(diff_bytes).hexdigest()

    def _entry_type(mode: str) -> str:
        if mode == "120000":
            return "symlink"
        if mode == "160000":
            return "gitlink"
        return "file"

    entries: list[dict[str, Any]] = []
    for item in raw_files:
        if not isinstance(item, Mapping):
            raise ReviewInputError(
                "PR compare file entry is not an object",
                diagnostic="v6_delivery_integrity_incomplete_inventory",
            )
        raw_status = item.get("status")
        status = (
            _GITHUB_STATUS_MAP.get(raw_status) if isinstance(raw_status, str) else None
        )
        if status is None:
            raise ReviewInputError(
                f"PR compare file entry has unsupported status {raw_status!r}",
                diagnostic="v6_delivery_integrity_incomplete_inventory",
            )
        filename = item.get("filename")
        prev_filename = item.get("previous_filename")
        if not isinstance(filename, str) or not filename:
            raise ReviewInputError(
                "PR compare file entry missing filename",
                diagnostic="v6_delivery_integrity_incomplete_inventory",
            )
        if status in {"R", "C"} and (
            not isinstance(prev_filename, str) or not prev_filename
        ):
            raise ReviewInputError(
                "PR compare rename/copy entry missing previous_filename",
                diagnostic="v6_delivery_integrity_incomplete_inventory",
            )
        old_path = (
            filename
            if status == "D"
            else (
                prev_filename
                if status in {"R", "C"}
                else (filename if status == "M" else None)
            )
        )
        new_path = None if status == "D" else filename

        old_entry = base_blobs.get(old_path) if old_path is not None else None
        new_entry = head_blobs.get(new_path) if new_path is not None else None
        if old_path is not None and old_entry is None:
            raise ReviewInputError(
                f"merge-base tree missing entry for {old_path!r}",
                diagnostic="v6_delivery_integrity_incomplete_inventory",
            )
        if new_path is not None and new_entry is None:
            raise ReviewInputError(
                f"head tree missing entry for {new_path!r}",
                diagnostic="v6_delivery_integrity_incomplete_inventory",
            )

        old_mode, old_oid = (
            old_entry if old_entry is not None else ("000000", _ZERO_OID)
        )
        new_mode, new_oid = (
            new_entry if new_entry is not None else ("000000", _ZERO_OID)
        )
        raw_oid = item.get("sha")
        if new_path is not None and _is_hex40(raw_oid) and raw_oid != new_oid:
            raise ReviewInputError(
                f"compare SHA disagrees with head tree blob for {new_path!r}",
                diagnostic="v6_delivery_integrity_incomplete_inventory",
            )

        type_changed = (
            old_entry is not None
            and new_entry is not None
            and _entry_type(old_mode) != _entry_type(new_mode)
        )
        mode_changed = (
            old_entry is not None and new_entry is not None and old_mode != new_mode
        )
        content_changed = old_oid != new_oid
        effective_status = "T" if status == "M" and type_changed else status
        entries.append(
            {
                "status": effective_status,
                "old_mode": old_mode,
                "new_mode": new_mode,
                "old_oid": old_oid,
                "new_oid": new_oid,
                "old_path": old_path,
                "new_path": new_path,
                "similarity": None,
                "mode_changed": mode_changed,
                "type_changed": type_changed,
                "content_changed": content_changed,
            }
        )

    entries.sort(key=lambda e: (e["new_path"] or "", e["old_path"] or "", e["status"]))
    body: dict[str, Any] = {
        "schema": DIFF_TREE_INVENTORY_SCHEMA,
        "base_sha": base_sha,
        "merge_base_sha": merge_base_sha,
        "head_sha": head_sha,
        "head_tree_sha": head_tree_sha,
        "diff_sha256": diff_sha256,
        "entries": entries,
        "working_tree_observed": False,
        "uncommitted_entries": [],
    }
    inventory: dict[str, Any] = {
        **body,
        "inventory_sha256": _canonical_sha256(body),
    }
    validate_public_document(inventory, DIFF_TREE_INVENTORY_SCHEMA_NAME)
    return inventory


def fetch_github_ci_receipts(
    *,
    dual_client: Any,
    owner: str,
    repo: str,
    head_sha: str,
    event: GitHubEventKind,
    visibility: RepositoryVisibility,
    granted_scopes: Collection[str],
    expected_app_id: int | None = None,
    max_pages: int = 10,
) -> tuple[dict[str, Any], ...]:
    """Fetch independent CI check runs for ``head_sha``.

    Explicitly excludes ReviewSensei's own check runs using ``expected_app_id``
    (never matching attacker-controlled app-slug substrings when
    ``expected_app_id`` is set). Does not emit a self-asserted
    ``authenticated: True`` flag; downstream callers rely on the read-only
    GitHub API channel itself. Fails closed on pagination truncation or
    unreadable responses.
    """
    repository = f"{owner}/{repo}"
    collected: list[Mapping[str, Any]] = []
    total_count: int | None = None
    for page in range(1, max_pages + 1):
        resp = dual_client.execute(
            "check_runs_and_suites",
            method="GET",
            path=f"/repos/{owner}/{repo}/commits/{head_sha}/check-runs?filter=all&per_page=100&page={page}",
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            credential_kind=CredentialKind.WORKFLOW_GITHUB_TOKEN,
        )
        if resp.status != 200 or not isinstance(resp.body, Mapping):
            raise ReviewInputError(
                f"failed to fetch commit check-runs for delivery integrity (HTTP {resp.status})",
                diagnostic="v6_delivery_integrity_incomplete_ci_receipts",
            )
        page_total = resp.body.get("total_count")
        runs = resp.body.get("check_runs")
        if (
            not isinstance(page_total, int)
            or isinstance(page_total, bool)
            or page_total < 0
            or not isinstance(runs, list)
        ):
            raise ReviewInputError(
                "commit check-runs response is missing total_count or check_runs list",
                diagnostic="v6_delivery_integrity_incomplete_ci_receipts",
            )
        if total_count is None:
            total_count = page_total
        for item in runs:
            if not isinstance(item, Mapping):
                raise ReviewInputError(
                    "commit check-run item is not an object",
                    diagnostic="v6_delivery_integrity_incomplete_ci_receipts",
                )
            collected.append(item)
        if len(collected) >= total_count or not runs:
            break

    if total_count is None or len(collected) < total_count:
        raise ReviewInputError(
            f"commit check-runs inventory truncated ({len(collected)} < {total_count})",
            diagnostic="v6_delivery_integrity_incomplete_ci_receipts",
        )

    receipts: list[dict[str, Any]] = []
    for run in collected:
        if run.get("head_sha") != head_sha:
            continue
        if _is_reviewsensei_check_run(run, expected_app_id=expected_app_id):
            continue
        raw_name = run.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            raise ReviewInputError(
                "commit check-run entry missing non-empty name",
                diagnostic="v6_delivery_integrity_incomplete_ci_receipts",
            )
        name = raw_name.strip()
        run_id = run.get("id")
        receipts.append(
            {
                "check_id": name,
                "name": name,
                "repository": repository,
                "head_sha": head_sha,
                "status": run.get("status"),
                "conclusion": run.get("conclusion"),
                "check_run_id": run_id if isinstance(run_id, int) else None,
                "receipt_ref": (
                    f"github:check-run:{run_id}"
                    if isinstance(run_id, int)
                    else f"github:check-run:{name}"
                ),
            }
        )
    return tuple(receipts)


def merge_ci_receipts(
    *,
    caller_receipts: Sequence[Mapping[str, Any]],
    fetched_receipts: Sequence[Mapping[str, Any]],
) -> tuple[Mapping[str, Any], ...]:
    """Deduplicate CI receipts, preferring API-fetched entries over caller inputs.

    Matches strictly on integer ``check_run_id``, falling back to ``receipt_ref``
    only when neither side carries a ``check_run_id``. Never deduplicates solely
    on display name (``check_id``). Drops caller-supplied receipts that claim an
    integer ``check_run_id`` absent from the authoritative API-fetched list.
    """
    fetched_run_ids: set[int] = set()
    fetched_refs_no_id: set[str] = set()
    for item in fetched_receipts:
        run_id = item.get("check_run_id")
        if isinstance(run_id, int) and not isinstance(run_id, bool):
            fetched_run_ids.add(run_id)
        else:
            ref = item.get("receipt_ref")
            if isinstance(ref, str) and ref:
                fetched_refs_no_id.add(ref)

    merged: list[Mapping[str, Any]] = list(fetched_receipts)
    for item in caller_receipts:
        run_id = item.get("check_run_id")
        if isinstance(run_id, int) and not isinstance(run_id, bool):
            # API check-run list is authoritative for GitHub check_run_ids on
            # head_sha: drop duplicates and fabricated/unfetched run IDs.
            continue
        ref = item.get("receipt_ref")
        if isinstance(ref, str) and ref in fetched_refs_no_id:
            continue
        merged.append(item)
    return tuple(merged)


def _input_fingerprint(
    *,
    repository: str,
    pr_number: int,
    base_sha: str,
    head_sha: str,
    inventory: Mapping[str, Any],
    contract: Mapping[str, Any],
    claims: Sequence[Mapping[str, Any]],
    ci_receipts: Sequence[Mapping[str, Any]],
    qa_receipts: Sequence[Mapping[str, Any]],
    review_receipt: Mapping[str, Any] | None,
    pstack_receipts: Sequence[Mapping[str, Any]],
) -> str:
    payload = {
        "repository": repository,
        "pr_number": pr_number,
        "base_sha": base_sha,
        "head_sha": head_sha,
        "inventory": dict(inventory),
        "contract": dict(contract),
        "claims": list(claims),
        "ci_receipts": list(ci_receipts),
        "qa_receipts": list(qa_receipts),
        "review_receipt": dict(review_receipt) if review_receipt is not None else None,
        "pstack_receipts": list(pstack_receipts),
    }
    raw = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class V6DeliveryIntegrityCoordinator:
    """Single-process reference coordinator around ``assess_delivery_integrity``.

    Caches computed assessments, stage receipts, and publication records in
    memory only. Production hosted deployments must back idempotency and writer
    ownership with durable ledger reconciliation and fencing.
    """

    def __init__(self) -> None:
        self._publications: dict[PublicationKey, dict[str, Any]] = {}
        self._receipts: dict[PublicationKey, dict[str, Any]] = {}
        self._assessments: dict[PublicationKey, dict[str, Any]] = {}
        self._input_keys: dict[str, PublicationKey] = {}

    def publication_key(
        self,
        *,
        repository: str,
        pr_number: int,
        head_sha: str,
        assessment_sha256: str,
    ) -> PublicationKey:
        return (repository, pr_number, head_sha, assessment_sha256)

    def get_publication(self, key: PublicationKey) -> dict[str, Any] | None:
        record = self._publications.get(key)
        return dict(record) if record is not None else None

    def assess_and_publish(
        self,
        *,
        repository: str,
        pr_number: int,
        base_sha: str,
        head_sha: str,
        repo_path: Path | None = None,
        inventory: Mapping[str, Any] | None = None,
        contract: Mapping[str, Any] | None = None,
        claims: Sequence[Mapping[str, Any]] = (),
        ci_receipts: Sequence[Mapping[str, Any]] = (),
        qa_receipts: Sequence[Mapping[str, Any]] = (),
        review_receipt: Mapping[str, Any] | None = None,
        pstack_receipts: Sequence[Mapping[str, Any]] = (),
        publish_fn: Callable[[dict[str, Any]], Mapping[str, Any]] | None = None,
        include_working_tree: bool = False,
    ) -> dict[str, Any]:
        """Run optional v6 delivery-integrity assessment with idempotent replay.

        When ``contract`` is ``None``, returns ``{"enabled": False}`` without
        mutating or calling anything so default v6 reviews remain unchanged.
        """
        if contract is None:
            return {
                "enabled": False,
                "published": False,
                "replayed": False,
                "duplicate_publications": 0,
                "calls": 0,
            }

        if repo_path is None:
            raise ReviewInputError(
                "hosted v6 delivery integrity requires repo_path to verify inventory against Git"
            )
        recomputed = build_git_diff_tree_inventory(
            repo_path,
            base_sha=base_sha,
            head_sha=head_sha,
            include_working_tree=bool(
                include_working_tree
                or (inventory is not None and inventory.get("working_tree_observed"))
            ),
        )
        if inventory is not None:
            for field in (
                "base_sha",
                "merge_base_sha",
                "head_sha",
                "head_tree_sha",
                "diff_sha256",
                "entries",
                "uncommitted_entries",
                "working_tree_observed",
                "inventory_sha256",
            ):
                if inventory.get(field) != recomputed.get(field):
                    raise ReviewInputError(
                        f"supplied inventory field {field!r} does not match recomputed Git diff-tree inventory"
                    )
        resolved_inventory: Mapping[str, Any] = recomputed

        if resolved_inventory["base_sha"] != base_sha:
            raise ReviewInputError(
                f"v6 base_sha {base_sha!r} does not match inventory base_sha "
                f"{resolved_inventory['base_sha']!r}"
            )
        if resolved_inventory["head_sha"] != head_sha:
            raise ReviewInputError(
                f"v6 head_sha {head_sha!r} does not match inventory head_sha "
                f"{resolved_inventory['head_sha']!r}"
            )
        if contract.get("subject", {}).get("repository") != repository:
            raise ReviewInputError(
                f"v6 repository {repository!r} does not match contract repository"
            )

        fingerprint = _input_fingerprint(
            repository=repository,
            pr_number=pr_number,
            base_sha=base_sha,
            head_sha=head_sha,
            inventory=resolved_inventory,
            contract=contract,
            claims=claims,
            ci_receipts=ci_receipts,
            qa_receipts=qa_receipts,
            review_receipt=review_receipt,
            pstack_receipts=pstack_receipts,
        )
        cached_key = self._input_keys.get(fingerprint)
        if cached_key is not None and cached_key in self._assessments:
            key = cached_key
            assessment = self._assessments[key]
            receipt = self._receipts[key]
        else:
            assessment = assess_delivery_integrity(
                contract=contract,
                inventory=resolved_inventory,
                claims=claims,
                ci_receipts=ci_receipts,
                qa_receipts=qa_receipts,
                review_receipt=review_receipt,
                pstack_receipts=pstack_receipts,
            )
            assessment_sha = assessment["subject"]["assessment_sha256"]
            key = self.publication_key(
                repository=repository,
                pr_number=pr_number,
                head_sha=head_sha,
                assessment_sha256=assessment_sha,
            )
            receipt = build_delivery_integrity_receipt(
                assessment,
                operation_id=f"v6:{repository}:{pr_number}:{head_sha}:delivery-integrity",
                attempt_id="attempt-1",
            )
            self._assessments[key] = assessment
            self._receipts[key] = dict(receipt)
            self._input_keys[fingerprint] = key
            if publish_fn is None:
                return {
                    "enabled": True,
                    "assessment": assessment,
                    "stage_receipt": dict(receipt),
                    "publication": None,
                    "replayed": False,
                    "published": False,
                    "duplicate_publications": 0,
                    "calls": 0,
                }

        existing_pub = self._publications.get(key)
        existing_receipt = self._receipts[key]
        if existing_pub is not None:
            if existing_pub.get("head_sha") != head_sha:
                raise ReviewInputError(
                    "cached publication head_sha does not match requested head_sha"
                )
            replay_info = replay_delivery_integrity_assessment(
                assessment,
                existing_receipt,
                expected_head_sha=head_sha,
                prior_publication=existing_pub,
            )
            return {
                "enabled": True,
                "assessment": assessment,
                "stage_receipt": dict(existing_receipt),
                "publication": dict(existing_pub),
                "replayed": True,
                "published": False,
                "duplicate_publications": replay_info["duplicate_publications"],
                "calls": replay_info["calls"],
            }

        if publish_fn is None:
            replay_info = replay_delivery_integrity_assessment(
                assessment,
                existing_receipt,
                expected_head_sha=head_sha,
            )
            return {
                "enabled": True,
                "assessment": assessment,
                "stage_receipt": dict(existing_receipt),
                "publication": None,
                "replayed": True,
                "published": False,
                "duplicate_publications": replay_info["duplicate_publications"],
                "calls": replay_info["calls"],
            }

        raw_pub = publish_fn(assessment)
        publication = {
            "repository": repository,
            "pr_number": pr_number,
            "head_sha": head_sha,
            "assessment_sha256": assessment["subject"]["assessment_sha256"],
            "review_id": raw_pub.get("review_id"),
            "check_run_id": raw_pub.get("check_run_id"),
        }
        self._publications[key] = dict(publication)

        return {
            "enabled": True,
            "assessment": assessment,
            "stage_receipt": dict(existing_receipt),
            "publication": publication,
            "replayed": False,
            "published": True,
            "duplicate_publications": 0,
            "calls": 0,
        }


def run_v6_delivery_integrity(
    *,
    repository: str,
    pr_number: int,
    base_sha: str,
    head_sha: str,
    repo_path: Path | None = None,
    inventory: Mapping[str, Any] | None = None,
    contract: Mapping[str, Any] | None = None,
    claims: Sequence[Mapping[str, Any]] = (),
    ci_receipts: Sequence[Mapping[str, Any]] = (),
    qa_receipts: Sequence[Mapping[str, Any]] = (),
    review_receipt: Mapping[str, Any] | None = None,
    pstack_receipts: Sequence[Mapping[str, Any]] = (),
    coordinator: V6DeliveryIntegrityCoordinator | None = None,
    publish_fn: Callable[[dict[str, Any]], Mapping[str, Any]] | None = None,
    include_working_tree: bool = False,
) -> dict[str, Any]:
    """Convenience entrypoint for the opt-in hosted v6 delivery-integrity seam."""
    active = (
        coordinator if coordinator is not None else V6DeliveryIntegrityCoordinator()
    )
    return active.assess_and_publish(
        repository=repository,
        pr_number=pr_number,
        base_sha=base_sha,
        head_sha=head_sha,
        repo_path=repo_path,
        inventory=inventory,
        contract=contract,
        claims=claims,
        ci_receipts=ci_receipts,
        qa_receipts=qa_receipts,
        review_receipt=review_receipt,
        pstack_receipts=pstack_receipts,
        publish_fn=publish_fn,
        include_working_tree=include_working_tree,
    )


_DI_SUMMARY_RE = re.compile(
    r"Delivery integrity:\s*(?P<verdict>supported|changes_requested|hold|unknown)\b[^\n]*?\("
    r"assessment_sha256=(?P<assessment_sha256>[0-9a-f]{64}),\s*"
    r"receipt=(?P<receipt_schema>[^,)\s]+),\s*"
    r"receipt_sha256=(?P<receipt_sha256>[0-9a-f]{64}),\s*"
    r"blocking=(?P<blocking>\d+),\s*"
    r"coverage_complete=(?P<coverage_complete>true|false),\s*"
    r"approval_eligible=(?P<approval_eligible>true|false)\)"
)


def extract_v6_delivery_integrity_summary(
    payloads: Sequence[Mapping[str, Any]] | None,
    *,
    expected_operation_id: str | None = None,
    expected_head_sha: str | None = None,
) -> dict[str, Any] | None:
    """Parse one bound, non-sensitive delivery-integrity summary from review payloads.

    Requires matching ``commit_id`` when ``expected_head_sha`` is provided and
    a matching ``<!-- reviewsensei:v6:effect op=<operation_id> ... -->`` trailer
    when ``expected_operation_id`` is provided. Fails closed (returns ``None``)
    if zero matches or multiple conflicting matches appear.
    """
    if not payloads:
        return None
    effect_marker = (
        f"<!-- reviewsensei:v6:effect op={expected_operation_id} "
        if expected_operation_id is not None
        else None
    )
    matched: list[dict[str, Any]] = []
    for payload in payloads:
        if not isinstance(payload, Mapping):
            continue
        if (
            expected_head_sha is not None
            and payload.get("commit_id") != expected_head_sha
        ):
            continue
        body = payload.get("body")
        if effect_marker is not None and (
            not isinstance(body, str) or effect_marker not in body
        ):
            continue
        if not isinstance(body, str) or "Delivery integrity:" not in body:
            continue
        body_matches = list(_DI_SUMMARY_RE.finditer(body))
        if len(body_matches) > 1:
            return None
        for match in body_matches:
            matched.append(
                {
                    "verdict": match.group("verdict"),
                    "approval_eligible": match.group("approval_eligible") == "true",
                    "coverage_complete": match.group("coverage_complete") == "true",
                    "assessment_sha256": match.group("assessment_sha256"),
                    "stage_receipt_schema": match.group("receipt_schema"),
                    "stage_receipt_output_digest": match.group("receipt_sha256"),
                    "blocking_findings": int(match.group("blocking")),
                }
            )
    if not matched:
        return None
    first = matched[0]
    if any(item != first for item in matched[1:]):
        return None
    return first


def _native_review_receipt_from_result(
    result: ReviewResult,
    *,
    inventory: Mapping[str, Any],
    operation_id: str,
) -> tuple[dict[str, Any], bool, int]:
    """Build a ``sensei.review/1.0`` receipt directly from the primary review."""
    raw_decision_pass = result.decision_pass
    decision_pass: Mapping[str, Any] | None = (
        raw_decision_pass if isinstance(raw_decision_pass, Mapping) else None
    )
    decision_pass_complete = raw_decision_pass is None or (
        decision_pass is not None and decision_pass.get("status") == "complete"
    )
    coverage_complete = (
        result.review_status == "complete"
        and not result.coverage_only_partial
        and (result.coverage is None or result.coverage.fully_reviewed)
        and decision_pass_complete
    )
    unresolved_blocking = sum(1 for c in result.comments if c.blocks_approval)
    result_digest = hashlib.sha256(
        json.dumps(
            {
                "review_status": result.review_status,
                "coverage_complete": coverage_complete,
                "summary": result.summary,
                "comments": [
                    {
                        "path": c.path,
                        "line": c.line,
                        "blocking": c.blocks_approval,
                        "severity": c.severity,
                        "category": c.category,
                        "body": c.body,
                    }
                    for c in result.comments
                ],
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
    ).hexdigest()
    verdict = (
        "approved"
        if coverage_complete and unresolved_blocking == 0
        else ("changes_requested" if unresolved_blocking > 0 else "hold")
    )
    verification_status = (
        "incomplete"
        if not coverage_complete
        else ("failed" if unresolved_blocking > 0 else "verified")
    )
    decisions_sha256 = (
        hashlib.sha256(
            json.dumps(
                decision_pass,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
        ).hexdigest()
        if decision_pass is not None
        else None
    )
    receipt: dict[str, Any] = {
        "schema": "sensei.review/1.0",
        "review_id": operation_id,
        "check_run_id": None,
        "candidate": {
            "base_sha": inventory["base_sha"],
            "merge_base_sha": inventory["merge_base_sha"],
            "head_sha": inventory["head_sha"],
            "diff_sha256": inventory["diff_sha256"],
        },
        "result_sha256": result_digest,
        "coverage_complete": coverage_complete,
        "verification": {
            "status": verification_status,
            "decisions_sha256": decisions_sha256,
            "unresolved_blocking": unresolved_blocking,
        },
        "verdict": verdict,
    }
    return receipt, coverage_complete, unresolved_blocking


def apply_v6_delivery_integrity_to_review(
    result: ReviewResult,
    *,
    repository: str,
    base_sha: str,
    head_sha: str,
    contract: Mapping[str, Any],
    operation_id: str,
    repo_path: Path | None = None,
    inventory: Mapping[str, Any] | None = None,
    claims: Sequence[Mapping[str, Any]] = (),
    ci_receipts: Sequence[Mapping[str, Any]] = (),
    qa_receipts: Sequence[Mapping[str, Any]] = (),
    pstack_receipts: Sequence[Mapping[str, Any]] = (),
    include_working_tree: bool = False,
) -> tuple[ReviewResult, dict[str, Any]]:
    """Evaluate delivery integrity inside the hosted v6 fresh-review pipeline.

    Runs before ``UnresolvedResultRecord`` persistence and native review
    publication so the existing v6 lease fence and ledger receipts provide
    durable idempotent replay with zero second journal.
    """
    if inventory is not None:
        resolved_inventory = dict(inventory)
        validate_public_document(resolved_inventory, DIFF_TREE_INVENTORY_SCHEMA_NAME)
        body = {k: v for k, v in resolved_inventory.items() if k != "inventory_sha256"}
        if resolved_inventory.get("inventory_sha256") != _canonical_sha256(body):
            raise ReviewInputError(
                "supplied inventory_sha256 does not match canonical inventory digest",
                diagnostic="v6_delivery_integrity_incomplete_inventory",
            )
        if (
            resolved_inventory.get("base_sha") != base_sha
            or resolved_inventory.get("head_sha") != head_sha
        ):
            raise ReviewInputError(
                "supplied inventory base/head does not match v6 subject",
                diagnostic="v6_delivery_integrity_subject_mismatch",
            )
    elif repo_path is not None:
        resolved_inventory = build_git_diff_tree_inventory(
            repo_path,
            base_sha=base_sha,
            head_sha=head_sha,
            include_working_tree=include_working_tree,
        )
    else:
        raise ReviewInputError(
            "hosted delivery integrity requires repo_path or verified inventory",
            diagnostic="v6_delivery_integrity_inputs_missing",
        )
    if contract.get("subject", {}).get("repository") != repository:
        raise ReviewInputError(
            f"v6 repository {repository!r} does not match contract repository",
            diagnostic="v6_delivery_integrity_subject_mismatch",
        )
    review_receipt, coverage_complete, _ = _native_review_receipt_from_result(
        result,
        inventory=resolved_inventory,
        operation_id=operation_id,
    )
    assessment = assess_delivery_integrity(
        contract=contract,
        inventory=resolved_inventory,
        claims=claims,
        ci_receipts=ci_receipts,
        qa_receipts=qa_receipts,
        review_receipt=review_receipt,
        pstack_receipts=pstack_receipts,
    )
    stage_receipt = build_delivery_integrity_receipt(
        assessment,
        operation_id=operation_id,
        attempt_id="attempt-1",
    )

    approval_eligible = bool(
        coverage_complete
        and review_receipt["verdict"] == "approved"
        and assessment["verdict"] == "supported"
        and assessment["approval_eligible"] is True
    )
    assessment_sha = assessment["subject"]["assessment_sha256"]
    receipt_digest = stage_receipt["output_digest"]
    verdict = assessment["verdict"]
    if not coverage_complete and verdict == "supported":
        verdict = "hold"

    blocking_items = [f for f in assessment["findings"] if f["blocking"]]
    blocking_count = len(blocking_items)
    summary_record: dict[str, Any] = {
        "verdict": verdict,
        "approval_eligible": approval_eligible,
        "coverage_complete": coverage_complete,
        "assessment_sha256": assessment_sha,
        "stage_receipt_schema": stage_receipt["schema"],
        "stage_receipt_output_digest": receipt_digest,
        "blocking_findings": blocking_count,
    }
    metadata_tail = (
        f"(assessment_sha256={assessment_sha}, "
        f"receipt={stage_receipt['schema']}, "
        f"receipt_sha256={receipt_digest}, "
        f"blocking={blocking_count}, "
        f"coverage_complete={str(coverage_complete).lower()}, "
        f"approval_eligible={str(approval_eligible).lower()})."
    )

    changed_paths = [
        candidate
        for entry in resolved_inventory["entries"]
        for candidate in (entry.get("new_path") or entry.get("old_path"),)
        if isinstance(candidate, str) and candidate
    ]

    if approval_eligible:
        note = f"Delivery integrity: supported {metadata_tail}"
        updated_summary = f"{result.summary}\n\n{note}" if result.summary else note
        return replace(result, summary=updated_summary), summary_record

    if blocking_items and not changed_paths:
        raise ReviewInputError(
            "delivery integrity assessment has no changed path to anchor blocking finding",
            diagnostic="v6_delivery_integrity_no_anchor_path",
        )
    fallback_path = changed_paths[0] if changed_paths else ""
    new_comments = list(result.comments)
    for item in blocking_items:
        raw_path = item.get("path")
        anchor_path = (
            raw_path
            if isinstance(raw_path, str) and raw_path in changed_paths
            else fallback_path
        )
        new_comments.append(
            ReviewComment(
                path=anchor_path,
                line=None,
                body=(
                    f"Delivery integrity [{item['classification']}] "
                    f"({item['category']}): {item['summary']}"
                ),
                blocking=True,
                severity="high",
                category="delivery_integrity",
                side="FILE",
                effective_blocking=True,
            )
        )
    if not blocking_items and not coverage_complete:
        note = (
            f"Delivery integrity: hold — primary review coverage is incomplete "
            f"{metadata_tail}"
        )
    else:
        note = (
            f"Delivery integrity: {verdict} — {blocking_count} blocking finding(s) "
            f"{metadata_tail}"
        )
    updated_summary = f"{result.summary}\n\n{note}" if result.summary else note
    return (
        replace(result, summary=updated_summary, comments=tuple(new_comments)),
        summary_record,
    )
