"""Opt-in hosted v6 delivery-integrity seam (#864).

Joins exact v6 pull-request ``base_sha`` / ``head_sha`` identity, Git diff-tree
inventory, native ReviewSensei review/check receipts (explicitly distinct from
CI checks), and an optional trusted delivery contract into
``assess_delivery_integrity``.

Default v6 reviews without a delivery contract remain completely unchanged.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from review_sensei.delivery_integrity import (
    assess_delivery_integrity,
    build_delivery_integrity_receipt,
    build_git_diff_tree_inventory,
    replay_delivery_integrity_assessment,
)
from review_sensei.errors import ReviewInputError

PublicationKey = tuple[str, int, str, str]


class V6DeliveryIntegrityCoordinator:
    """Exact-head, idempotent wrapper around ``assess_delivery_integrity``."""

    def __init__(self) -> None:
        self._publications: dict[PublicationKey, dict[str, Any]] = {}
        self._receipts: dict[PublicationKey, dict[str, Any]] = {}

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

        if inventory is None:
            if repo_path is None:
                raise ReviewInputError(
                    "repo_path or inventory is required for v6 delivery integrity"
                )
            resolved_inventory: Mapping[str, Any] = build_git_diff_tree_inventory(
                repo_path,
                base_sha=base_sha,
                head_sha=head_sha,
                include_working_tree=include_working_tree,
            )
        else:
            resolved_inventory = inventory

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

        existing_pub = self._publications.get(key)
        existing_receipt = self._receipts.get(key)
        if existing_pub is not None and existing_receipt is not None:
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

        receipt = build_delivery_integrity_receipt(
            assessment,
            operation_id=f"v6:{repository}:{pr_number}:{head_sha}:delivery-integrity",
            attempt_id="attempt-1",
        )
        publication: dict[str, Any] | None = None
        published = False
        if publish_fn is not None:
            raw_pub = publish_fn(assessment)
            publication = {
                "repository": repository,
                "pr_number": pr_number,
                "head_sha": head_sha,
                "assessment_sha256": assessment_sha,
                "review_id": raw_pub.get("review_id"),
                "check_run_id": raw_pub.get("check_run_id"),
            }
            self._publications[key] = dict(publication)
            self._receipts[key] = dict(receipt)
            published = True

        return {
            "enabled": True,
            "assessment": assessment,
            "stage_receipt": receipt,
            "publication": publication,
            "replayed": False,
            "published": published,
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
