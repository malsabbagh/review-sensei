"""Head-local command targets for validated v6 findings, including older ledger rows."""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from functools import cached_property

from review_sensei.context import finding_lifecycle_for_comment
from review_sensei.errors import ReviewInputError
from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.models import ReviewComment
from review_sensei.presentation import assign_finding_identifiers


def recorded_finding_aliases(row: Mapping[str, object]) -> frozenset[str]:
    return frozenset(
        value.lower()
        for key in ("fingerprint", "concern", "concern_fingerprint")
        if isinstance(value := row.get(key), str)
        and re.fullmatch("[a-fA-F0-9]{16,64}", value)
    )


@dataclass(frozen=True)
class FindingTarget:
    instance: str
    aliases: frozenset[str]

    @classmethod
    def for_comment(
        cls, comment: ReviewComment, row: Mapping[str, object] | None = None
    ) -> FindingTarget:
        lifecycle = finding_lifecycle_for_comment(comment)
        aliases = {lifecycle.fingerprint}
        if lifecycle.concern is not None:
            aliases.add(lifecycle.concern)
        if row is not None:
            aliases.update(recorded_finding_aliases(row))
        return cls(finding_instance_fingerprint(comment), frozenset(aliases))


class FindingTargets:
    """Map every accepted fingerprint to *all* of its distinct finding instances."""

    def __init__(self, targets: Iterable[FindingTarget]) -> None:
        self.instances: set[str] = set()
        self.by_digest: dict[str, set[str]] = {}
        for target in targets:
            self.instances.add(target.instance)
            for digest in (*target.aliases, target.instance):
                self.by_digest.setdefault(digest, set()).add(target.instance)

    @cached_property
    def _labels(self) -> dict[str, str]:
        # Include legacy digests when extending colliding display prefixes.
        try:
            return assign_finding_identifiers(self.by_digest)
        except ReviewInputError:
            # The short-ID vocabulary has finite width. Full fingerprints are
            # already valid targets and need no prefix assignment.
            return {fp: fp for fp in self.by_digest}

    def identifiers(self) -> dict[str, str]:
        return {fp: self._labels[fp] for fp in sorted(self.instances)}

    def matching_prefix(self, prefix: str, *, displayed: bool) -> set[str]:
        matches = {
            instance
            for digest, instances in self.by_digest.items()
            if digest.startswith(prefix)
            for instance in instances
        }

        if (
            displayed
            and len(matches) == 1
            and len(prefix) != 6
            and prefix not in self.by_digest
        ):
            if f"RS-{prefix.upper()}" not in self._labels.values():
                return set()
        return matches

    def unique_instance(self, digest: str) -> str | None:
        matches = self.by_digest.get(digest)
        return next(iter(matches)) if matches and len(matches) == 1 else None

    def cleared_instances(self, digests: Collection[str]) -> frozenset[str]:
        # Ledger entries carry full digests. A display prefix is never authority.
        return frozenset(
            instance
            for digest in digests
            if (instance := self.unique_instance(digest)) is not None
        )
