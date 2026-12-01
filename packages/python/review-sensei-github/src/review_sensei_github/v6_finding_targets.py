"""Head-local command targets for validated v6 findings, including older ledger rows."""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from functools import cached_property

from review_sensei.context import finding_lifecycle_for_comment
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
    # Unscoped checkpoints register their instance only; their aliases only
    # participate in collision detection when already claimed by a verified row.
    aliases_verified: bool = True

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
        unscoped: list[FindingTarget] = []
        for target in targets:
            self.instances.add(target.instance)
            self.by_digest.setdefault(target.instance, set()).add(target.instance)
            if not target.aliases_verified:
                unscoped.append(target)
                continue
            for digest in target.aliases:
                self.by_digest.setdefault(digest, set()).add(target.instance)
        # A pathless checkpoint can show that an independently established
        # digest named another finding. Preserve ambiguity in old dispositions.
        for target in unscoped:
            for alias in target.aliases:
                if alias in self.by_digest:
                    self.by_digest[alias].add(target.instance)

    @cached_property
    def _labels(self) -> dict[str, str]:
        # A full-digest fallback for one collision must preserve unrelated printed IDs.
        return assign_finding_identifiers(
            self.by_digest, full_fingerprint_on_collision=True
        )

    def identifiers(self) -> dict[str, str]:
        return {fp: self._labels[fp] for fp in sorted(self.instances)}

    def matching_prefix(self, prefix: str, *, displayed: bool) -> set[str]:
        digests = [digest for digest in self.by_digest if digest.startswith(prefix)]
        matches = {
            instance for digest in digests for instance in self.by_digest[digest]
        }

        if (
            displayed
            and len(matches) == 1
            and len(prefix) != 6
            and prefix not in self.by_digest
            and f"RS-{prefix.upper()}" not in self._labels.values()
        ):
            # A later alias of the same instance can widen a printed ID again.
            # Require evidence of the collision that produced its earlier width.
            sibling = next(
                (
                    d
                    for d in self.by_digest
                    if d.startswith(prefix[:-2]) and not d.startswith(prefix)
                ),
                None,
            )
            if (
                sibling is None
                or assign_finding_identifiers(
                    (digests[0], sibling), full_fingerprint_on_collision=True
                )[digests[0]]
                != f"RS-{prefix.upper()}"
            ):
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
