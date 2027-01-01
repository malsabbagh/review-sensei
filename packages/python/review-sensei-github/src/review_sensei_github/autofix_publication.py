"""One authenticated confirmation and at most one publication dispatch."""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

from review_sensei.autofix import private
from review_sensei.autofix.admission import refuse
from review_sensei.autofix.contract import Document, canonical, digest, parse_document
from review_sensei.autofix.publish import (
    PublisherEnrollment,
    _hex,
    invoke_publisher,
    valid_nonconfirmation,
    validate_publication_result,
)
from review_sensei.errors import ReviewSenseiError

from .autofix_enrollment import clock
from .autofix_publisher_control import (
    DELEGATED_SCHEMA,
    load_publisher,
    publication_ready,
    require_hosted_controller,
)

_HISTORY_ERRORS = (OSError, ValueError, KeyError, TypeError, ReviewSenseiError)


def _history(path: Path, owner: PublisherEnrollment) -> Document:
    try:
        return private.reopen(path, owner.proposal_key)
    except _HISTORY_ERRORS:
        refuse("publisher_history_changed")


@dataclass(frozen=True, repr=False)
class Attempt:
    root: Path
    proposal: Document
    authorization: Document
    trigger: str

    @property
    def folder(self) -> Path:
        return self.root / "publication"

    def claim(self) -> Document:
        return {
            "schema": "sensei.autofix-confirmation/1",
            "authorization_sha256": digest(self.authorization),
            "proposal_sha256": digest(self.proposal),
            "trigger": self.trigger,
        }

    @property
    def key(self) -> str:
        return self.authorization["body"]["operation_key"]

    @property
    def witnesses(self) -> tuple[Path, Path]:
        return self.root / ".publication-attempt", self.folder / "dispatch.json"

    def dispatched(self) -> bool:
        return any(private.exists(p) for p in self.witnesses)

    def check_dispatch(self, owner: PublisherEnrollment) -> None:
        for marker in self.witnesses:
            if private.exists(marker) and _history(marker, owner) != self.claim():
                refuse("publisher_history_changed")

    def persist(self, owner: PublisherEnrollment) -> None:
        """The first durable claim always includes both authenticated documents."""
        staged = self.root / ".handoff"
        try:
            with TemporaryDirectory(dir=self.root) as tmp:
                pair = Path(tmp) / "pair"
                pair.mkdir(mode=0o700)
                private.create(pair / "proposal.json", canonical(self.proposal))
                private.create(
                    pair / "authorization.json", canonical(self.authorization)
                )
                private.record(pair / "claim.json", owner.proposal_key, self.claim())
                if any(
                    private.exists(path)
                    for path in (
                        staged,
                        self.folder,
                        self.root / ".confirmation",
                        *self.witnesses,
                    )
                ):
                    refuse("publisher_history_changed")
                pair.rename(staged)
                private.sync_directory(self.root)
        except OSError:
            refuse("publisher_history_changed")

    def install(self, owner: PublisherEnrollment) -> None:
        """Finish a prepared handoff under the subject lock without reissuing it."""
        staged = self.root / ".handoff"
        witness = self.root / ".confirmation"
        try:
            if canonical(_stored(self.root, owner).claim()) != canonical(
                self.claim()
            ) or private.exists(self.folder):
                refuse("publisher_history_changed")
            if not private.exists(witness):
                # Make the complete file visible without replacing an existing
                # witness. The temporary link is gone before the private read.
                with TemporaryDirectory(dir=self.root) as tmp:
                    candidate = Path(tmp) / ".confirmation"
                    private.record(candidate, owner.proposal_key, self.claim())
                    os.link(candidate, witness, follow_symlinks=False)
                private.sync_directory(self.root)
            if canonical(_history(witness, owner)) != canonical(self.claim()):
                refuse("publisher_history_changed")
            staged.rename(self.folder)
            private.sync_directory(self.root)
        except OSError:
            refuse("publisher_history_changed")

    def first_observation(self, owner: PublisherEnrollment) -> Document | None:
        """A prior refusal or hold explains history. It never confirms an effect."""
        path = self.folder / "first-observation.json"
        if not private.exists(path):
            return None
        saved = _history(path, owner)
        if (
            set(saved) != {"claim", "state", "reason"}
            or saved["claim"] != self.claim()
            or not valid_nonconfirmation(saved["state"], saved["reason"])
        ):
            refuse("publisher_history_changed")
        return {"state": saved["state"], "reason": saved["reason"]}

    def confirmed(self, owner: PublisherEnrollment) -> Document | None:
        """A saved result binds the entire original observation, not today's PR head."""
        path = self.folder / "result.json"
        if not private.exists(path):
            return None
        try:
            data = validate_publication_result(
                _history(path, owner), owner, self.authorization, clock()
            )
            if data["status"] != "confirmed":
                refuse("publisher_history_changed")
            return data
        except _HISTORY_ERRORS:
            refuse("publisher_history_changed")

    def report(self, *, data: Document | None, recovered: bool) -> Document:
        auth = self.authorization["body"]
        receipt = data["receipt"] if data else None
        actual = receipt["body"] if receipt else {}
        status = data["status"] if data else "held"
        reason = data["reason"] if data else "autofix_publisher_not_ready"
        return {
            "state": status,
            "reason": reason,
            "repository": auth["repository"],
            "pull_request": auth["pull_request"],
            "head_ref": auth["head_ref"],
            "expected_head_sha": auth["expected_head_sha"],
            "observed_head_sha": data["observed_head_sha"] if data else None,
            "proposal_digest": auth["proposal_digest"],
            "operation_key": self.key,
            "authorization_sha256": digest(self.authorization),
            "receipt_digest": receipt["receipt_digest"] if receipt else None,
            "commit_sha": actual.get("commit_sha"),
            "current": data["current"] if data else False,
            "publisher_id": actual.get("publisher_id"),
            "committer_id": actual.get("committer_id"),
            "actor_id": auth["actor_id"],
            "signature": actual.get("signature"),
            "dco": actual.get("dco"),
            "coauthor_id": actual.get("coauthor_id"),
            "qualification": actual.get("qualification"),
            "recovered": recovered,
        }


def _stored(root: Path, owner: PublisherEnrollment) -> Attempt:
    """A staged confirmation can never have a dispatch or an observation."""
    folder, witness, staged = (
        root / "publication",
        root / ".confirmation",
        root / ".handoff",
    )
    try:
        if private.exists(staged):
            private.directory(staged)
            if (
                private.exists(folder)
                or private.exists(root / ".publication-attempt")
                or any(
                    p.name not in {"proposal.json", "authorization.json", "claim.json"}
                    for p in staged.iterdir()
                )
            ):
                refuse("publisher_history_changed")
            claim = private.reopen(staged / "claim.json", owner.proposal_key)
            if private.exists(witness) and canonical(
                private.reopen(witness, owner.proposal_key)
            ) != canonical(claim):
                refuse("publisher_history_changed")
            folder = staged
        else:
            private.directory(folder)
            claim = private.reopen(witness, owner.proposal_key)
            # A prior version used the external witness alone.
            inner = folder / "claim.json"
            if private.exists(inner) and canonical(
                private.reopen(inner, owner.proposal_key)
            ) != canonical(claim):
                refuse("publisher_history_changed")
        attempt = Attempt(
            root,
            parse_document(private.read(folder / "proposal.json")),
            parse_document(private.read(folder / "authorization.json")),
            claim["trigger"],
        )
        auth = attempt.authorization["body"]
        if (
            canonical(claim) != canonical(attempt.claim())
            or type(auth) is not dict
            or type(attempt.trigger) is not str
            or auth["proposal_digest"] != attempt.proposal["proposal_digest"]
            or auth["expected_head_sha"]
            != attempt.proposal["body"]["request"]["head_sha"]
        ):
            refuse("publisher_history_changed")
        return attempt
    except _HISTORY_ERRORS:
        refuse("publisher_history_changed")


def retained(
    root: Path,
    *,
    expected: str | None,
    head: str | None,
    trigger: str | None,
    expected_qualification: str | None = None,
) -> Attempt | None:
    # Only the original delegated event can resume without a proposal digest.
    if expected is None and not _hex(trigger):
        refuse("publisher_confirmation_mismatch")
    folder = root / "publication"
    if not any(
        private.exists(root / name)
        for name in ("publication", ".handoff", ".confirmation", ".publication-attempt")
    ):
        return None
    if expected_qualification is not None or private.exists(root / "delegated.json"):
        require_hosted_controller(root, expected_qualification=expected_qualification)
    owner = load_publisher(root, read_only=True)
    attempt = _stored(root, owner)
    auth = attempt.authorization["body"]
    if (
        (expected is None and auth.get("schema") != DELEGATED_SCHEMA)
        or (expected is not None and expected != attempt.proposal["proposal_digest"])
        or auth["proposal_digest"] != attempt.proposal["proposal_digest"]
        or head is not None
        and auth["expected_head_sha"] != head
        or trigger is not None
        and trigger != attempt.trigger
    ):
        refuse("publisher_confirmation_mismatch")
    attempt.check_dispatch(owner)
    if not attempt.dispatched() and any(
        private.exists(folder / name)
        for name in ("result.json", "first-observation.json")
    ):
        refuse("publisher_history_changed")
    return attempt


def publish(
    attempt: Attempt,
    owner: PublisherEnrollment,
    *,
    observe: bool,
    current: Callable[[], None] | None = None,
    invoke: Callable[..., Document] = invoke_publisher,
) -> Document:
    """Called only under the same durable subject lock as preview."""
    if observe:
        if not attempt.dispatched():
            return attempt.report(data=None, recovered=True)
        attempt.check_dispatch(owner)
    else:
        if current is None or attempt.dispatched():
            refuse("publisher_unresolved")
        if private.exists(attempt.root / ".handoff"):
            current()
            attempt.install(owner)
        if not publication_ready(
            owner,
            authorization=attempt.authorization,
            proposal=attempt.proposal,
            now=clock(),
        ):
            return attempt.report(data=None, recovered=False)
        current()
        expected_qualification = (
            ("synthetic" if owner.qualification == "synthetic" else "operator")
            if owner.route == "hosted"
            else None
        )
        if retained(
            attempt.root,
            expected=attempt.proposal["proposal_digest"],
            head=attempt.authorization["body"]["expected_head_sha"],
            trigger=attempt.trigger,
            expected_qualification=expected_qualification,
        ) != attempt or not publication_ready(
            owner,
            authorization=attempt.authorization,
            proposal=attempt.proposal,
            now=clock(),
        ):
            refuse("publisher_control_changed")
        for marker in attempt.witnesses:
            private.record(marker, owner.proposal_key, attempt.claim())
    first = attempt.first_observation(owner)
    previous = attempt.confirmed(owner)
    data = invoke(
        enrollment=owner,
        proposal=attempt.proposal,
        authorization=attempt.authorization,
        read_only=observe,
        now=clock(),
    )
    saved = attempt.folder / "result.json"
    if previous is not None:
        # Recheck the private record after the read. Only the fresh head may move.
        if canonical(_history(saved, owner)) != canonical(previous):
            refuse("publisher_history_changed")
        if canonical(previous["receipt"]) != canonical(data["receipt"]):
            refuse("publisher_receipt_mismatch")
    elif private.exists(saved):
        refuse("publisher_history_changed")
    elif data["status"] == "confirmed":
        private.record(saved, owner.proposal_key, data)
    elif first is None:
        if not valid_nonconfirmation(data["status"], data["reason"]):
            refuse("publisher_unresolved")
        first = {"state": data["status"], "reason": data["reason"]}
        private.record(
            attempt.folder / "first-observation.json",
            owner.proposal_key,
            {"claim": attempt.claim(), **first},
        )
    report = attempt.report(data=data, recovered=observe)
    if first is not None:
        report["first_observation"] = first
    return report
