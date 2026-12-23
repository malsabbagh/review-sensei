"""One authenticated confirmation and at most one publication dispatch."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from review_sensei.autofix import private
from review_sensei.autofix.admission import refuse
from review_sensei.autofix.contract import Document, canonical, digest, parse_document
from review_sensei.autofix.publish import PublisherEnrollment, invoke_publisher

from .autofix_enrollment import clock
from .autofix_publisher_control import load_publisher, publication_ready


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
            if (
                private.exists(marker)
                and private.reopen(marker, owner.proposal_key) != self.claim()
            ):
                refuse("publisher_history_changed")

    def persist(self, owner: PublisherEnrollment) -> None:
        # Keep the subject claim outside the handoff directory. Losing
        # a partial handoff cannot turn it into a new confirmation.
        private.record(self.root / ".confirmation", owner.proposal_key, self.claim())
        self.folder.mkdir(mode=0o700)
        private.sync_directory(self.root)
        private.create(self.folder / "proposal.json", canonical(self.proposal))
        private.create(
            self.folder / "authorization.json", canonical(self.authorization)
        )

    def report(self, *, data: Document | None, recovered: bool) -> Document:
        auth = self.authorization["body"]
        receipt = data["receipt"] if data else None
        actual = receipt["body"] if receipt else {}
        status = data["status"] if data else "held"
        reason = data["reason"] if data else "autofix_publisher_not_ready"
        return {
            "schema": "sensei.autofix-publication-observation/1",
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
            "review": "pending" if receipt else "unknown",
            "ci": "pending" if receipt else "unknown",
            "native_approval": "unobserved",
            "merged": False,
            "next_action": (
                "Await the independent publisher grant and verified postimages. Resume this exact confirmation."
                if data is None
                else "Check fresh review and required CI on the recorded commit."
                if receipt and data["current"]
                else "Compare the recorded commit to the current PR head. Preserve this receipt."
                if receipt
                else "Reconcile the original publication and retained evidence. Do not send a replacement."
            ),
        }


def retained(
    root: Path, *, expected: str | None, head: str | None, trigger: str | None
) -> Attempt | None:
    folder = root / "publication"
    witness = root / ".confirmation"
    if not any(
        private.exists(p) for p in (folder, witness, root / ".publication-attempt")
    ):
        return None
    private.directory(folder)
    owner = load_publisher(root, read_only=True)
    claim = private.reopen(witness, owner.proposal_key)
    attempt = Attempt(
        root,
        parse_document(private.read(folder / "proposal.json")),
        parse_document(private.read(folder / "authorization.json")),
        claim["trigger"],
    )
    if canonical(claim) != canonical(attempt.claim()):
        refuse("publisher_history_changed")
    auth = attempt.authorization["body"]
    if (
        (expected is None and trigger is None)
        or (expected is not None and expected != attempt.proposal["proposal_digest"])
        or auth["proposal_digest"] != attempt.proposal["proposal_digest"]
        or head is not None
        and auth["expected_head_sha"] != head
        or trigger is not None
        and trigger != attempt.trigger
    ):
        refuse("publisher_confirmation_mismatch")
    attempt.check_dispatch(owner)
    if not attempt.dispatched() and private.exists(folder / "result.json"):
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
        if not publication_ready(
            owner,
            authorization=attempt.authorization,
            proposal=attempt.proposal,
            now=clock(),
        ):
            return attempt.report(data=None, recovered=False)
        current()
        if retained(
            attempt.root,
            expected=attempt.proposal["proposal_digest"],
            head=attempt.authorization["body"]["expected_head_sha"],
            trigger=attempt.trigger,
        ) != attempt or not publication_ready(
            owner,
            authorization=attempt.authorization,
            proposal=attempt.proposal,
            now=clock(),
        ):
            refuse("publisher_control_changed")
        for marker in attempt.witnesses:
            private.record(marker, owner.proposal_key, attempt.claim())
    data = invoke(
        enrollment=owner,
        proposal=attempt.proposal,
        authorization=attempt.authorization,
        read_only=observe,
        now=clock(),
    )
    saved = attempt.folder / "result.json"
    if private.exists(saved):
        # The branch may advance after a commit. The receipt may never change.
        old = private.reopen(saved, owner.proposal_key)
        if canonical(old["receipt"]) != canonical(data["receipt"]):
            refuse("publisher_receipt_mismatch")
    elif data["status"] == "confirmed":
        private.record(saved, owner.proposal_key, data)
    return attempt.report(data=data, recovered=observe)
