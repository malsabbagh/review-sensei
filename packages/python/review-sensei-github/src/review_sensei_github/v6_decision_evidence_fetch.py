"""Read-only workflow-token adapter for immutable, bounded Decision evidence."""

from __future__ import annotations

import hashlib
import re
import time
from collections.abc import Callable, Collection, Mapping, Sequence
from typing import TYPE_CHECKING, Any

from review_sensei.decision_evidence_sources import PinnedSourceDecisionEvidenceFetcher
from review_sensei.errors import ReviewInputError
from review_sensei.review_decision_evidence import (
    MAX_SOURCE_BLOB,
    evidence_read_timeout,
    safe_source_path,
)

from .errors import GitHubHTTPError
from .v6_credential_matrix import CredentialKind, GitHubEventKind, RepositoryVisibility
from .v6_review_reads import RAW_BLOB_MEDIA, GitBlob, complete_tree_entries
from .v6_transport import DualCredentialGitHubClient, DualCredentialTransport

if TYPE_CHECKING:
    from .v6_fresh_analysis import V6FreshAnalysisContext


class _DeadlineBoundReadToken:
    """Limit even the initial/final PR head guards to the current evidence hop."""

    def __init__(self, transport: DualCredentialTransport) -> None:
        self.transport = transport

    def request(
        self,
        method: str,
        path: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: dict[str, Any] | None = None,
        timeout_seconds: float | None = None,
    ) -> tuple[int, Mapping[str, str], Any]:
        remaining = evidence_read_timeout(
            min(timeout_seconds, 10) if timeout_seconds is not None else 10
        )
        if method != "GET" or body is not None or remaining <= 0:
            raise ReviewInputError("decision evidence read unavailable")
        return self.transport.request(
            method, path, headers=headers, body=None, timeout_seconds=remaining
        )


def make_v6_decision_evidence_fetcher(
    *,
    context: V6FreshAnalysisContext,
    workflow_token_transport: DualCredentialTransport,
    event: GitHubEventKind = GitHubEventKind.PULL_REQUEST,
    visibility: RepositoryVisibility = RepositoryVisibility.PUBLIC,
    granted_scopes: Collection[str] = (),
    is_ghec: bool = False,
    clock: Callable[[], float] = time.time,
    allowed_paths: Sequence[str] = ("**",),
) -> PinnedSourceDecisionEvidenceFetcher:
    from .v6_fresh_analysis import (
        _decode_blob_bytes,
        _ReadOnlyAppTransport,
        verify_live_pr_head,
    )

    workflow_token_transport = _DeadlineBoundReadToken(workflow_token_transport)
    head = context.head_sha
    root = f"/repos/{context.owner}/{context.repo}/git"
    client = DualCredentialGitHubClient(
        workflow_token_transport=workflow_token_transport,
        broker_app_transport=_ReadOnlyAppTransport(),
        is_ghec=is_ghec,
    )

    def live() -> bool:
        try:
            verify_live_pr_head(
                owner=context.owner,
                repo=context.repo,
                pull_request=context.pull_request,
                expected_head_sha=head,
                workflow_token_transport=workflow_token_transport,
                event=event,
                visibility=visibility,
                granted_scopes=granted_scopes,
                is_ghec=is_ghec,
                clock=clock,
            )
        except (GitHubHTTPError, ReviewInputError, OSError):
            return False
        return True

    def get(endpoint: str, route: str, *, raw: bool = False) -> Any:
        response = client.execute(
            endpoint,
            method="GET",
            path=f"{root}/{route}",
            event=event,
            visibility=visibility,
            granted_scopes=granted_scopes,
            credential_kind=CredentialKind.WORKFLOW_GITHUB_TOKEN,
            headers={"Accept": RAW_BLOB_MEDIA} if raw else None,
            now_epoch=clock(),
        )
        return response.body if response.status == 200 else None

    # Pin the path-to-regular-blob identity through commit/tree objects, not
    # through a mutable ref or contents API (which can dereference symlinks).
    root_tree: str | None = None
    trees: dict[str, dict[str, tuple[str, str, str, int | None]]] = {}

    def read(path: str) -> str | None:
        nonlocal root_tree
        if (
            not re.fullmatch("[0-9a-f]{40}", head)
            or not safe_source_path(path)
            or len(path.split("/")) > 16
        ):
            return None
        try:
            if root_tree is None:
                commit = get("git_commit", f"commits/{head}")
                if (
                    not isinstance(commit, Mapping)
                    or commit.get("sha") != head
                    or not isinstance(commit.get("tree"), Mapping)
                ):
                    return None
                sha = commit["tree"].get("sha")
                if not isinstance(sha, str) or not re.fullmatch("[0-9a-f]{40}", sha):
                    return None
                root_tree = sha
            current = root_tree
            parts = path.split("/")
            for n, part in enumerate(parts):
                if current not in trees:
                    if len(trees) >= 128:
                        return None
                    directory = get("git_tree", f"trees/{current}")
                    if (
                        not isinstance(directory, Mapping)
                        or directory.get("sha") != current
                    ):
                        return None
                    # Never use an unbounded recursive tree or default missing
                    # object size/mode. A partial tree supplies no path proof.
                    items = directory.get("tree")
                    if not isinstance(items, list) or len(items) > 4096:
                        return None
                    size = {
                        i.get("path"): i.get("size")
                        for i in items
                        if isinstance(i, Mapping) and isinstance(i.get("path"), str)
                    }
                    trees[current] = {
                        name: (oid, mode, typ, size.get(name))
                        for name, oid, mode, typ in complete_tree_entries(directory)
                    }
                entry = trees[current].get(part)
                if entry is None:
                    return None
                oid, mode, typ, nbytes = entry
                if n != len(parts) - 1:
                    if mode != "040000" or typ != "tree":
                        return None
                    current = oid
                    continue
                if (
                    typ != "blob"
                    or mode not in ("100644", "100755")
                    or type(nbytes) is not int
                    or not 0 < nbytes <= MAX_SOURCE_BLOB
                ):
                    return None
                blob = get("git_blob", f"blobs/{oid}", raw=True)
                if isinstance(blob, GitBlob):
                    if blob.text is None:
                        return None
                    data = blob.text.encode("utf-8")
                else:
                    if (
                        not isinstance(blob, Mapping)
                        or blob.get("sha") != oid
                        or blob.get("size") != nbytes
                        or not isinstance(blob.get("content"), str)
                        or len(blob["content"]) > MAX_SOURCE_BLOB * 2
                    ):
                        return None
                    data = _decode_blob_bytes(blob)
                if len(data) != nbytes or b"\0" in data:
                    return None
                if (
                    hashlib.sha1(
                        f"blob {nbytes}\0".encode() + data, usedforsecurity=False
                    ).hexdigest()
                    != oid
                ):
                    return None
                return data.decode("utf-8")
        except (GitHubHTTPError, ReviewInputError, UnicodeError, ValueError, OSError):
            return None
        return None

    return PinnedSourceDecisionEvidenceFetcher(
        head_sha=head,
        read=read,
        validate_head=live,
        paths=(i["path"] for i in context.inventory if isinstance(i.get("path"), str)),
        allowed_paths=allowed_paths,
    )
