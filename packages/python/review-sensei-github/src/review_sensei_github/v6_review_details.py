"""Exact identity and content for a v6 review's visible continuation parts."""

from __future__ import annotations

import re

from .v6_recovery_ledger import canonical_sha256

_DETAIL_HEADER = re.compile(
    r"## ReviewSensei Detail \(([1-9][0-9]*)/([1-9][0-9]*)\)\n\n"
)


def detail_operation_index(operation_id: str) -> tuple[str, int] | None:
    parent, separator, raw_index = operation_id.rpartition(":detail:")
    if (
        not separator
        or not parent
        or not raw_index.isascii()
        or not raw_index.isdecimal()
    ):
        return None
    try:
        index = int(raw_index)
    except ValueError:
        return None
    return (parent, index) if str(index) == raw_index else None


def detail_content_sha256(
    *, parent: str, head_sha: str, index: int, count: int, content: str
) -> str:
    return canonical_sha256(
        {
            "kind": "v6_detail_comment",
            "parent_operation_id": parent,
            "detail_index": index,
            "detail_count": count,
            "pr_head_sha": head_sha,
            "content": content,
        }
    )


def verified_detail_count(
    body: object, *, operation_id: str, head_sha: str, payload_sha256: str
) -> int | None:
    """Prove the exact prose, ordinal and head, rather than just its marker."""
    if not isinstance(body, str):
        return None
    target = detail_operation_index(operation_id)
    if target is None:
        return None
    parent, index = target
    content, _, marker = body.rpartition("\n\n")
    header = _DETAIL_HEADER.match(content)
    if header is None or marker != (
        f"<!-- reviewsensei:v6:effect op={operation_id} sha256={payload_sha256} -->"
    ):
        return None
    try:
        number, count = map(int, header.groups())
    except ValueError:
        return None
    if number != index + 1 or number > count:
        return None
    if (
        detail_content_sha256(
            parent=parent, head_sha=head_sha, index=index, count=count, content=content
        )
        != payload_sha256
    ):
        return None
    return count
