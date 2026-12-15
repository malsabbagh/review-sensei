"""App identity helpers for ReviewSensei GitHub thread and review authors."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from typing import Any, Sequence

from .errors import GitHubPublicationError

RESOLUTION_PREFIX = "<!-- reviewsensei:resolution:v2 "
_RESOLUTION_RE = re.compile(re.escape(RESOLUTION_PREFIX) + r"([A-Za-z0-9_-]+) -->")


def graphql_app_author(author: object, app_slug: str) -> bool:
    """Match one configured App across REST and native GraphQL Bot spelling.

    Unsuffixed aliases require GraphQL's Bot discriminator. Existing exact
    REST-login fixtures can omit it; an explicit different actor type refuses.
    Native REST root ownership is independently rechecked before mutations.
    """
    if not isinstance(author, dict) or not isinstance(author.get("login"), str):
        return False
    login = author["login"].casefold()
    slug = app_slug.casefold()
    kind = author.get("__typename")
    exact = login == slug
    native_alias = slug.endswith("[bot]") and login == slug[:-5]
    if not exact and not native_alias:
        return False
    if exact and kind is None:
        return True
    if not isinstance(kind, str) or not kind:
        # A possibly owned root with unreadable requested actor metadata must
        # hold discovery/finalization, rather than disappear as a foreign root.
        raise GitHubPublicationError("review thread App actor identity is unreadable")
    return kind == "Bot"


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def resolution_marker(record: dict[str, Any]) -> str:
    encoded = (
        base64.urlsafe_b64encode(
            json.dumps(dict(record), sort_keys=True, separators=(",", ":")).encode()
        )
        .decode()
        .rstrip("=")
    )
    return f"{RESOLUTION_PREFIX}{encoded} -->"


def resolution_records(
    reviews: Sequence[Any], app_slug: str
) -> tuple[dict[str, Any], ...]:
    records = []
    fields = {
        "repo",
        "pr",
        "head",
        "base",
        "result",
        "instance",
        "root",
        "source",
        "updated",
        "source_digest",
        "actor",
        "evidence",
    }
    for review in reviews:
        if not isinstance(review, dict):
            continue
        user, body = review.get("user"), review.get("body")
        if (
            not isinstance(user, dict)
            or str(user.get("login", "")).casefold() != app_slug.casefold()
        ):
            continue
        if not isinstance(body, str) or RESOLUTION_PREFIX not in body:
            continue
        matches = _RESOLUTION_RE.findall(body)
        if len(matches) != 1 or body.count(RESOLUTION_PREFIX) != 1:
            raise GitHubPublicationError("resolution authority is invalid")
        try:
            raw = base64.urlsafe_b64decode(matches[0] + "=" * (-len(matches[0]) % 4))
            record = json.loads(raw)
        except (ValueError, UnicodeError) as exc:
            raise GitHubPublicationError("resolution authority is invalid") from exc
        if not isinstance(record, dict) or set(record) != fields:
            raise GitHubPublicationError("resolution authority is invalid")
        for key in ("repo", "pr", "root", "source"):
            if type(record[key]) is not int or record[key] < 1:
                raise GitHubPublicationError("resolution authority is invalid")
        for key, length in (
            ("head", 40),
            ("base", 40),
            ("result", 64),
            ("instance", 64),
            ("source_digest", 64),
            ("evidence", 64),
        ):
            if (
                not isinstance(record[key], str)
                or re.fullmatch(f"[a-f0-9]{{{length}}}", record[key]) is None
            ):
                raise GitHubPublicationError("resolution authority is invalid")
        if (
            any(
                not isinstance(record[key], str) or not record[key]
                for key in ("actor", "updated")
            )
            or review.get("commit_id") != record["head"]
        ):
            raise GitHubPublicationError("resolution authority is invalid")
        records.append(record)
    return tuple(records)


from review_sensei.source_registry import seal_module as _seal_original_source  # noqa: E402

_seal_original_source()
