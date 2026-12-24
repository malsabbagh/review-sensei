"""Installed read-only status command. No publisher or ordinary review token."""

from __future__ import annotations

import io
import json
import os
import sys
from pathlib import Path
from typing import Any
from urllib.request import HTTPRedirectHandler, Request, build_opener

from review_sensei.autofix.contract import parse_document
from review_sensei.errors import ReviewSenseiError

from .autofix_status import _QUERY, observe_status
from .autofix_status_evidence import Hold, load_status_evidence, read_file, require, sha
from .http import GitHubHttp

_USAGE = "usage: review-sensei-github autofix-status --evidence DIR --expect-sha256 HEX --expect-head SHA --receipt-key-file FILE"
_API = "https://api.github.com"


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        raise Hold("github_redirect_refused")


def _reader(repo: str) -> GitHubHttp:
    opener = build_opener(_NoRedirect())

    def read(request: Request, **kwargs: Any) -> Any:
        url = request.full_url
        if request.get_method() == "GET":
            require(url == _API + "/user" or url.startswith(f"{_API}/repos/{repo}/"))
        else:
            require(
                request.get_method() == "POST"
                and url == _API + "/graphql"
                and isinstance(request.data, bytes)
                and json.loads(request.data)["query"] == _QUERY
            )
        return opener.open(request, **kwargs)

    return GitHubHttp(opener=read)


class _Replay:
    """Ordered synthetic wire history. A missing row never falls through to GitHub."""

    def __init__(self, directory: Path, expected: str):
        raw = read_file(directory / "responses.json")
        require(sha(raw) == expected, "fixture_changed")
        data = parse_document(raw)
        require(set(data) == {"requests"} and type(data["requests"]) is list)
        self.rows = list(reversed(data["requests"]))

    def __call__(self, request: Request, *, timeout: float) -> io.BytesIO:
        require(self.rows, "fixture_incomplete")
        row = self.rows.pop()
        require(
            set(row) == {"method", "path", "body_sha256", "status", "response"}
            and request.get_method() == row["method"]
            and request.full_url == _API + row["path"]
            and (request.data is None or isinstance(request.data, bytes))
            and sha(request.data or b"") == row["body_sha256"]
            and type(row["status"]) is int,
            "fixture_request_mismatch",
        )
        stream = io.BytesIO(json.dumps(row["response"]).encode())
        setattr(stream, "status", row["status"])
        return stream


def run_status(arguments: list[str]) -> int:
    if arguments in (["-h"], ["--help"]):
        print(_USAGE)
        return 0
    if len(arguments) != 8 or set(arguments[::2]) != {
        "--evidence",
        "--expect-sha256",
        "--expect-head",
        "--receipt-key-file",
    }:
        print(_USAGE, file=sys.stderr)
        return 2
    flags = dict(zip(arguments[::2], arguments[1::2], strict=True))
    try:
        directory = Path(flags["--evidence"])
        evidence = load_status_evidence(
            directory,
            expected_sha256=flags["--expect-sha256"],
            expected_head=flags["--expect-head"],
            receipt_key_file=Path(flags["--receipt-key-file"]),
        )
        fixture = evidence.policy["fixture_sha256"]
        if fixture:
            replay = _Replay(directory, fixture)
            report = observe_status(
                evidence,
                http=GitHubHttp(opener=replay),
                token="synthetic-status-reader",
            )
            require(not replay.rows, "fixture_not_consumed")
        else:
            token = os.environ.get("REVIEWSENSEI_AUTOFIX_STATUS_TOKEN", "")
            require(
                token and token.isascii() and not any(c.isspace() for c in token),
                "independent_reader_required",
            )
            report = observe_status(
                evidence, http=_reader(evidence.policy["repository"]), token=token
            )
    except Hold as exc:
        report = {
            "state": "unknown",
            "reason": str(exc),
            "authorized_effects": [],
            "canary_qualified": False,
        }
    except (OSError, KeyError, TypeError, ValueError, ReviewSenseiError):
        report = {
            "state": "unknown",
            "reason": "stored_evidence_unverified",
            "authorized_effects": [],
            "canary_qualified": False,
        }
    report.setdefault(
        "next_action",
        "Recover the original evidence and verify the independently enrolled reader before retrying observation.",
    )
    print(json.dumps(report, sort_keys=True))
    if report["state"] == "unknown":
        return 2
    return (
        0 if report["state"] == "observed" and report["qualification"] == "live" else 1
    )
