"""Trusted local controls for one authorized finding. No settings come from a PR."""

from __future__ import annotations

import os
import re
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any, cast

import review_sensei
from review_sensei.autofix import private
from review_sensei.autofix.admission import Admission, RepairScope, refuse
from review_sensei.autofix.contract import Document, digest, parse_document
from review_sensei.autofix.installed import Installation, sha, verify_build
from review_sensei.autofix.preview import CodeRuntime, Session
from review_sensei.autofix.routing import CodeGrant, CodeSelection, resolve_code
from review_sensei.errors import ReviewInputError
from review_sensei.role_routing import AutofixConfiguration

from .autofix_evidence import ReviewApp
from .autofix_intake import CommentSource, GitHubReader, checked_policy
from .http import GitHubHttp

_FIELDS = {
    "schema",
    "scope",
    "app",
    "code",
    "grant",
    "review_wheel",
    "review_build_sha256",
    "github_wheel",
    "github_build_sha256",
    "qualification",
    "fixture_sha256",
}
_READ_TOKEN = "REVIEWSENSEI_AUTOFIX_READ_TOKEN"
# All four records are complete in v1, including nullable home and the
# operator's explicit mode. Never let constructor defaults fill in a control.
_SECTIONS = {
    "code": {
        "executable",
        "executable_sha256",
        "version",
        "wheel",
        "build_sha256",
        "state",
        "repository",
        "home",
    },
    "scope": {f.name for f in fields(RepairScope)},
    "app": {f.name for f in fields(ReviewApp)},
    "grant": {f.name for f in fields(CodeGrant)},
}


def clock() -> int:
    return int(time.time())


class _Fixture:
    """Inert same-shape input only for the separately enrolled synthetic profile."""

    def __init__(self, routes: Document):
        self.routes = routes

    def request(
        self, method: str, path: str, *, body: Document | None = None, **_: Any
    ) -> tuple[int, Any]:
        if (
            method == "GET"
            and body is None
            or (
                method == "POST"
                and path == "/graphql"
                and body is not None
                and body["query"].startswith("query ")
                and "mutation" not in body["query"]
            )
        ):
            return 200, self.routes[path]
        refuse("invalid_read")

    def paginate(self, *, path: str, **_: Any) -> Any:
        return self.routes[path]


def _path(raw: object) -> Path:
    if not isinstance(raw, str) or not raw.startswith("/") or ".." in Path(raw).parts:
        refuse("invalid_enrollment_path")
    return Path(raw)


def _builds(doc: Document, code: Installation) -> None:
    for package, site, prefix in (
        (
            "review_sensei",
            Path(review_sensei.__file__).resolve().parent.parent,
            "review",
        ),
        ("review_sensei_github", Path(__file__).resolve().parent.parent, "github"),
    ):
        wheel = _path(doc[prefix + "_wheel"])
        if wheel.is_relative_to(code.repository) or site.is_relative_to(
            code.repository
        ):
            refuse("untrusted_wheel")
        verify_build(site, package, wheel, doc[prefix + "_build_sha256"])


@dataclass(frozen=True)
class Enrollment:
    root: Path
    scope: RepairScope
    app: ReviewApp
    code: Installation
    config: AutofixConfiguration
    grant: CodeGrant
    control_sha256: str
    review_build_sha256: str
    fixture_sha256: str | None
    key: bytes = field(repr=False)

    @property
    def synthetic(self) -> bool:
        return self.fixture_sha256 is not None

    @property
    def qualification(self) -> str:
        return "synthetic" if self.synthetic else "operator"

    def reader(self, *, confirmation_id: int | None = None) -> GitHubReader:
        if self.fixture_sha256 is not None:
            raw = private.read(self.root / "github-fixture.json")
            if sha(raw) != self.fixture_sha256:
                refuse("fixture_changed")
            routes = parse_document(raw)
            if confirmation_id is not None:
                # An independent fixture authority supplies the later live comment.
                # Never infer its body or permission from the triggering event.
                receipt = private.reopen(
                    self.root / "confirmation-fixture.json", self.key
                )
                if (
                    set(receipt) != {"schema", "control_sha256", "comment"}
                    or receipt["schema"] != "sensei.autofix-fixture-comment/1"
                    or receipt["control_sha256"] != self.control_sha256
                    or receipt["comment"]["id"] != confirmation_id
                ):
                    refuse("comment_changed")
                path = (
                    f"/repos/{self.scope.repository}/issues/comments/{confirmation_id}"
                )
                if path in routes:
                    refuse("comment_changed")
                routes[path] = receipt["comment"]
            return GitHubReader(cast(GitHubHttp, _Fixture(routes)), "")
        credential = os.environ.get(_READ_TOKEN, "")
        if not credential.strip():
            refuse("operator_read_token_required")
        return GitHubReader.authenticated(credential)

    def route(
        self, *, now: int, runtime: CodeRuntime | None = None, execution: str = "local"
    ) -> CodeSelection:
        return resolve_code(
            self.config,
            capabilities=lambda: (runtime or self.code).invoke(
                "capabilities", root=self.root
            ),
            authorize=lambda _: self.grant,
            version=self.code.version,
            platform=sys.platform,
            execution=execution,
            now=now,
            synthetic=self.synthetic,
        )

    def session(
        self,
        *,
        pr: str,
        head: str,
        label: str,
        source: CommentSource | None = None,
        runtime: CodeRuntime | None = None,
        action: str = "propose",
        now: Callable[[], int] = clock,
    ) -> Session:
        if (
            pr != f"{self.scope.repository}#{self.scope.pull_request}"
            or head != self.scope.head_sha
        ):
            refuse("wrong_subject")
        if (runtime is None) != (source is None):
            refuse("wrong_execution_environment")
        hosted = source is not None

        def admit() -> Admission:
            return self.reader().admit(
                scope=self.scope,
                app=self.app,
                expected_head=head,
                label=label,
                now=now(),
                source=source,
                action=action,
            )

        first = admit()
        selection = self.route(
            now=now(), runtime=runtime, execution="hosted" if hosted else "local"
        )

        def current() -> Admission:
            # Reopen the trusted policy and installed pair before a new effect.
            if load_enrollment(self.root, now=now()) != self:
                refuse("control_changed")
            return admit()

        return Session(
            self.root,
            first,
            selection,
            runtime or self.code,
            self.key,
            self.control_sha256,
            self.review_build_sha256,
            self.code.build_sha256,
            now,
            current,
        )


def load_enrollment(root: Path, *, now: int) -> Enrollment:
    private.directory(root)
    data = private.read(root / "enrollment.json")
    try:
        doc = parse_document(data)
    except ReviewInputError:
        doc = None
    if (
        doc is None
        or set(doc) != _FIELDS
        or doc["schema"] != "sensei.autofix-enrollment/1"
    ):
        refuse("invalid_enrollment")
    if any(
        type(doc[name]) is not dict or set(doc[name]) != expected
        for name, expected in _SECTIONS.items()
    ):
        refuse("invalid_enrollment")
    config = doc["code"]
    if any(
        type(value) is not str and not (name == "home" and value is None)
        for name, value in config.items()
    ):
        refuse("invalid_enrollment")
    raw = doc["scope"]
    if type(raw["reads"]) is not list or any(type(p) is not str for p in raw["reads"]):
        refuse("invalid_enrollment")
    scope_fields: Document = raw | {"reads": tuple(raw["reads"])}
    scope = RepairScope(**scope_fields)
    scope.validate(now=now)
    app = ReviewApp(**doc["app"])
    app.validate()
    cfg = checked_policy(private.read(root / "policy.yml"), scope, root=root)
    if sha(private.read(root / "oracle.json")) != scope.oracle_sha256:
        refuse("oracle_changed")
    code = Installation(
        executable=_path(config["executable"]),
        executable_sha256=config["executable_sha256"],
        version=config["version"],
        wheel=_path(config["wheel"]),
        build_sha256=config["build_sha256"],
        state=_path(config["state"]),
        repository=_path(config["repository"]),
        home=None if config["home"] is None else _path(config["home"]),
    )
    grant = CodeGrant(**doc["grant"])
    synthetic = doc["qualification"] == "synthetic"
    if (
        doc["qualification"] not in ("synthetic", "operator")
        or synthetic != (doc["fixture_sha256"] is not None)
        or synthetic
        and (
            type(doc["fixture_sha256"]) is not str
            or not re.fullmatch(r"[0-9a-f]{64}", doc["fixture_sha256"])
        )
        or synthetic != (grant.authentication == "synthetic")
        or synthetic != (code.home is None)
    ):
        refuse("qualification_changed")
    if (
        synthetic
        and sha(private.read(root / "github-fixture.json")) != doc["fixture_sha256"]
    ):
        refuse("fixture_changed")
    code.check(root)
    _builds(doc, code)
    key = private.read(root / "seal.key", maximum=32)
    if len(key) != 32:
        refuse("seal_key_invalid")
    private.directory(root / "records")
    return Enrollment(
        root,
        scope,
        app,
        code,
        cfg,
        grant,
        digest(doc),
        doc["review_build_sha256"],
        doc["fixture_sha256"],
        key,
    )
