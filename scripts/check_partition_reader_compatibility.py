"""Immutable historical readers reject partition authority without old fallback."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parents[1]
QUEUE_READER = "ba89418d21898d14e6d1e535a5409c47c7cff3b2"
# Keep these pins and the schema lane historical-reader fetch list in ci.yml in sync.
READERS = (
    "5a121dfe39fb978c7d71def0d08dc570aad83f1d",  # published v0.6.16
    "70305207647c22595660e5ebb9e4a33991489ffe",  # pre-partition main
)


def assert_archived_origins(source: Path, *modules: ModuleType) -> None:
    """Refuse current or installed implementation leakage before assertions."""
    source = source.resolve()
    for module in modules:
        origin = module.__file__
        if origin is None or not Path(origin).resolve().is_relative_to(source):
            raise RuntimeError(
                "historical reader implementation is outside archived source"
            )


def pinned_sources_available() -> bool:
    for commit in (*READERS, QUEUE_READER):
        try:
            result = subprocess.run(
                ["git", "cat-file", "-e", f"{commit}^{{commit}}"],
                cwd=ROOT,
                env=dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_NO_REPLACE_OBJECTS="1"),
                capture_output=True,
                timeout=10,
            )
        except (OSError, subprocess.TimeoutExpired):
            result = None
        if result is None or result.returncode != 0:
            print(
                f"historical reader check: pinned source {commit} is unavailable locally; fetch the exact object first",
                file=sys.stderr,
            )
            return False
    return True


def archive_source(commit: str) -> bytes | None:
    try:
        return subprocess.run(
            ["git", "archive", "--format=tar", commit, "src"],
            cwd=ROOT,
            env=dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_NO_REPLACE_OBJECTS="1"),
            check=True,
            capture_output=True,
            timeout=30,
        ).stdout
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        print(
            f"historical reader check: pinned source {commit} is unavailable locally; fetch the exact object first",
            file=sys.stderr,
        )
        return None


def worker(source: Path, fixture_path: Path) -> None:
    sys.path.insert(0, str(source))
    import review_sensei.hosting.github.http as http_module
    import review_sensei.hosting.github.session_ledger as hosted_module
    from review_sensei.hosting.github.http import GitHubHttp
    from review_sensei.hosting.github.session_ledger import (
        GitHubIssueCommentSessionLedger,
    )

    import review_sensei.session as core_module
    from review_sensei.errors import ReviewInputError
    from review_sensei.session import LocalSessionLedger, SessionIdentity

    assert_archived_origins(source, core_module, http_module, hosted_module)

    payload = json.loads(fixture_path.read_text())
    identity = SessionIdentity(**payload["identity"])

    # A latest authenticated partition root alongside an older clean comment
    # must withhold, even though an immutable reader cannot resolve parts.
    class Response:
        status = 200
        headers: dict[str, str] = {}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, size):
            return json.dumps(payload["comments"]).encode()[:size]

    http = GitHubHttp(
        api_url="https://api.github.test", opener=lambda request, timeout: Response()
    )
    hosted = GitHubIssueCommentSessionLedger(
        http, token="synthetic", app_slug="sensei[bot]"
    )
    loaded = hosted.load(identity)
    if (
        loaded.status not in {"integrity-failed", "conflict"}
        or loaded.record is not None
    ):
        raise AssertionError("historical reader exposed old clean authority")
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "owner%2Frepo" / f"{identity.pull_request}.json"
        path.parent.mkdir()
        path.write_text(json.dumps(payload["record"]))
        local = LocalSessionLedger(Path(directory))
        loaded = local.load(identity)
        if loaded.status != "integrity-failed" or loaded.record is not None:
            raise AssertionError("historical local reader accepted partition authority")
        try:
            local.initialize(identity)
        except ReviewInputError:
            pass
        else:
            raise AssertionError(
                "historical local reader initialized over unreadable authority"
            )
    print(
        f"PASS verified archived source {source.resolve()}: immutable reader {source.parent.name}: partition latest authority withholds"
    )


def main() -> int:
    if len(sys.argv) == 4 and sys.argv[1] == "--worker":
        worker(Path(sys.argv[2]), Path(sys.argv[3]))
        return 0
    if not pinned_sources_available():
        return 1
    sys.path[:0] = [
        str(ROOT / "src"),
        str(ROOT / "packages/python/review-sensei-github/src"),
        str(ROOT),
    ]
    import review_sensei_github.publication as current_hosted
    from review_sensei_github.session_ledger import render_session_comment

    import review_sensei.models as current_core
    from review_sensei.session import LocalSessionLedger, SessionRecord
    from tests.core.test_assessment_queue_storage import activate
    from tests.github import test_review_transaction as fixture
    from tests.github.test_authenticated_partitions import checkpoint

    assert_archived_origins(ROOT / "src", current_core)
    assert_archived_origins(
        ROOT / "packages/python/review-sensei-github/src", current_hosted
    )

    with tempfile.TemporaryDirectory(prefix="lane-a-readers-") as temporary:
        directory = Path(temporary)
        ledger = LocalSessionLedger(directory / "ledger", enable_partition_writes=True)
        checkpoint(ledger, 250)
        record = ledger.load(fixture.IDENTITY, now=fixture.NOW).record
        if record is None:
            raise AssertionError("current partition reader failed")
        comments = [
            {
                "id": 1,
                "body": render_session_comment(
                    repository_id=99,
                    pull_request=fixture.IDENTITY.pull_request,
                    record=SessionRecord.create(fixture.IDENTITY, now=fixture.NOW),
                ),
                "user": {"id": 55, "login": "sensei[bot]", "type": "Bot"},
            },
            {
                "id": 2,
                "body": render_session_comment(
                    repository_id=99,
                    pull_request=fixture.IDENTITY.pull_request,
                    record=record,
                ),
                "user": {"id": 55, "login": "sensei[bot]", "type": "Bot"},
            },
        ]
        data_path = directory / "fixture.json"
        data_path.write_text(
            json.dumps(
                {
                    "identity": {
                        "repository": fixture.IDENTITY.repository,
                        "repository_id": 99,
                        "pull_request": fixture.IDENTITY.pull_request,
                    },
                    "record": record.to_dict(),
                    "comments": comments,
                }
            )
        )
        queue_ledger = LocalSessionLedger(
            directory / "queue-ledger", enable_partition_writes=True
        )
        queue_ledger.initialize(fixture.IDENTITY, now=fixture.NOW)
        queue_record, _ = activate(queue_ledger)
        queue_fixture = json.loads(data_path.read_text())
        queue_fixture["record"] = queue_record.to_dict()
        queue_fixture["comments"][1]["body"] = render_session_comment(
            repository_id=99,
            pull_request=fixture.IDENTITY.pull_request,
            record=queue_record,
        )
        queue_path = directory / "queue-fixture.json"
        queue_path.write_text(json.dumps(queue_fixture))
        for commit in (*READERS, QUEUE_READER):
            archive = archive_source(commit)
            if archive is None:
                return 1
            target = directory / commit
            with tarfile.open(fileobj=io.BytesIO(archive)) as tree:
                for member in tree.getmembers():
                    path = Path(member.name)
                    if (
                        path.is_absolute()
                        or ".." in path.parts
                        or path.parts[0] != "src"
                    ):
                        raise ValueError("invalid archived reader path")
                    if member.isdir():
                        continue
                    if not member.isfile():
                        raise ValueError("reader archive must contain regular files")
                    destination = target / path
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    stream = tree.extractfile(member)
                    if stream is None:
                        raise ValueError("reader archive missing bytes")
                    destination.write_bytes(stream.read())
            for fixture_document in (
                (data_path, queue_path) if commit in READERS else (queue_path,)
            ):
                subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        "-B",
                        str(Path(__file__).resolve()),
                        "--worker",
                        str(target / "src"),
                        str(fixture_document),
                    ],
                    cwd=directory,
                    check=True,
                )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
