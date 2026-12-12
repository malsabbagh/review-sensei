#!/usr/bin/env python3
"""Sign one CI-qualified prepared release with the dedicated GPG key."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from enum import Enum
from pathlib import Path
from typing import Any

import prepare_release as prep
import release_docs as docs
import release_docs_bot as bot
from sync_release_docs import git

OWNER_ID = 13791232
SIGNING_SECRET_NAMES = ("RELEASE_SIGNING_PRIVATE_KEY", "RELEASE_SIGNING_PASSPHRASE")


class Operation(Enum):
    IMPORT_KEY = "gpg import dedicated key"
    LIST_KEYS = "gpg list dedicated keys"
    SIGN_TAG = "git sign release tag"
    READ_TAG = "git read local signed tag object"
    STOP_AGENT = "gpgconf stop signing agent"
    DELETE_TAG = "git delete local release tag"


class SigningCommandError(ValueError):
    """Only fixed operation labels and exit status, never command diagnostics."""


def cleanup(actions: list[tuple[str, Callable[[], Any]]]) -> None:
    primary_error = sys.exception()
    failures = []
    for operation, action in actions:
        try:
            action()
        except Exception as exc:
            # Cleanup must continue and cannot replace an active signing error.
            # Only our own command error has guaranteed public-only content.
            failures.append(
                str(exc)
                if isinstance(exc, SigningCommandError)
                else f"{operation} failed ({type(exc).__name__}); private diagnostics withheld"
            )
    if failures:
        detail = "; ".join(failures)
        if primary_error is None:
            raise ValueError(f"release signing cleanup failed: {detail}")
        print(f"release signing cleanup warning: {detail}", file=sys.stderr)


@contextmanager
def signing_home() -> Iterator[Path]:
    temporary = tempfile.TemporaryDirectory(prefix="release-signing-")
    try:
        yield Path(temporary.name)
    finally:
        cleanup([("remove temporary signing directory", temporary.cleanup)])


def signing_identity() -> tuple[str, str]:
    fingerprint = os.environ.get("RELEASE_SIGNING_FINGERPRINT", "")
    email = os.environ.get("RELEASE_SIGNING_EMAIL", "")
    if not re.fullmatch(r"[A-F0-9]{40}", fingerprint):
        raise ValueError("dedicated release GPG fingerprint is not configured")
    if not re.fullmatch(r"[A-Za-z0-9._+%-]+@[A-Za-z0-9.-]+", email):
        raise ValueError("dedicated release signing email is not configured")
    return fingerprint, email


def registered_identity(fingerprint: str, email: str) -> None:
    keys = bot.api("users/malsabbagh/gpg_keys?per_page=100")
    matches = [
        key for key in keys if key.get("key_id", "").upper() == fingerprint[-16:]
    ]
    if len(matches) != 1 or (
        matches[0].get("can_sign") is not True
        or matches[0].get("revoked") is not False
        or not any(
            item.get("email") == email and item.get("verified") is True
            for item in matches[0].get("emails", [])
        )
    ):
        raise ValueError(
            "dedicated release key/email is not registered and verified on GitHub"
        )


def publication_gates(name: str) -> None:
    """Require Mo as the sole reviewer; never create or relax environments."""
    environment = docs.api(f"environments/{name}")
    rules = [
        rule
        for rule in environment.get("protection_rules", [])
        if rule.get("type") == "required_reviewers"
    ]
    if environment.get("name") != name or len(rules) != 1:
        raise ValueError("publication requires the existing owner approval gates")
    reviewers = rules[0].get("reviewers", [])
    if len(reviewers) != 1 or (
        reviewers[0].get("type") != "User"
        or reviewers[0].get("reviewer", {}).get("id") != OWNER_ID
        or reviewers[0].get("reviewer", {}).get("login") != "malsabbagh"
    ):
        raise ValueError(f"{name} publication must await Mo's approval")


def qualify(root: Path, sha: str, version: str, date: str) -> dict[str, Any]:
    prep.inputs(version, date, sha)
    if prep.remote_main() != sha:
        raise ValueError("main advanced before signing; prepare fresh reviewed source")
    receipt = prep.verify_commit(root, sha)
    if receipt["version"] != version or receipt["release_date"] != date:
        raise ValueError("signed release intent differs from the prepared receipt")
    if prep.ci_once(sha) is None:
        raise ValueError("prepared source CI is not terminal success")
    publication_gates("pypi")
    return receipt


def run(
    args: list[str],
    *,
    operation: Operation,
    env: dict[str, str],
    cwd: Path | None = None,
    stdin_text: str | None = None,
    pass_fds: tuple[int, ...] = (),
) -> str:
    # Never print command output on failure: GPG and credential tools can
    # return private input in diagnostics. Only public tag metadata is emitted.
    try:
        result = subprocess.run(
            args,
            env=env,
            cwd=cwd,
            capture_output=True,
            text=True,
            input=stdin_text,
            pass_fds=pass_fds,
        )
    except OSError as exc:
        raise SigningCommandError(
            f"{operation.value} failed ({type(exc).__name__}); private diagnostics withheld"
        ) from None
    if result.returncode:
        raise SigningCommandError(
            f"{operation.value} failed with exit code {result.returncode}; private diagnostics withheld"
        )
    return result.stdout


def valid_signature(status: str, fingerprint: str) -> None:
    records = re.findall(r"^\[GNUPG:\] VALIDSIG (\S+) .*$", status, re.MULTILINE)
    if records != [fingerprint] or re.search(
        r"^\[GNUPG:\] (?:BADSIG|ERRSIG|EXPSIG|EXPKEYSIG|REVKEYSIG)\b",
        status,
        re.MULTILINE,
    ):
        raise ValueError("tag is not validly signed by the dedicated release key")


@contextmanager
def local_signed_tags(
    root: Path,
    sha: str,
    selected: list[tuple[str, str]],
    fingerprint: str,
    email: str,
    *,
    signing_secrets: Mapping[str, str] | None = None,
) -> Iterator[tuple[dict[str, str], list[tuple[str, str]]]]:
    """Create and verify local annotations; callers retain all remote authority."""
    with signing_home() as home:
        home.chmod(0o700)
        secrets = os.environ if signing_secrets is None else signing_secrets
        private_key, passphrase = (
            secrets.get(name, "") for name in SIGNING_SECRET_NAMES
        )
        if not private_key or not passphrase:
            raise ValueError("dedicated signing secret is missing")
        # GPG consumes a single line. A small bound ensures one atomic pipe
        # write on the POSIX signing runner, without a background writer.
        passphrase_line = passphrase.encode("utf-8") + b"\n"
        if (
            len(passphrase_line) > 512
            or b"\r" in passphrase_line
            or b"\n" in passphrase_line[:-1]
        ):
            raise ValueError(
                "dedicated signing passphrase must be a single bounded line"
            )
        env = {
            key: value
            for key, value in os.environ.items()
            if key not in (*SIGNING_SECRET_NAMES, "RS_GPG_SIGN_PIPE_FD")
            and not key.startswith("GIT_CONFIG_")
        }
        env.update(
            GNUPGHOME=str(home), GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull
        )
        gpg = ["gpg", "--batch", "--no-tty", "--homedir", str(home)]
        created: list[str] = []
        try:
            run(
                [*gpg, "--import"],
                operation=Operation.IMPORT_KEY,
                env=env,
                stdin_text=private_key,
            )
            keys = run(
                [*gpg, "--with-colons", "--list-secret-keys"],
                operation=Operation.LIST_KEYS,
                env=env,
            )
            fingerprints = re.findall(r"^fpr:::::::::([A-F0-9]+):", keys, re.MULTILINE)
            if fingerprints != [fingerprint]:
                raise ValueError(
                    "imported key differs from the pinned single signing key"
                )
            uids = [
                line.split(":")[9]
                for line in keys.splitlines()
                if line.startswith("uid:")
            ]
            if uids != [f"ReviewSensei Release Marshal <{email}>"]:
                raise ValueError(
                    "imported dedicated key identity differs from the tagger"
                )
            # Signing receives only a fresh read descriptor; verification receives none.
            wrapper = home / "gpg-sign"
            wrapper.write_text(
                "#!/bin/sh\n"
                'if [ -n "${RS_GPG_SIGN_PIPE_FD:-}" ]; then\n'
                "  exec gpg --batch --no-tty --pinentry-mode loopback "
                '--passphrase-fd "$RS_GPG_SIGN_PIPE_FD" "$@"\n'
                "fi\n"
                'exec gpg --batch --no-tty "$@"\n',
                encoding="utf-8",
            )
            wrapper.chmod(0o700)
            command = [
                "git",
                "-C",
                str(root),
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "gpg.format=openpgp",
                "-c",
                f"gpg.program={wrapper}",
                "-c",
                f"user.signingkey={fingerprint}!",
                "-c",
                "user.name=ReviewSensei Release Marshal",
                "-c",
                f"user.email={email}",
            ]
            signed: list[tuple[str, str]] = []
            for tag, message in selected:
                read_fd, write_fd = os.pipe()
                try:
                    try:
                        if os.write(write_fd, passphrase_line) != len(passphrase_line):
                            raise ValueError("could not supply signing passphrase")
                    finally:
                        os.close(write_fd)
                    run(
                        [*command, "tag", "--sign", tag, sha, "-m", message],
                        operation=Operation.SIGN_TAG,
                        env={**env, "RS_GPG_SIGN_PIPE_FD": str(read_fd)},
                        pass_fds=(read_fd,),
                    )
                finally:
                    os.close(read_fd)
                created.append(tag)
                tag_object = run(
                    [*command, "rev-parse", "--verify", f"refs/tags/{tag}^{{tag}}"],
                    operation=Operation.READ_TAG,
                    env=env,
                ).strip()
                if not docs.SHA.fullmatch(tag_object):
                    raise ValueError("invalid local signed tag object identity")
                verified = subprocess.run(
                    [*command, "verify-tag", "--raw", tag_object],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                if verified.returncode:
                    raise SigningCommandError(
                        "git verify release tag failed with exit code "
                        f"{verified.returncode}; private diagnostics withheld"
                    )
                valid_signature(verified.stderr, fingerprint)
                print(
                    json.dumps(
                        {
                            "prepared_tag": tag,
                            "tag_object_sha": tag_object,
                            "source_sha": sha,
                            "fingerprint": fingerprint,
                        }
                    )
                )
                signed.append((tag, tag_object))
            yield env, signed
        finally:
            # Ephemeral runner keyring; no private artifact/cache is uploaded.
            actions: list[tuple[str, Callable[[], Any]]] = [
                (
                    Operation.STOP_AGENT.value,
                    lambda: run(
                        ["gpgconf", "--homedir", str(home), "--kill", "all"],
                        operation=Operation.STOP_AGENT,
                        env=env,
                    ),
                )
            ]
            if created:
                actions.extend(
                    (
                        Operation.DELETE_TAG.value,
                        lambda tag=tag: run(
                            ["git", "-C", str(root), "tag", "--delete", tag],
                            operation=Operation.DELETE_TAG,
                            env=env,
                        ),
                    )
                    for tag in created
                )
            cleanup(actions)


def sign(
    root: Path,
    sha: str,
    version: str,
    date: str,
    github_version: str | None = None,
) -> dict[str, str]:
    prep.workflow_context()
    fingerprint, email = signing_identity()
    if git(root, "remote", "get-url", "origin").removesuffix(".git") != (
        f"https://github.com/{docs.REPOSITORY}"
    ):
        raise ValueError("signing origin must be the fixed release repository")
    bot.check(
        os.environ.get("RELEASE_DOCS_APP_ID", ""),
        os.environ.get("RELEASE_DOCS_APP_SLUG", ""),
    )
    registered_identity(fingerprint, email)
    qualify(root, sha, version, date)
    if github_version is None:
        selected = [("v" + version, f"ReviewSensei {version}")]
    else:
        receipt = prep.receipt_record(root)
        if receipt["github_version"] != github_version:
            raise ValueError("hosted release intent differs from the prepared receipt")
        selected = []
        if receipt["engine_tag"]:
            selected.append((receipt["engine_tag"], f"ReviewSensei {version}"))
        if receipt["github_tag"]:
            selected.append(
                (
                    receipt["github_tag"],
                    f"review-sensei-github {receipt['github_version']}",
                )
            )
            publication_gates("pypi-github")
        if not selected:
            raise ValueError("prepared release has no tag")
    # Deliberately refuse even a same-version existing tag. Publication retry
    # belongs to the existing Release run, never a second signing operation.
    for tag, _message in selected:
        if tag.startswith("github-v"):
            prep.unused_github(tag.removeprefix("github-v"))
        else:
            prep.unused(tag.removeprefix("v"))
    with local_signed_tags(root, sha, selected, fingerprint, email) as (env, signed):
        # Refresh every authority after importing/signing, just before write.
        qualify(root, sha, version, date)
        for tag, _message in selected:
            if tag.startswith("github-v"):
                prep.unused_github(tag.removeprefix("github-v"))
            else:
                prep.unused(tag.removeprefix("v"))
        if any(tag.startswith("github-v") for tag, _message in selected):
            publication_gates("pypi-github")
        bot.check(
            os.environ["RELEASE_DOCS_APP_ID"], os.environ["RELEASE_DOCS_APP_SLUG"]
        )
        registered_identity(fingerprint, email)
        if prep.remote_main() != sha or prep.ci_once(sha) is None:
            raise ValueError("main/CI advanced before immutable tag push")
        for tag, tag_object in signed:
            pushed = subprocess.run(
                [
                    "git",
                    "-C",
                    str(root),
                    "-c",
                    "credential.helper=",
                    "-c",
                    "credential.helper=!gh auth git-credential",
                    "push",
                    "origin",
                    f"{tag_object}:refs/tags/{tag}",
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            # Reconcile a dropped push response only against this exact
            # verified object. Never delete, update or force a remote tag.
            remote_object, remote_source = docs.signed_python_tag_identity(tag)
            if (remote_object, remote_source) != (tag_object, sha):
                raise ValueError(
                    "remote signed tag does not match the exact created object"
                )
            if pushed.returncode:
                print(
                    "git push release tag returned exit code "
                    f"{pushed.returncode}; exact GitHub-verified object reconciled"
                )
        first_tag, first_object = signed[0]
        result = {
            "tag": first_tag,
            "source_sha": sha,
            "tag_object_sha": first_object,
            "fingerprint": fingerprint,
        }
        if len(signed) > 1:
            result["github_tag"] = signed[1][0]
            result["github_tag_object_sha"] = signed[1][1]
        return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check-publication-gates",
        nargs="?",
        const="pypi",
        choices=("pypi", "pypi-github", "npm"),
    )
    parser.add_argument("--root", type=Path)
    parser.add_argument("--sha")
    parser.add_argument("--version")
    parser.add_argument("--date")
    parser.add_argument("--github-version")
    args = parser.parse_args()
    try:
        if args.check_publication_gates:
            publication_gates(args.check_publication_gates)
            print(f"{args.check_publication_gates} retains Mo's required-reviewer gate")
            return 0
        if any(
            value is None for value in (args.root, args.sha, args.version, args.date)
        ):
            raise ValueError("signing requires root, exact SHA, version and date")
        result = sign(
            args.root.resolve(),
            args.sha,
            args.version,
            args.date,
            args.github_version,
        )
        print(json.dumps(result))
        summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary:
            tags = result["tag"]
            if "github_tag" in result:
                tags = f"{tags}` and `{result['github_tag']}"
            with Path(summary).open("a", encoding="utf-8") as handle:
                handle.write(
                    f"\nDedicated-key signed `{tags}` on `{result['source_sha']}`; "
                    f"GitHub verified tag object `{result['tag_object_sha']}`.\n\n"
                    "Release builds from this source. npm and PyPI each await Mo's environment approval. "
                    "Approval authorizes publication; it is not a cryptographic signature.\n"
                )
    except (
        ValueError,
        OSError,
        KeyError,
        TypeError,
        subprocess.CalledProcessError,
    ) as exc:
        detail = str(exc) if isinstance(exc, ValueError) else type(exc).__name__
        print(f"release signing stopped: {detail}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
