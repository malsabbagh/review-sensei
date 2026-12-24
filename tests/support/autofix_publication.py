"""Synthetic-only registration for isolated operator tests and installed qualification."""

from __future__ import annotations

import hmac
from pathlib import Path

from review_sensei.autofix import private
from review_sensei.autofix.contract import canonical, digest, parse_document
from review_sensei.autofix.installed import sha


def _install_role(path: Path, expected: bytes) -> str:
    """Pin the installed binary fixture, checking it against the intended bytes."""
    if type(expected) is not bytes or not 32 <= len(expected) <= 64:
        raise ValueError("invalid synthetic role")
    private.create(path, expected)
    installed = private.read(path, maximum=64)
    if not hmac.compare_digest(installed, expected):
        raise ValueError("synthetic role mismatch")
    return sha(installed)


def install_synthetic_publisher(
    root,
    *,
    state_dir,
    authorization_key,
    receipt_key,
    publisher_id=41,
    committer_id=41,
    route="local",
    executable=None,
    expires_at=None,
    max_preflight_age_seconds=60,
    signature_required=False,
    dco_required=False,
    coauthor_id=None,
):
    """Supply only a synthetic inventory, launcher and test keys. Creates no Code files."""
    root = Path(root)
    inventory = parse_document(private.read(root / "enrollment.json"))
    assert inventory["qualification"] == "synthetic"
    launcher = Path(executable or inventory["code"]["executable"])
    folder = root / "publisher"
    folder.mkdir(mode=0o700)
    (folder / "ready").mkdir(mode=0o700)
    settings = dict(
        schema="sensei.autofix-publisher-control/1",
        enabled=True,
        enrollment_sha256=digest(inventory),
        executable=str(launcher),
        executable_sha256=sha(launcher.read_bytes()),
        state_dir=str(state_dir),
        route=route,
        qualification="synthetic",
        publisher_id=publisher_id,
        committer_id=committer_id,
        signature_required=signature_required,
        dco_required=dco_required,
        coauthor_id=coauthor_id,
        expires_at=inventory["scope"]["expires_at"]
        if expires_at is None
        else expires_at,
        max_preflight_age_seconds=max_preflight_age_seconds,
        proposal_key_sha256=sha(private.read(root / "seal.key", maximum=32)),
        authorization_key_sha256=_install_role(
            folder / "authorization.key", authorization_key
        ),
        receipt_key_sha256=_install_role(folder / "receipt.key", receipt_key),
    )
    private.create(folder / "control.json", canonical(settings))
    return settings


def _ready_record(folder, body):
    key = hmac.digest(
        private.read(folder / "receipt.key", maximum=64),
        b"codesensei:autofix-publisher-ready-key:v1\0"
        + bytes.fromhex(body["authorization_sha256"]),
        "sha256",
    )
    return {
        "body": body,
        "mac_sha256": hmac.digest(
            key, b"codesensei:autofix-publisher-ready:v1\0" + canonical(body), "sha256"
        ).hex(),
    }


def install_synthetic_ready(root, *, authorization, grant, postimages):
    """Stand in for the independent test publisher after it has staged both signed records."""
    folder = Path(root) / "publisher"
    settings = parse_document(private.read(folder / "control.json"))
    assert settings["qualification"] == "synthetic"
    auth = authorization["body"]
    assert grant["body"]["authorization_sha256"] == digest(authorization)
    assert postimages["body"]["proposal_digest"] == auth["proposal_digest"]
    assert postimages["body"]["qualification"] in ("local", "synthetic")
    body = dict(
        schema="sensei.autofix-publisher-ready/1",
        authorization_sha256=digest(authorization),
        proposal_digest=auth["proposal_digest"],
        operation_key=auth["operation_key"],
        control_sha256=digest(settings),
        grant_sha256=digest(grant),
        postimages_sha256=digest(postimages),
        checked_at=grant["body"]["checked_at"],
        expires_at=grant["body"]["expires_at"],
    )
    marker = _ready_record(folder, body)
    private.create(
        folder / "ready" / (digest(authorization) + ".json"), canonical(marker)
    )
    return marker
