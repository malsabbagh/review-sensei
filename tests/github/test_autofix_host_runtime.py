"""Credential-free hosted transport tests. The peer is outside the Review package."""

import hashlib
import hmac
import os
import time
from dataclasses import replace
from pathlib import Path

import pytest
from review_sensei_github.autofix_host_runtime import HostRuntime

from review_sensei.autofix import private
from review_sensei.autofix.contract import canonical, digest, operation_key
from review_sensei.autofix.installed import Installation, sha
from review_sensei.errors import ReviewInputError

pytestmark = pytest.mark.skipif(os.name != "posix", reason="Private POSIX controller")
CONTROLLER = "35007bfa-0ec0-42f8-8857-62f8ebdb5c4e"
EXTENSION = "code-sensei:autofix-host-v1"
SECRET = bytes(range(32))
PATCH = b"synthetic private patch"


def signed(kind, body):
    domain = f"code-sensei:autofix-host-{kind}/1".encode() + b"\0"
    mac = hmac.new(SECRET, domain + canonical(body), hashlib.sha256)
    return {**body, "mac_sha256": mac.hexdigest()}


class Peer:
    def __init__(self, base, monkeypatch):
        self.calls = []
        self.checks = []
        self.claims = {}
        self.grant = {}
        self.capability = {}
        self.verified = True
        self.mutate = lambda phase, value: value
        self.root = base / "review"
        controller = base / "controller"
        service = base / "service"
        installation = Installation(
            base / "venv/bin/code-sensei",
            "1" * 64,
            "0.1.0a1",
            base / "code.whl",
            "2" * 64,
            base / "State",
            base / "source",
            None,
        )
        for folder in (controller, service, self.root, self.root / "records"):
            folder.mkdir(mode=0o700)
        private.create(service / "admission.key", SECRET)
        self.runtime = HostRuntime(installation, controller, service, CONTROLLER)
        self.request = {
            "schema": "sensei.autofix-request/1",
            "repository": "example/repository",
            "repository_id": 101,
            "pull_request": 42,
            "head_repository_id": 101,
            "head_ref": "topic",
            "base_sha": "1" * 40,
            "merge_base_sha": "1" * 40,
            "head_sha": "2" * 40,
            "tree_sha": "3" * 40,
            "review_id": 83,
            "result_sha256": "4" * 64,
            "finding_id": "5" * 64,
            "evidence_sha256": "6" * 64,
            "diff_sha256": "7" * 64,
            "actor_id": 99,
            "source_kind": "issue_comment",
            "source_id": 1234,
            "source_sha256": "8" * 64,
            "policy_sha256": "9" * 64,
            "oracle_sha256": "a" * 64,
            "behavior": "Retain the first limit.",
            "files": [
                {
                    "path": "rules.json",
                    "access": "write",
                    "mode": "100644",
                    "blob_sha": "b" * 40,
                }
            ],
            "provider": "codex",
            "model": "synthetic-model",
            "configuration_sha256": "c" * 64,
            "effects": ["propose"],
            "expires_at": int(time.time()) + 3600,
        }
        self.record = (
            self.root
            / "records"
            / digest(
                {
                    "repository": 101,
                    "pr": 42,
                    "head": "2" * 40,
                    "finding": "5" * 64,
                }
            )
        )
        self.record.mkdir(mode=0o700)
        self.path = self.record / "request.json"
        self.write_request()
        monkeypatch.setattr(
            Installation, "check", lambda _, root: self.checks.append(root)
        )
        monkeypatch.setattr(
            Installation, "command", lambda _, *a, **kw: self.command(*a, **kw)
        )

    def write_request(self, **updates):
        self.request.update(updates)
        self.request["operation_key"] = operation_key(self.request)
        self.path.unlink(missing_ok=True)
        private.create(self.path, canonical(self.request))
        self.args = dict(
            root=self.root, request_path=self.path, key=self.request["operation_key"]
        )

    def invoke(self, action, **options):
        return self.runtime.invoke(action, **{**self.args, **options})

    def command(self, args, *, key, hosted):
        phase = args[1]
        self.calls.append((phase, "--read-only" in args))
        assert self.checks == [self.root] * len(self.calls)
        assert hosted is True and args[:4] == [
            "autofix-host",
            phase,
            "--controller",
            str(self.runtime.controller),
        ]
        assert not {"--repository", "--oracle", "--fixture", "--model"}.intersection(
            args
        )
        assert ("--review-service" in args) == (
            phase == "authorize" or "--patch-output" in args
        )
        proof = self.record / "host-admission.json"
        binding = {
            "controller_id": CONTROLLER,
            "operation_key": key,
            "request_sha256": digest(self.request) if key else None,
        }
        if phase == "capabilities":
            assert key is None and len(args) == 4
            data = {
                "schema": "sensei.autofix-capabilities/1",
                "version": "0.1.0a1",
                "platform": "linux",
                "default_provider": None,
                "profiles": [
                    {
                        "provider": "codex",
                        "model": "synthetic-model",
                        "effort": "high",
                        "backend": None,
                        "context": "native-only",
                        "keyed": True,
                        "configuration_sha256": self.request["configuration_sha256"],
                        "available": True,
                        "reason": None,
                        **self.capability,
                    }
                ],
            }
        else:
            assert args[args.index("--request") + 1] == str(self.path)
            assert key == self.request["operation_key"]
            if phase == "authorize":
                assert args[args.index("--admission-output") + 1] == str(proof)
                grant = signed(
                    "admission",
                    {
                        **binding,
                        "schema": "sensei.autofix-host-admission/1",
                        "registration_sha256": "d" * 64,
                        "expires_at": self.request["expires_at"],
                        **self.grant,
                    },
                )
                private.create(proof, canonical(grant))
                data = {"state": "authorized", "admission_sha256": digest(grant)}
            else:
                assert args[args.index("--admission") + 1] == str(proof)
                if "--patch-output" in args:
                    private.create(Path(args[args.index("--patch-output") + 1]), PATCH)
                if phase in ("propose", "read"):
                    data = {"state": "proposal_ready", "patch_sha256": sha(PATCH)}
                elif phase == "verify":
                    data = {
                        "schema": "sensei.autofix-verification/1",
                        "request_sha256": digest(self.request),
                        "operation_key": key,
                        "run_id": "af1887a6-6142-4c6e-9f75-e2584b52f111",
                        "patch_sha256": sha(PATCH),
                        "oracle_sha256": self.request["oracle_sha256"],
                        "environment_sha256": "b" * 64,
                        "head_sha": self.request["head_sha"],
                        "tree_sha": "d" * 40,
                        "diff_sha256": "e" * 64,
                        "baseline": {
                            "expected": "failure",
                            "verdict": "failure",
                            "reason": "expected_failure",
                            "observation_sha256": "f" * 64,
                        },
                        "candidate": {
                            "expected": "pass",
                            "verdict": "pass",
                            "reason": "expected_behavior",
                            "observation_sha256": "a" * 64,
                        },
                        "candidate_files": [
                            {
                                "path": "rules.json",
                                "mode": "100644",
                                "blob_sha": "1" * 40,
                            }
                        ],
                        "status": "verified" if self.verified else "failed",
                        "evidence": "matched",
                        "publication": None,
                        "independently_accepted": False,
                    }
                    data["digest"] = digest(data)
                else:
                    data = {"status": "reproduced"}
        proof = signed(
            "response",
            {
                **binding,
                "schema": "sensei.autofix-host-response/1",
                "phase": phase,
                "qualification": "synthetic",
                "live_enabled": False,
                "accepted": False,
                "workspace_reusable": False,
                "data_sha256": digest(data),
                **self.claims,
            },
        )
        return self.mutate(phase, {"data": data, "extensions": {EXTENSION: proof}})


@pytest.fixture
def peer(tmp_path, monkeypatch):
    return Peer(tmp_path.resolve(), monkeypatch)


def test_independent_observer_never_reauthorizes_or_reexecutes(peer):
    caps = peer.runtime.invoke("capabilities", root=peer.root)
    assert caps["profiles"][0]["model"] == "synthetic-model"
    baseline = peer.invoke("baseline")
    proposal = peer.invoke("propose")
    verification = peer.invoke("verify")
    peer.runtime = replace(peer.runtime)
    assert peer.invoke("baseline", read_only=True) == baseline
    assert peer.invoke("baseline") == baseline
    assert peer.invoke("propose") == peer.invoke("read") == proposal
    assert peer.invoke("verify") == verification
    assert peer.invoke("verify", read_only=True) == verification
    target = peer.record / "proposal.patch"
    assert peer.invoke("read", output=target) == proposal
    assert private.read(target) == PATCH
    with pytest.raises(ReviewInputError, match="host_export_invalid"):
        peer.invoke("read", output=target)
    assert peer.calls == [
        ("capabilities", False),
        ("authorize", False),
        ("baseline", False),
        ("propose", False),
        ("verify", False),
        ("baseline", True),
        ("baseline", True),
        ("read", False),
        ("read", False),
        ("verify", True),
        ("verify", True),
        ("verify", True),
        ("read", False),
    ]


@pytest.mark.parametrize(
    "claims",
    [
        {"controller_id": "another"},
        {"phase": "read"},
        {"request_sha256": "e" * 64},
        {"operation_key": "0" * 64},
        {"qualification": "live"},
        {"live_enabled": True},
        {"accepted": True},
        {"accepted": 0},
        {"workspace_reusable": True},
        {"data_sha256": "1" * 64},
        {"extra": "unexpected"},
    ],
)
def test_even_valid_signatures_must_match_the_exact_closed_receipt(peer, claims):
    peer.claims = claims
    with pytest.raises(ReviewInputError, match="host_response_invalid"):
        peer.invoke("baseline")
    peer.claims.clear()
    with pytest.raises(ReviewInputError, match="host_admission_unconfirmed"):
        peer.invoke("baseline", read_only=True)
    assert peer.calls == [("authorize", False)]


@pytest.mark.parametrize(
    "mode", ("bad-mac", "missing", "extra", "data", "wrong-service")
)
def test_reject_changed_capabilities_or_service(peer, mode):
    def mutate(phase, envelope):
        if mode == "bad-mac":
            envelope["extensions"][EXTENSION]["mac_sha256"] = "a" * 64
        elif mode == "missing":
            envelope.pop("extensions")
        elif mode == "extra":
            envelope["extensions"]["other"] = {}
        elif mode == "data":
            envelope["data"]["version"] = "999"
        elif mode == "wrong-service":
            path = peer.runtime.service / "admission.key"
            path.unlink()
            private.create(path, b"z" * 32)
        return envelope

    peer.mutate = mutate
    with pytest.raises(ReviewInputError, match="host_response_invalid"):
        peer.runtime.invoke("capabilities", root=peer.root)


@pytest.mark.parametrize(
    "grant",
    (
        {"controller_id": "different"},
        {"registration_sha256": "bad"},
        {"expires_at": 3},
        {"request_sha256": "e" * 64},
        {"operation_key": "a" * 64},
        {"extra": True},
    ),
)
def test_unauthenticated_or_unbound_admission_holds_before_baseline(peer, grant):
    peer.grant = grant
    with pytest.raises(ReviewInputError, match="host_admission_invalid"):
        peer.invoke("baseline")
    assert peer.calls == [("authorize", False)]


@pytest.mark.parametrize(
    "phase,again",
    [
        ("baseline", ("baseline", True)),
        ("propose", ("read", False)),
        ("verify", ("verify", True)),
    ],
)
def test_lost_acknowledgement_permits_only_observation(peer, phase, again):
    for earlier in ("baseline", "propose", "verify"):
        if earlier == phase:
            break
        peer.invoke(earlier)

    def lose_reply(current, envelope):
        if current == phase:
            raise OSError("synthetic private path")
        return envelope

    peer.mutate = lose_reply
    with pytest.raises(ReviewInputError, match="host_unavailable") as exc:
        peer.invoke(phase)
    assert "synthetic private path" not in str(exc.value)
    peer.mutate = lambda current, envelope: envelope
    peer.runtime = replace(peer.runtime)
    peer.invoke(phase)
    assert peer.calls[-2:] == [(phase, False), again]


@pytest.mark.parametrize("proof_written", [False, True])
def test_interrupted_authorization_never_releases_the_claim(
    peer, monkeypatch, proof_written
):
    attempts = []

    def interrupted(_installation, args, **kwargs):
        attempts.append(args[1])
        if proof_written:
            peer.command(args, **kwargs)
        raise OSError("private transport detail")

    monkeypatch.setattr(Installation, "command", interrupted)
    with pytest.raises(ReviewInputError, match="host_unavailable"):
        peer.invoke("baseline")
    marker = peer.record / "host-admission.intent"
    first = private.read(marker)
    assert not (peer.record / "host-admission.receipt").exists()
    peer.runtime = replace(peer.runtime)
    for action in ("baseline", "propose"):
        with pytest.raises(
            ReviewInputError,
            match="host_admission_unconfirmed" if proof_written else "host_unavailable",
        ):
            peer.invoke(action)
    assert attempts == ["authorize"]
    assert private.read(marker) == first
    assert not (peer.record / "host-propose.intent").exists()


def test_export_after_lost_verification_reopens_signed_result_without_retry(peer):
    peer.invoke("baseline")
    proposal = peer.invoke("propose")

    def lose_reply(phase, envelope):
        if phase == "verify":
            raise OSError("lost reply")
        return envelope

    peer.mutate = lose_reply
    with pytest.raises(ReviewInputError, match="host_unavailable"):
        peer.invoke("verify")
    peer.runtime = replace(peer.runtime)
    peer.mutate = lambda phase, envelope: envelope
    target = peer.record / "proposal.patch"
    assert peer.invoke("read", output=target) == proposal
    assert peer.calls[-3:] == [("verify", False), ("verify", True), ("read", False)]
    assert private.read(target) == PATCH
    with pytest.raises(ReviewInputError, match="host_export_invalid"):
        peer.invoke("read", output=target)


def test_changed_binding_and_missing_or_replaced_admission_are_not_repaired(peer):
    peer.invoke("baseline")
    original_key = peer.args["key"]
    original_expiry = peer.request["expires_at"]
    peer.write_request(expires_at=original_expiry + 10)
    assert peer.args["key"] == original_key
    with pytest.raises(ReviewInputError, match="host_intent_changed"):
        peer.invoke("propose")
    peer.write_request(expires_at=original_expiry)
    proof = peer.record / "host-admission.json"
    proof.unlink()
    with pytest.raises(ReviewInputError, match="host_unavailable"):
        peer.invoke("baseline")
    replacement = signed(
        "admission",
        {
            "schema": "sensei.autofix-host-admission/1",
            "controller_id": CONTROLLER,
            "operation_key": original_key,
            "request_sha256": digest(peer.request),
            "expires_at": original_expiry,
            "registration_sha256": "e" * 64,
        },
    )
    private.create(proof, canonical(replacement))
    with pytest.raises(ReviewInputError, match="host_admission_unconfirmed"):
        peer.invoke("propose")
    assert peer.calls == [("authorize", False), ("baseline", False)]


@pytest.mark.parametrize(
    "updates",
    (
        {"source_kind": "cli", "source_id": None},
        {"head_repository_id": 102},
        {"provider": "claude-code"},
        {"model": "non-fixture"},
    ),
)
def test_unsupported_subjects_stop_before_authorization(peer, updates):
    peer.write_request(**updates)
    with pytest.raises(ReviewInputError):
        peer.invoke("baseline")
    assert not peer.calls
    assert list(peer.record.iterdir()) == [peer.path]


def test_no_live_authority_or_behavior_selected_from_arguments(peer):
    for action, options in (
        ("register", {}),
        ("authorize", {}),
        ("revoke", {}),
        ("capabilities", {}),
        ("baseline", {"key": "f" * 64}),
        ("baseline", {"request_path": peer.runtime.service / "admission.key"}),
        ("baseline", {"read_only": True}),
        ("baseline", {"output": peer.record / "proposal.patch"}),
        ("read", {"output": peer.root / "outside"}),
        ("read", {"read_only": True}),
        ("propose", {"read_only": True}),
        ("verify", {"read_only": True}),
        ("propose", {}),
    ):
        with pytest.raises(ReviewInputError):
            peer.invoke(action, **options)
    assert not peer.calls
    peer.capability["model"] = "live"
    with pytest.raises(ReviewInputError, match="host_unqualified"):
        peer.runtime.invoke("capabilities", root=peer.root)


def test_no_shared_controls_no_home_or_permissive_service_key(peer):
    for replacement in (
        {"controller_id": "not-a-controller"},
        {"service": peer.root},
        {"controller": peer.runtime.service},
        {"installation": replace(peer.runtime.installation, home=peer.root)},
    ):
        with pytest.raises(ReviewInputError):
            replace(peer.runtime, **replacement).invoke("capabilities", root=peer.root)
    (peer.runtime.service / "admission.key").chmod(0o600)
    with pytest.raises(ReviewInputError, match="host_service_invalid"):
        peer.runtime.invoke("capabilities", root=peer.root)
    assert not peer.calls


def test_private_export_requires_verification_and_exact_bytes(peer):
    peer.invoke("baseline")
    peer.invoke("propose")
    target = peer.record / "proposal.patch"
    with pytest.raises(ReviewInputError, match="host_intent_missing"):
        peer.invoke("read", output=target)
    assert not target.exists()
    peer.invoke("verify")

    def swap(phase, envelope):
        if phase != "read":
            return envelope
        target.unlink()
        private.create(target, b"different private bytes")
        return envelope

    peer.mutate = swap
    with pytest.raises(ReviewInputError, match="host_export_changed"):
        peer.invoke("read", output=target)
    assert private.read(target) == b"different private bytes"
    with pytest.raises(ReviewInputError, match="host_export_invalid"):
        peer.invoke("read", output=target)


def test_verification_intent_alone_cannot_export_a_patch(peer):
    peer.invoke("baseline")
    peer.invoke("propose")
    peer.verified = False
    peer.invoke("verify")
    target = peer.record / "proposal.patch"
    with pytest.raises(ReviewInputError):
        peer.invoke("read", output=target)
    assert not target.exists()
    assert peer.calls[-1] == ("verify", True)
    assert all(phase != "read" for phase, _ in peer.calls)
