"""Synthetic Review-side records only. No account, permission, Code State or live canary."""

from __future__ import annotations

import os
import tempfile
import unittest
from dataclasses import asdict, replace
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from review_sensei_github import autofix_delegation_control as control
from review_sensei_github.autofix_publisher_control import PinnedPublisher

from review_sensei.autofix import private
from review_sensei.autofix.admission import RepairScope
from review_sensei.autofix.contract import canonical, digest, parse_document
from review_sensei.autofix.installed import sha
from review_sensei.autofix.publish import (
    _AUTH,
    _AUTH_DOMAIN,
    _RECEIPT_DOMAIN,
    _RECEIPT_FIELDS,
    _seal,
)
from review_sensei.errors import ReviewInputError


def _synthetic_qualification(owner, binding, scope, now):
    # A separate simulated explicit publication, never the proposed new PR.
    proposal = digest("synthetic prior explicit proposal")
    auth = {
        "schema": _AUTH,
        "push": True,
        "repository": scope["repository"],
        "repository_id": scope["repository_id"],
        "pull_request": 42 if scope["pull_request"] != 42 else 43,
        "head_ref": "synthetic-prior",
        "policy_sha256": digest("synthetic prior policy"),
        "actor_id": binding["actor_id"],
        "source_kind": "issue_comment",
        "source_id": 501,
        "source_sha256": digest("synthetic prior confirmation"),
        "operation_key": digest({"schema": _AUTH, "proposal_digest": proposal}),
        "proposal_digest": proposal,
        "request_sha256": digest("synthetic prior request"),
        "verification_digest": digest("synthetic prior verification"),
        "expected_head_sha": "1" * 40,
        "tree_sha": "2" * 40,
        "changed_paths": [scope["path"]],
        "route": "hosted",
        "confirmed_at": now - 40,
        "expires_at": now - 10,
    }
    authorization = _seal(auth, owner.authorization_key, _AUTH_DOMAIN)
    identities = {
        "publisher_id": owner.publisher_id,
        "author_id": owner.publisher_id,
        "committer_id": owner.committer_id,
        "coauthor_id": owner.coauthor_id,
        "signature": "verified" if owner.signature_required else "unsigned",
        "dco": "authorized" if owner.dco_required else "absent",
        "tree_sha": auth["tree_sha"],
    }
    publication = {
        **{k: auth[k] for k in _RECEIPT_FIELDS},
        **identities,
        "schema": "sensei.autofix-publication/1",
        "authorization_sha256": digest(authorization),
        "qualification": "synthetic",
        "code_role": "implementation",
        "commit_sha": "3" * 40,
        "recorded_at": now - 35,
    }
    receipt = _seal(publication, owner.receipt_key, _RECEIPT_DOMAIN)
    receipt["receipt_digest"] = digest(publication)

    def observed(reason, **metadata):
        return {"state": "observed", "reason": reason, **metadata}

    report = {
        "schema": "reviewsensei.autofix-observation/1",
        "qualification": "synthetic",
        "canary_qualified": False,
        "authorized_effects": [],
        "receipt_digest": receipt["receipt_digest"],
        "source_kind": "issue_comment",
        "source_id": auth["source_id"],
        "confirmation_actor_id": auth["actor_id"],
        "reader_id": next(
            n
            for n in range(705, 710)
            if n not in (owner.publisher_id, owner.committer_id, auth["actor_id"])
        ),
        "original_review_id": 61,
        "proposal_digest": proposal,
        "repository": auth["repository"],
        "pull_request": auth["pull_request"],
        "original_head": auth["expected_head_sha"],
        "head": publication["commit_sha"],
        "base": "4" * 40,
        "state": "observed",
        "reason": "independent_gates_observed",
        "gates": {
            "publication": observed("commit_verified", **identities),
            "trigger": observed(
                "push_verified",
                push_id=51,
                event_id="50",
                pushed_at=datetime.fromtimestamp(now - 36, timezone.utc).isoformat(),
            ),
            "native_review": observed("approved", review_id=62),
            "threads": observed(
                "threads_resolved", open_count=0, total=0, inventory_sha256=digest({})
            ),
            "protections": observed("github_reports_clean"),
            "review_workflow": observed(
                "workflow_success", run_id=55, workflow_id=81, suite_id=82
            ),
            "app_check": observed("check_success", check_id=56),
            "owner": observed("approved", review_ids=[63]),
            "code_owners": {"state": "not_required", "reason": "not_required"},
            "last_push": {"state": "not_required", "reason": "not_required"},
            "ci_0": observed(
                "check_success",
                name="synthetic check",
                run_id=57,
                check_id=58,
                target="head",
                workflow_id=83,
                suite_id=84,
                tested_sha=publication["commit_sha"],
            ),
        },
    }
    return {
        "schema": "sensei.autofix-explicit-qualification/1",
        "binding_sha256": digest(binding),
        "live_qualified": False,
        "observed_at": now - 20,
        "authorization": authorization,
        "receipt": receipt,
        "observation": report,
    }


def install_synthetic_delegation(
    root, *, enrollment, actor_id, key, now=None, expires_at=None
):
    """Supply synthetic evidence in a fresh, already-enrolled private Review root."""
    if enrollment.qualification != "synthetic" or enrollment.route != "hosted":
        raise ValueError("synthetic hosted fixture required")
    root = Path(root)
    now = control.clock() if now is None else now
    scope = parse_document(private.read(root / "enrollment.json"))["scope"]
    binding = control._active_binding(root, enrollment, actor_id, now)
    if expires_at is None:
        expires_at = min(scope["expires_at"], enrollment.expires_at)
    design = {
        "schema": "sensei.autofix-design-acceptance/1",
        "binding_sha256": digest(binding),
        "decision": "accepted",
        "design_sha256": digest("synthetic delegation design"),
        "reviewer_id": 106,
        "accepted_at": now - 30,
    }
    qualification = _synthetic_qualification(enrollment, binding, scope, now)
    opt = {
        "schema": "sensei.autofix-owner-opt-in/1",
        "binding_sha256": digest(binding),
        "owner_id": 107,
        "confirmed_at": now - 5,
        "expires_at": expires_at,
        "effects": ["propose", "publish"],
        "accepted_design_sha256": digest(design),
        "qualification_sha256": digest(qualification),
    }
    folder = root / "delegation"
    folder.mkdir(mode=0o700)
    for name, value in (
        ("owner-opt-in.json", opt),
        ("accepted-design.json", design),
        ("explicit-qualification.json", qualification),
    ):
        private.create(folder / name, canonical(value))
    private.create(folder / "delegation.key", key)
    settings = {
        "schema": "sensei.autofix-delegation-control/1",
        "enabled": True,
        "binding": binding,
        "expires_at": expires_at,
        "delegation_key_sha256": sha(key),
        "owner_opt_in_sha256": digest(opt),
        "accepted_design_sha256": digest(design),
        "qualification_sha256": digest(qualification),
    }
    private.record(folder / "control.json", enrollment.proposal_key, settings)
    return control.load_delegation(root, enrollment=enrollment)


@unittest.skipUnless(os.name == "posix", "private Review files require POSIX")
class DelegationControlTests(unittest.TestCase):
    def setUp(self):
        self.now = 1_800_000_000
        self.clock = self.enterContext(
            patch.object(control, "clock", return_value=self.now)
        )
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        root = self.root = tmp / "review"
        root.mkdir(mode=0o700)
        (root / "publisher").mkdir(mode=0o700)
        self.folder = root / "delegation"
        # Provision the fixture and its pins together, independently of the reader.
        self.roles = {
            "proposal": b"p" * 32,
            "authorization": b"a" * 32,
            "receipt": b"r" * 32,
        }
        self.pins = {name: sha(value) for name, value in self.roles.items()}
        self.owner = PinnedPublisher(
            executable=tmp / "venv/bin/code-sensei",
            executable_sha256="1" * 64,
            state_dir=tmp / "publisher-state",
            route="hosted",
            qualification="synthetic",
            review_build_sha256="2" * 64,
            code_build_sha256="3" * 64,
            publisher_id=41,
            committer_id=42,
            proposal_key=self.roles["proposal"],
            authorization_key=self.roles["authorization"],
            receipt_key=self.roles["receipt"],
            authorization_key_sha256=self.pins["authorization"],
            receipt_key_sha256=self.pins["receipt"],
            expires_at=self.now + 1000,
            signature_required=False,
            dco_required=False,
            enabled=True,
        )
        self.publisher = self.enterContext(
            patch.object(control, "load_publisher", return_value=self.owner)
        )
        self.scope = RepairScope(
            repository="example/stock",
            repository_id=101,
            pull_request=17,
            head_sha="a" * 40,
            review_id=25,
            result_sha256="b" * 64,
            finding_id="c" * 64,
            path="lib/stock.py",
            reads=(),
            behavior="Return units on hand",
            oracle_sha256="d" * 64,
            expires_at=self.now + 200,
            diff_sha256="e" * 64,
            policy_commit_sha="f" * 40,
            policy_file_sha256="a" * 64,
            review_policy_sha256="b" * 64,
            review_configuration_sha256="c" * 64,
            enabled=True,
            mode="apply",
        )
        self.inventory = {
            "schema": "sensei.autofix-enrollment/1",
            "qualification": "synthetic",
            "scope": asdict(self.scope) | {"reads": []},
            "grant": {
                "configuration_sha256": "a" * 64,
                "execution": "hosted",
                "authentication": "synthetic",
                "inference": "local",
                "qualified": True,
            },
            "code": {"build_sha256": self.owner.code_build_sha256, "home": None},
            "review_build_sha256": self.owner.review_build_sha256,
            "github_build_sha256": "d" * 64,
        }
        self.host = {
            "schema": "sensei.autofix-host-enrollment/1",
            "controller": str(tmp / "controller"),
            "service": str(tmp / "service"),
            "controller_id": "35007bfa-0ec0-42f8-8857-62f8ebdb5c4e",
        }
        self._inventory()
        self.policy = install_synthetic_delegation(
            root, enrollment=self.owner, actor_id=71, key=b"d" * 32
        )
        self.settings = private.reopen(
            self.folder / "control.json", self.owner.proposal_key
        )
        self.original = {
            name: private.read(self.folder / file)
            for name, file in control._PINS.items()
        }

    def _inventory(self):
        pin = digest(self.inventory)
        for path in ("host.json", "enrollment.json", "publisher/control.json"):
            (self.root / path).unlink(missing_ok=True)
        private.create(self.root / "enrollment.json", canonical(self.inventory))
        private.create(
            self.root / "publisher/control.json",
            canonical({"enabled": True, "enrollment_sha256": pin}),
        )
        private.record(
            self.root / "host.json",
            self.owner.proposal_key,
            self.host | {"control_sha256": pin},
        )

    def _seal_settings(self, **updates):
        path = self.folder / "control.json"
        path.unlink()
        private.record(path, self.owner.proposal_key, self.settings | updates)

    def _repin(self, change):
        # Even newly sealed operator records cannot make an ineligible prior observation valid.
        rows = {name: parse_document(raw) for name, raw in self.original.items()}
        design, prior, opt = (
            rows[k]
            for k in (
                "accepted_design_sha256",
                "qualification_sha256",
                "owner_opt_in_sha256",
            )
        )
        change(design, prior, opt)
        opt.update(
            accepted_design_sha256=digest(design), qualification_sha256=digest(prior)
        )
        for name, file in control._PINS.items():
            (self.folder / file).unlink()
            private.create(self.folder / file, canonical(rows[name]))
        self._seal_settings(**{name: digest(doc) for name, doc in rows.items()})

    def _refused(self, owner=None, *, read_only=False):
        with self.assertRaisesRegex(
            ReviewInputError, "^autofix_delegation_control_unavailable$"
        ):
            control.load_delegation(
                self.root, enrollment=owner or self.owner, read_only=read_only
            )

    def test_original_publisher_identity_survives_disabled_readback(self):
        # Original synthetic publisher identity from the v1 control fixture.
        expected = "6370a5946825d0cdc7abe71c08d2cdaede6df12a0aa0ec0e203ea4d950ed054f"
        self.assertEqual(control._publisher(self.owner), expected)
        revoked = replace(self.owner, enabled=False, expires_at=self.now)
        self.assertEqual(control._publisher(revoked), expected)
        self.assertFalse(
            control.load_delegation(
                self.root, enrollment=revoked, read_only=True
            ).enabled
        )

    def test_policy_binds_actor_case_builds_and_three_operator_records(self):
        self.assertTrue(self.policy.enabled)
        self.assertEqual(self.policy.actor_id, 71)
        self.assertEqual(self.policy.repository_id, self.scope.repository_id)
        self.assertEqual(self.policy.policy_sha256, self.scope.policy_digest())
        self.assertEqual(self.policy.qualification, "synthetic")
        self.assertEqual(
            self.policy.review_build_sha256, self.owner.review_build_sha256
        )
        self.assertEqual(self.policy.code_build_sha256, self.owner.code_build_sha256)
        self.assertFalse(self.owner.state_dir.exists())
        for name, data in self.original.items():
            self.assertEqual(getattr(self.policy, name), sha(data))
        self.assertEqual(len({sha(data) for data in self.original.values()}), 3)
        prior = parse_document(self.original["qualification_sha256"])
        self.assertIs(prior["live_qualified"], False)
        self.assertIs(prior["observation"]["canary_qualified"], False)
        self.assertEqual(prior["observation"]["authorized_effects"], [])

    def test_prior_explicit_evidence_matches_the_independent_observer(self):
        # Keep the installed fixture helper above independent of test modules.
        from review_sensei_github.autofix_status import observe_status
        from review_sensei_github.autofix_status_evidence import load_status_evidence
        from review_sensei_github.http import GitHubHttp

        from tests.support import autofix_status as fixture

        root = self.root.parent
        directory = root / "observer"
        directory.mkdir(mode=0o700)
        key = root / "observer-receipt.key"
        private.create(key, fixture.KEY)
        docs = fixture.evidence_documents()
        # Use an explicit hosted confirmation throughout this simulated history.
        event = {"route": "hosted", "source_kind": "issue_comment", "source_id": 1234}
        authorization = _seal(
            docs["authorization"]["body"] | event,
            self.owner.authorization_key,
            _AUTH_DOMAIN,
        )
        docs["authorization"] = authorization
        body = (
            docs["publication"]["body"]
            | event
            | {"authorization_sha256": digest(authorization)}
        )
        docs["publication"] = _seal(body, fixture.KEY, _RECEIPT_DOMAIN) | {
            "receipt_digest": digest(body)
        }
        docs["status"].update(
            receipt_digest=digest(body), authorization_sha256=digest(authorization)
        )
        evidence = load_status_evidence(
            directory,
            expected_sha256=fixture.write_documents(directory, docs),
            expected_head=fixture.NEW,
            receipt_key_file=key,
        )
        with patch(
            "socket.create_connection", side_effect=AssertionError("unexpected network")
        ):
            report = observe_status(
                evidence,
                http=GitHubHttp(opener=fixture.History()),
                token="synthetic-status-reader",
            )
        self.assertEqual(report["state"], "observed")
        self.assertIs(report["canary_qualified"], False)
        binding = {
            "repository_id": fixture.RID,
            "repository_sha256": digest(fixture.REPO),
            "actor_id": body["actor_id"],
        }
        owner = replace(
            self.owner,
            publisher_id=body["publisher_id"],
            committer_id=body["committer_id"],
            receipt_key=fixture.KEY,
            signature_required=True,
            dco_required=True,
        )
        record = {
            "schema": "sensei.autofix-explicit-qualification/1",
            "binding_sha256": digest(binding),
            "observed_at": fixture.NOW + 200,
            "live_qualified": False,
            "authorization": authorization,
            "receipt": docs["publication"],
            "observation": report,
        }
        control._qualification(record, owner, binding, fixture.NOW + 201)

    def test_wrong_publisher_route_build_or_role_key_cannot_recover(self):
        for update in (
            {"route": "local"},
            {"qualification": "live"},
            {"publisher_id": 72},
            {"committer_id": 73},
            {"code_build_sha256": "4" * 64},
            {"review_build_sha256": "5" * 64},
            {"executable_sha256": "6" * 64},
            {"authorization_key": b"x" * 32},
            {"receipt_key": b"x" * 32},
            {"authorization_key_sha256": self.pins["receipt"]},
            {"receipt_key_sha256": self.pins["authorization"]},
            {"proposal_key": b"x" * 32},
            {"signature_required": True},
            {"dco_required": True},
        ):
            with self.subTest(field=next(iter(update))):
                changed = replace(self.owner, **update)
                self._refused(changed)
                self._refused(changed, read_only=True)

    def test_missing_opt_in_or_repeated_pin_is_not_approval(self):
        self._seal_settings(owner_opt_in_sha256=self.settings["accepted_design_sha256"])
        self._refused()
        self._seal_settings()
        (self.folder / "owner-opt-in.json").unlink()
        self._refused()
        self._refused(read_only=True)

    def test_wrong_owner_effects_or_unaccepted_design_fail_after_repinning(self):
        for change in (
            lambda d, p, o: d.update(decision="proposed"),
            lambda d, p, o: d.update(design_sha256="0" * 64),
            lambda d, p, o: d.update(binding_sha256="f" * 64),
            lambda d, p, o: d.update(accepted_at=self.now),
            lambda d, p, o: o.update(owner_id=True),
            lambda d, p, o: o.update(effects=["propose", "publish", "approve"]),
            lambda d, p, o: o.update(confirmed_at=self.now - 25),
            lambda d, p, o: o.update(expires_at=self.now + 999),
            lambda d, p, o: o.update(binding_sha256="f" * 64),
        ):
            with self.subTest(line=change.__code__.co_firstlineno):
                self._repin(change)
                self._refused()

    def test_prior_qualification_needs_independently_authenticated_explicit_publication(
        self,
    ):
        for change in (
            lambda d, p, o: p.update(live_qualified=True),
            lambda d, p, o: p.update(live_qualified=0),
            lambda d, p, o: p.update(binding_sha256="f" * 64),
            lambda d, p, o: p.update(observed_at=self.now - 36),
            lambda d, p, o: p["authorization"].update(mac_sha256="f" * 64),
            lambda d, p, o: p["receipt"].update(mac_sha256="f" * 64),
            lambda d, p, o: p["receipt"].update(receipt_digest="f" * 64),
            lambda d, p, o: p["receipt"]["body"].update(qualification="live"),
        ):
            with self.subTest(line=change.__code__.co_firstlineno):
                self._repin(change)
                self._refused()

    def test_even_authenticated_delegated_or_cross_subject_receipts_do_not_count(self):
        def revise(prior, updates):
            auth = prior["authorization"]["body"] | updates
            prior["authorization"] = _seal(
                auth, self.owner.authorization_key, _AUTH_DOMAIN
            )
            body = prior["receipt"]["body"]
            body.update({k: auth[k] for k in _RECEIPT_FIELDS})
            body.update(authorization_sha256=digest(prior["authorization"]))
            prior["receipt"] = _seal(body, self.owner.receipt_key, _RECEIPT_DOMAIN)
            prior["receipt"]["receipt_digest"] = digest(body)
            prior["observation"].update(
                receipt_digest=digest(body),
                repository=auth["repository"],
                confirmation_actor_id=auth["actor_id"],
                source_kind=auth["source_kind"],
            )

        for update in (
            {"source_kind": "delegated_issue_comment"},
            {"actor_id": 72},
            {"repository_id": 102},
            {"repository": "example/other"},
            {"push": 1},
            {"route": "local"},
            {"operation_key": "e" * 64},
            {"changed_paths": [".github/workflows/ci.yml"]},
            {"expected_head_sha": "0" * 40},
        ):
            with self.subTest(field=next(iter(update))):
                self._repin(lambda d, p, o: revise(p, update))
                self._refused()

    def test_missing_or_stale_independent_gates_cannot_be_relabelled_successful(self):
        for change in (
            lambda r: r.update(canary_qualified=True),
            lambda r: r.update(authorized_effects=["publish"]),
            lambda r: r.update(qualification="live"),
            lambda r: r.update(reader_id=self.owner.committer_id),
            lambda r: r.update(head="2" * 40),
            lambda r: r.update(source_id=502),
            lambda r: r["gates"].pop("ci_0"),
            lambda r: r["gates"]["ci_0"].update(tested_sha="5" * 40),
            lambda r: r["gates"]["ci_0"].update(state="pending"),
            lambda r: r["gates"]["native_review"].update(
                review_id=r["original_review_id"]
            ),
            lambda r: r["gates"]["threads"].update(open_count=False),
            lambda r: r["gates"]["trigger"].update(pushed_at="1970-01-01T00:00:00Z"),
            lambda r: r["gates"]["trigger"].update(
                pushed_at=datetime.fromtimestamp(
                    self.now - 15, timezone.utc
                ).isoformat()
            ),
            lambda r: r["gates"]["owner"].update(review_ids=[]),
            lambda r: r["gates"]["publication"].update(dco="authorized"),
        ):
            with self.subTest(line=change.__code__.co_firstlineno):
                self._repin(lambda d, p, o: change(p["observation"]))
                self._refused()

    def test_human_gates_are_closed_even_after_operator_repinning(self):
        for name in ("owner", "code_owners", "last_push"):
            with self.subTest(gate=name):
                self._repin(
                    lambda d, p, o: p["observation"]["gates"][name].update(
                        state="observed",
                        reason="approved",
                        review_ids=[63],
                        bypass=True,
                    )
                )
                self._refused()

    def test_changed_scope_route_host_or_installed_publisher_stops_new_work(self):
        self.publisher.return_value = replace(self.owner, expires_at=self.now + 50)
        self._refused()
        self.publisher.return_value = self.owner
        self.host["controller_id"] = "35007bfa-0ec0-42f8-8857-62f8ebdb5c4f"
        self._inventory()
        self._refused()
        self.host["controller_id"] = "35007bfa-0ec0-42f8-8857-62f8ebdb5c4e"
        for field, value in (
            ("mode", "explicit"),
            ("path", "lib/other.py"),
            ("head_sha", "8" * 40),
            ("finding_id", "c" * 63 + "d"),
            ("policy_file_sha256", "8" * 64),
        ):
            with self.subTest(field=field):
                self.inventory["scope"][field] = value
                self._inventory()
                self._refused()
                self.inventory["scope"][field] = getattr(self.scope, field)
        self.inventory["grant"]["authentication"] = "operator"
        self._inventory()
        self._refused()

    def test_delegation_key_cannot_reuse_a_publication_role(self):
        for role, key in self.roles.items():
            with self.subTest(role=role):
                self._replace_delegation_key(key, self.pins[role])
                self._refused()
                self._refused(read_only=True)

    def test_short_delegation_key_with_matching_pin_is_invalid(self):
        short = b"x" * 31
        self._replace_delegation_key(short, sha(short))
        self._refused()
        self._refused(read_only=True)

    def _replace_delegation_key(self, key, pin):
        path = self.folder / "delegation.key"
        path.unlink()
        private.create(path, key)
        self._seal_settings(delegation_key_sha256=pin)

    def test_changed_or_shared_evidence_and_aliases_are_rejected(self):
        path = self.folder / "accepted-design.json"
        raw = private.read(path)
        path.unlink()
        private.create(path, raw + b"\n")
        self._refused()
        path.unlink()
        private.create(path, raw)
        path.chmod(0o644)
        self._refused()
        path.unlink()
        path.symlink_to(self.folder / "owner-opt-in.json")
        self._refused()

    def test_read_only_preserves_evidence_after_disabling_expiry_and_scope_removal(
        self,
    ):
        private.create(self.folder / "disabled", b"")
        self._refused()
        self._seal_settings(enabled=False)
        (self.folder / "disabled").unlink()
        self._refused()
        self._seal_settings()
        self.clock.return_value = self.policy.expires_at
        self._refused()
        self.clock.return_value = self.owner.expires_at + 1
        for name in ("host.json", "enrollment.json", "publisher/control.json"):
            (self.root / name).unlink()
        self.publisher.reset_mock()
        revoked = replace(self.owner, enabled=False)
        self._refused(revoked)
        history = control.load_delegation(self.root, enrollment=revoked, read_only=True)
        self.assertEqual(history, replace(self.policy, enabled=False))
        self.publisher.assert_not_called()
        (self.folder / "explicit-qualification.json").unlink()
        self._refused(revoked, read_only=True)
