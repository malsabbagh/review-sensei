"""Review-side evidence for an explicitly delegated hosted repair.

Only a trusted operator supplies these files. The loader cannot enroll an
operator or approve a design, inspect a Code grant, or qualify a live route.
"""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path

from review_sensei.autofix import private
from review_sensei.autofix.admission import RepairScope, refuse
from review_sensei.autofix.contract import (
    Document,
    _validate_files,
    _validate_ref,
    canonical,
    digest,
    parse_document,
)
from review_sensei.autofix.delegation import DelegationPolicy
from review_sensei.autofix.installed import sha
from review_sensei.autofix.publish import (
    _AUTH,
    _AUTH_DOMAIN,
    _RECEIPT_FIELDS,
    PublisherEnrollment,
    _authenticated,
    _hex,
    _positive,
    _receipt,
)
from review_sensei.errors import ReviewSenseiError

from .autofix_enrollment import clock
from .autofix_publisher_control import PinnedPublisher, load_publisher

_PINS = {
    "owner_opt_in_sha256": "owner-opt-in.json",
    "accepted_design_sha256": "accepted-design.json",
    "qualification_sha256": "explicit-qualification.json",
}
_BINDING_PINS = {
    "publisher_sha256",
    "enrollment_sha256",
    "publisher_control_sha256",
    "host_sha256",
    "policy_sha256",
    "github_build_sha256",
    "configuration_sha256",
    "repository_sha256",
}
_GATES = {
    "publication": "commit_verified",
    "trigger": "push_verified",
    "native_review": "approved",
    "threads": "threads_resolved",
    "protections": "github_reports_clean",
    "review_workflow": "workflow_success",
    "app_check": "check_success",
}
_HUMAN = {"owner", "code_owners", "last_push"}


def _require(condition: object) -> None:
    if not condition:
        refuse("delegation_ineligible")


def _pin(value: object) -> bool:
    return _hex(value) and value != "0" * 64


def _publisher(owner: PublisherEnrollment) -> str:
    # Current enablement and expiry may change. Keep historical receipt
    # reconciliation tied to the original identities, keys and build pins.
    # The publisher loader checked both pins against the installed roles.
    if not isinstance(owner, PinnedPublisher):
        refuse("delegation_ineligible")
    return digest(
        {
            "route": owner.route,
            "qualification": owner.qualification,
            "publisher_id": owner.publisher_id,
            "committer_id": owner.committer_id,
            "coauthor_id": owner.coauthor_id,
            "signature_required": owner.signature_required,
            "dco_required": owner.dco_required,
            "review_build_sha256": owner.review_build_sha256,
            "code_build_sha256": owner.code_build_sha256,
            "executable_sha256": owner.executable_sha256,
            "authorization_key_sha256": owner.authorization_key_sha256,
            "receipt_key_sha256": owner.receipt_key_sha256,
        }
    )


def _active_binding(
    root: Path, owner: PublisherEnrollment, actor_id: int, now: int
) -> Document:
    """Recheck current Review-owned enrollment and the exact delegated scope."""
    _require(load_publisher(root) == owner)
    inventory = parse_document(private.read(root / "enrollment.json"))
    control = parse_document(private.read(root / "publisher" / "control.json"))
    host = private.reopen(root / "host.json", owner.proposal_key)
    scope_doc = inventory["scope"]
    scope = RepairScope(**(scope_doc | {"reads": tuple(scope_doc["reads"])}))
    scope.validate(now=now)
    grant = inventory["grant"]
    is_synthetic = owner.qualification == "synthetic"
    expected_enrollment_qual = "synthetic" if is_synthetic else "operator"
    home = inventory["code"]["home"]
    _require(
        scope.mode == "apply"
        and inventory["schema"] == "sensei.autofix-enrollment/1"
        and inventory["qualification"] == expected_enrollment_qual
        and inventory["review_build_sha256"] == owner.review_build_sha256
        and inventory["code"]["build_sha256"] == owner.code_build_sha256
        and (
            home is None
            if is_synthetic
            else type(home) is str
            and Path(home).is_absolute()
            and ".." not in Path(home).parts
        )
        and grant["execution"] == "hosted"
        and (
            grant["authentication"] == "synthetic" and grant["inference"] == "local"
            if is_synthetic
            else grant["authentication"] != "synthetic"
            and grant["inference"] in ("local", "remote")
            and (grant["inference"] != "remote" or grant["egress_allowed"] is True)
        )
        and grant["qualified"] is True
        and control["enabled"] is True
        and set(host)
        == {"schema", "controller", "service", "controller_id", "control_sha256"}
        and host["schema"] == "sensei.autofix-host-enrollment/1"
        and host["control_sha256"] == control["enrollment_sha256"] == digest(inventory)
    )
    if not is_synthetic:
        for field_name in ("controller", "service"):
            value = host[field_name]
            _require(
                type(value) is str
                and Path(value).is_absolute()
                and ".." not in Path(value).parts
            )
        private.separate(
            root,
            owner.state_dir,
            private.directory(Path(host["controller"])),
            private.directory(Path(host["service"])),
            private.directory(Path(home)),
        )
    return {
        "actor_id": actor_id,
        "repository_id": scope.repository_id,
        "repository_sha256": digest(scope.repository),
        "policy_sha256": scope.policy_digest(),
        "publisher_sha256": _publisher(owner),
        "publisher_control_sha256": digest(control),
        "enrollment_sha256": digest(inventory),
        "host_sha256": digest(host),
        "github_build_sha256": inventory["github_build_sha256"],
        "configuration_sha256": grant["configuration_sha256"],
    }


def _observed(
    report: Document,
    authorization: Document,
    receipt: Document,
    observed_at: int,
    *,
    qualification: str = "synthetic",
) -> None:
    """A prior #823 observation is evidence only. It is never a grant."""
    auth = authorization["body"]
    published = receipt["body"]
    expected = {
        "schema": "reviewsensei.autofix-observation/1",
        "state": "observed",
        "reason": "independent_gates_observed",
        "qualification": qualification,
        "canary_qualified": False,
        "authorized_effects": [],
        "receipt_digest": receipt["receipt_digest"],
        "source_kind": "issue_comment",
        "source_id": auth["source_id"],
        "confirmation_actor_id": auth["actor_id"],
        "proposal_digest": auth["proposal_digest"],
        "repository": auth["repository"],
        "pull_request": auth["pull_request"],
        "original_head": auth["expected_head_sha"],
        "head": published["commit_sha"],
    }
    optional = {"next_action", "links"} if qualification == "live" else {"next_action"}
    _require(
        set(report) - optional
        == set(expected) | {"reader_id", "original_review_id", "base", "gates"}
        and canonical({k: report[k] for k in expected}) == canonical(expected)
        and _hex(report["base"], 40)
        and report["base"] != "0" * 40
        and _positive(report["reader_id"])
        and report["reader_id"]
        not in (published["publisher_id"], published["committer_id"])
        and _positive(report["original_review_id"])
    )
    if qualification == "live" and "links" in report:
        repo_root = "https://github.com/" + auth["repository"]
        _require(
            report["links"]
            == {
                "pull_request": f"{repo_root}/pull/{auth['pull_request']}",
                "commit": f"{repo_root}/commit/{published['commit_sha']}",
                "event_inventory": (
                    f"https://api.github.com/repos/{auth['repository']}/events"
                ),
            }
        )
    gates = report["gates"]
    _require(type(gates) is dict and set(_GATES) | _HUMAN <= set(gates))
    for name, reason in _GATES.items():
        gate = gates[name]
        _require(gate["state"] == "observed" and gate["reason"] == reason)
    for name in _HUMAN:
        gate = gates[name]
        if gate == {"state": "not_required", "reason": "not_required"}:
            continue
        ids = gate["review_ids"]
        _require(
            set(gate) == {"state", "reason", "review_ids"}
            and gate["state"] == "observed"
            and gate["reason"] == "approved"
            and type(ids) is list
            and len(ids) > 0
            and all(map(_positive, ids))
            and ids == sorted(set(ids))
            and gates["native_review"]["review_id"] not in ids
        )
    push = gates["trigger"]
    instant = datetime.fromisoformat(push["pushed_at"].replace("Z", "+00:00"))
    _require(
        _positive(gates["native_review"]["review_id"])
        and gates["native_review"]["review_id"] != report["original_review_id"]
        and _positive(gates["review_workflow"]["run_id"])
        and _positive(gates["app_check"]["check_id"])
        and _positive(push["push_id"])
        and instant.utcoffset() is not None
        and auth["confirmed_at"] <= instant.timestamp() < auth["expires_at"]
        and instant.timestamp() <= observed_at
        and type(gates["threads"]["open_count"]) is int
        and gates["threads"]["open_count"] == 0
        and _pin(gates["threads"]["inventory_sha256"])
        and all(
            canonical(gates["publication"][key]) == canonical(published[key])
            for key in (
                "publisher_id",
                "author_id",
                "committer_id",
                "coauthor_id",
                "tree_sha",
                "signature",
                "dco",
            )
        )
    )
    checks = set(gates) - set(_GATES) - _HUMAN
    _require(len(checks) <= 100 and any(name.startswith("ci_") for name in checks))
    indices: set[str] = set()
    for name in checks:
        row = gates[name]
        _require(
            re.fullmatch(r"(ci|qa)_[0-9]+", name)
            and row["state"] == "observed"
            and row["reason"] == "check_success"
            and _positive(row["run_id"])
            and _positive(row["check_id"])
            and row["target"] in ("head", "test_merge", "merge_queue")
            and _hex(row["tested_sha"], 40)
            and row["tested_sha"] != "0" * 40
            and (row["target"] != "head" or row["tested_sha"] == report["head"])
        )
        indices.add(name.split("_")[-1])
    _require(indices == {str(i) for i in range(len(checks))})


def _qualification(
    record: Document, owner: PublisherEnrollment, binding: Document, confirmed_at: int
) -> None:
    _require(
        set(record)
        == {
            "schema",
            "binding_sha256",
            "observed_at",
            "live_qualified",
            "authorization",
            "receipt",
            "observation",
        }
        and record["schema"] == "sensei.autofix-explicit-qualification/1"
        and record["live_qualified"] is (owner.qualification == "live")
        and record["binding_sha256"] == digest(binding)
        and _positive(record["observed_at"])
        and record["observed_at"] <= confirmed_at
    )
    authorization, receipt = record["authorization"], record["receipt"]
    auth = _authenticated(authorization, owner.authorization_key, _AUTH_DOMAIN)
    _require(
        set(auth)
        == set(_RECEIPT_FIELDS)
        | {"schema", "push", "changed_paths", "confirmed_at", "expires_at"}
        and auth["schema"] == _AUTH
        and auth["route"] == "hosted"
        and auth["push"] is True
        and auth["source_kind"] == "issue_comment"
        and _positive(auth["source_id"])
        and _positive(auth["actor_id"])
        and auth["actor_id"] == binding["actor_id"]
        and _positive(auth["repository_id"])
        and auth["repository_id"] == binding["repository_id"]
        and digest(auth["repository"]) == binding["repository_sha256"]
        and _positive(auth["pull_request"])
        and _positive(auth["confirmed_at"])
        and _positive(auth["expires_at"])
        and auth["confirmed_at"] < auth["expires_at"]
        and auth["operation_key"]
        == digest({"schema": _AUTH, "proposal_digest": auth["proposal_digest"]})
        and all(
            _pin(auth[k])
            for k in (
                "proposal_digest",
                "source_sha256",
                "request_sha256",
                "verification_digest",
                "policy_sha256",
            )
        )
        and all(
            _hex(auth[k], 40) and auth[k] != "0" * 40
            for k in ("expected_head_sha", "tree_sha")
        )
        and type(auth["changed_paths"]) is list
        and len(auth["changed_paths"]) == 1
    )
    _validate_ref(auth["head_ref"])
    _validate_files(
        [{"path": path, "access": "write"} for path in auth["changed_paths"]]
    )
    _receipt(receipt, owner, authorization, record["observed_at"])
    _observed(
        record["observation"],
        authorization,
        receipt,
        record["observed_at"],
        qualification=owner.qualification,
    )


def _evidence(
    folder: Path, control: Document, owner: PublisherEnrollment, now: int
) -> int:
    rows = {}
    for name, filename in _PINS.items():
        raw = private.read(folder / filename)
        rows[name] = parse_document(raw)
        _require(canonical(rows[name]) == raw and sha(raw) == control[name])
    binding = control["binding"]
    design, opt = rows["accepted_design_sha256"], rows["owner_opt_in_sha256"]
    _require(
        set(design)
        == {
            "schema",
            "binding_sha256",
            "decision",
            "design_sha256",
            "reviewer_id",
            "accepted_at",
        }
        and design["schema"] == "sensei.autofix-design-acceptance/1"
        and design["decision"] == "accepted"
        and design["binding_sha256"] == digest(binding)
        and _pin(design["design_sha256"])
        and _positive(design["reviewer_id"])
        and _positive(design["accepted_at"])
        and set(opt)
        == {
            "schema",
            "binding_sha256",
            "owner_id",
            "confirmed_at",
            "expires_at",
            "effects",
            "accepted_design_sha256",
            "qualification_sha256",
        }
        and opt["schema"] == "sensei.autofix-owner-opt-in/1"
        and opt["binding_sha256"] == digest(binding)
        and opt["accepted_design_sha256"] == control["accepted_design_sha256"]
        and opt["qualification_sha256"] == control["qualification_sha256"]
        and opt["effects"] == ["propose", "publish"]
        and _positive(opt["owner_id"])
        and _positive(opt["confirmed_at"])
        and _positive(opt["expires_at"])
        and opt["expires_at"] == control["expires_at"]
        and design["accepted_at"] <= opt["confirmed_at"] <= now
        and opt["confirmed_at"] < opt["expires_at"]
    )
    _qualification(rows["qualification_sha256"], owner, binding, opt["confirmed_at"])
    return int(opt["confirmed_at"])


def _load(root: Path, owner: PublisherEnrollment, read_only: bool) -> DelegationPolicy:
    now = clock()
    owner.validate(now=now, read_only=read_only)
    _require(owner.route == "hosted" and owner.qualification in ("synthetic", "live"))
    private.separate(root, owner.state_dir)
    private.directory(root)
    folder = private.directory(root / "delegation")
    control = private.reopen(folder / "control.json", owner.proposal_key)
    binding = control["binding"]
    key = private.read(folder / "delegation.key", maximum=64)
    _require(
        set(control)
        == {
            "schema",
            "enabled",
            "binding",
            "expires_at",
            "delegation_key_sha256",
            *_PINS,
        }
        and control["schema"] == "sensei.autofix-delegation-control/1"
        and type(control["enabled"]) is bool
        and _positive(control["expires_at"])
        and control["delegation_key_sha256"] == sha(key)
        and all(_pin(control[k]) for k in _PINS)
        and len({control[k] for k in _PINS}) == 3
        and set(binding) == {"actor_id", "repository_id", *_BINDING_PINS}
        and all(_pin(binding[k]) for k in _BINDING_PINS)
        and _positive(binding["actor_id"])
        and _positive(binding["repository_id"])
        and binding["publisher_sha256"] == _publisher(owner)
    )
    if not read_only:
        _require(
            control["enabled"]
            and not private.exists(folder / "disabled")
            and now < control["expires_at"]
            and binding == _active_binding(root, owner, binding["actor_id"], now)
        )
    opted_in_at = _evidence(folder, control, owner, now)
    policy = DelegationPolicy(
        key=key,
        owner_opt_in_sha256=control["owner_opt_in_sha256"],
        accepted_design_sha256=control["accepted_design_sha256"],
        qualification_sha256=control["qualification_sha256"],
        repository_id=binding["repository_id"],
        policy_sha256=binding["policy_sha256"],
        actor_id=binding["actor_id"],
        review_build_sha256=owner.review_build_sha256,
        code_build_sha256=owner.code_build_sha256,
        publisher_id=owner.publisher_id,
        expires_at=control["expires_at"],
        enabled=not read_only,
        opted_in_at=opted_in_at,
        qualification=owner.qualification,
    )
    policy.check_key(owner)
    return policy


def load_delegation(
    root: Path, *, enrollment: PublisherEnrollment, read_only: bool = False
) -> DelegationPolicy:
    """Read under the caller's lock without reacquiring it. Historical reads grant nothing."""
    try:
        return _load(root, enrollment, read_only)
    except (
        OSError,
        KeyError,
        AttributeError,
        TypeError,
        ValueError,
        RuntimeError,
        OverflowError,
        ReviewSenseiError,
    ):
        pass
    # Keep private operator failures behind one fixed diagnostic. A failed
    # read never grants permission to replace an uncertain operation.
    refuse("delegation_control_unavailable")
