"""Read reusable-workflow contracts as bounded data, without executing tag code."""

from __future__ import annotations

import copy
import hashlib
import json
import re
from pathlib import Path

import yaml
from check_action_pins import check_workflow_text
from python_release_sources import registry_core_contract


class WorkflowLoader(yaml.SafeLoader):
    # YAML 1.1 treats the Actions key `on` as a boolean. Keep scalar booleans
    # otherwise, but make this workflow loader use YAML 1.2 boolean spellings.
    yaml_implicit_resolvers = copy.deepcopy(yaml.SafeLoader.yaml_implicit_resolvers)
    for _key, _values in yaml_implicit_resolvers.items():
        yaml_implicit_resolvers[_key] = [
            v for v in _values if v[0] != "tag:yaml.org,2002:bool"
        ]
    yaml_implicit_resolvers.setdefault("t", []).append(
        ("tag:yaml.org,2002:bool", re.compile(r"^(?:true|false)$"))
    )
    yaml_implicit_resolvers.setdefault("f", []).append(
        ("tag:yaml.org,2002:bool", re.compile(r"^(?:true|false)$"))
    )

    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            raise ValueError("workflow aliases are unsupported")
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        mapping = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key in mapping:
                raise ValueError("workflow contains a non-string or duplicate key")
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


def workflow_data(text):
    if len(text.encode()) > 512 * 1024:
        raise ValueError("workflow exceeds the bounded data reader")
    value = yaml.load(text, Loader=WorkflowLoader)
    if not isinstance(value, dict):
        raise ValueError("workflow is not a mapping")
    return value


def _validate_caller_jobs(
    caller,
    *,
    workflow_fragment: str,
    inputs: dict,
    required_inputs: set[str],
    secrets: dict,
    managed_bindings: dict[str, str] | None = None,
) -> list[str]:
    calls = []
    for job in caller.get("jobs", {}).values():
        if workflow_fragment not in job.get("uses", ""):
            continue
        supplied = job.get("with", {})
        unknown = set(supplied) - set(inputs)
        if unknown:
            raise ValueError(
                f"caller supplies undeclared workflow input(s): {', '.join(sorted(unknown))}"
            )
        if not required_inputs <= set(supplied) or job.get("secrets") == "inherit":
            raise ValueError("caller/reusable invocation or secret contract differs")
        if managed_bindings is not None and job.get("secrets") != managed_bindings:
            raise ValueError(
                "v6 caller must forward each named provider secret to itself"
            )
        if not set(job.get("secrets", {})) <= set(secrets):
            raise ValueError("caller exposes an undeclared secret")
        calls.append(job["uses"])
    return calls


_MANAGED_PROVIDER_SECRETS = {"OLLAMA_API_KEY", "OPENROUTER_API_KEY", "OPENAI_API_KEY"}
_V6_PROVIDER_INPUTS = _MANAGED_PROVIDER_SECRETS | {"OPENAI_COMPATIBLE_API_KEY"}


def _validate_provider_secrets(call: dict, *, v6: bool = False) -> dict:
    secrets = call.get("secrets", {})
    # Existing three-key workflows remain valid rollback candidates. A v6
    # gateway declaration and its conditional binding must appear together.
    names = set(secrets)
    if (
        names != _MANAGED_PROVIDER_SECRETS and not (v6 and names == _V6_PROVIDER_INPUTS)
    ) or any(
        not isinstance(value, dict) or value.get("required") is not False
        for value in secrets.values()
    ):
        raise ValueError("provider secrets must remain explicitly optional")
    return secrets


def _validate_managed_v6_invocation(caller, inputs):
    # The managed caller passes GitHub identity and event data. The remaining
    # invocation values take their defaults in the called source.
    bindings = {
        "repository": "${{ github.repository }}",
        "repository_id": "${{ github.repository_id }}",
        "pull_request_number": "${{ format('{0}', github.event.pull_request.number || github.event.issue.number || inputs.pull_request_number) }}",
        "head_sha": "${{ github.event.pull_request.head.sha }}",
        "head_repository": "${{ github.event.pull_request.head.repo.full_name || inputs.head_repository }}",
        "event": "${{ github.event_name }}",
    }
    required = {"repository", "repository_id", "pull_request_number", "head_sha"}
    defaults = {
        "head_repository": "",
        "event": "pull_request",
        "operation_id": "",
        "effect_kind": "pr_review_publish",
        "hosted_runner": "ubuntu-latest",
        "delivery_integrity_contract": "",
        "delivery_integrity_claims": "",
        "delivery_integrity_qa_receipts": "",
        "delivery_integrity_pstack_receipts": "",
    }
    missing = object()
    if set(inputs) != required | defaults.keys() or any(
        not isinstance(spec, dict)
        or spec.get("type") != "string"
        or not isinstance(spec.get("required"), bool)
        or spec.get("required") != (name in required)
        or (name in required and "default" in spec)
        or (name not in required and spec.get("default", missing) != defaults[name])
        for name, spec in inputs.items()
    ):
        raise ValueError(
            "v6 callable input names, types, requirements or defaults differ"
        )
    for job in caller["jobs"].values():
        if "/.github/workflows/review-sensei-v6.yml@" not in job.get("uses", ""):
            continue
        if job.get("with") != bindings:
            raise ValueError(
                "v6 caller must forward the managed repository, head, PR and event bindings"
            )


def _require_isolated_provider_bindings(workflow, review_env_path, names):
    """The reviewed bindings are the only consumers of the secrets context."""

    def check(node, path=(), *, condition=False):
        if isinstance(node, dict):
            for key, value in node.items():
                # Scope exemptions to the exact workflow location, not object
                # identity, so a shared mapping in another step cannot bypass checks.
                if path == review_env_path and key in names:
                    continue  # Already verified byte-for-byte against the plan.
                if key.casefold() == "secrets" and path != ("on", "workflow_call"):
                    raise ValueError("secrets forwarded outside the planned binding")
                entry_path = (*path, key)
                check(key, entry_path)
                check(value, entry_path, condition=key.casefold() == "if")
        elif isinstance(node, list):
            for index, item in enumerate(node):
                check(item, (*path, index))
        elif isinstance(node, str) and (condition or "${{" in node):
            # Includes bracket access, mixed case and the whole context.
            if re.search(r"\bsecrets\b", node, re.IGNORECASE):
                raise ValueError("secret reference outside the planned binding")

    check(workflow)


def _validate_v6_surface(
    root: Path, caller: dict, *, workflow_source=False
) -> list[str]:
    v6_path = ".github/workflows/review-sensei-v6.yml"
    v6_text = root.joinpath(v6_path).read_bytes().decode("utf-8", errors="strict")
    v6_workflow = workflow_data(v6_text)
    if check_workflow_text(v6_text, source=v6_path):
        raise ValueError(
            "promoted surface contains unpinned/unsupported Action references"
        )
    call = v6_workflow.get("on", {}).get("workflow_call")
    if not isinstance(call, dict):
        raise ValueError("promoted v6 runner is not a reusable workflow")
    inputs = call.get("inputs", {})
    required = {
        name
        for name, spec in inputs.items()
        if isinstance(spec, dict) and spec.get("required") is True
    }
    minimum_required = {"repository", "repository_id", "pull_request_number"}
    if not minimum_required <= set(inputs) or any(
        inputs.get(name, {}).get("required") is not True
        or inputs[name].get("type") != "string"
        for name in minimum_required
    ):
        raise ValueError("v6 invocation identity contract is incompatible")
    secrets = _validate_provider_secrets(call, v6=True)
    for job in v6_workflow.get("jobs", {}).values():
        permissions = job.get("permissions", v6_workflow.get("permissions", {}))
        if not isinstance(permissions, dict) or any(
            v == "write" and k != "id-token" for k, v in permissions.items()
        ):
            raise ValueError("reusable v6 runner expands repository write permissions")
    if workflow_source:
        _validate_managed_v6_invocation(caller, inputs)
    # Both release paths can select the v6 workflow. Its declared inputs
    # and the conditional review-step bindings must agree in either path.
    review_envs = [
        (index, step.get("env", {}))
        for index, step in enumerate(
            v6_workflow.get("jobs", {}).get("v6", {}).get("steps", [])
        )
        if step.get("name") == "Run ReviewSensei v6 review"
    ]
    if (
        len(review_envs) != 1
        or not isinstance(review_envs[0][1], dict)
        or _V6_PROVIDER_INPUTS.intersection(review_envs[0][1]) != set(secrets)
        or any(
            review_envs[0][1].get(name)
            != f"${{{{ needs.plan.outputs.credential == '{name}' && secrets.{name} || '' }}}}"
            for name in secrets
        )
    ):
        raise ValueError("v6 review must bind only the planned provider secret")
    review_step_index = review_envs[0][0]
    _require_isolated_provider_bindings(
        v6_workflow, ("jobs", "v6", "steps", review_step_index, "env"), secrets
    )
    _require_v6_source_entry(v6_workflow, provider_secrets=set(secrets))
    return _validate_caller_jobs(
        caller,
        workflow_fragment="/.github/workflows/review-sensei-v6.yml@",
        inputs=inputs,
        required_inputs=required,
        secrets=secrets,
        # A gateway requires operator opt-in. Neither release path may
        # start forwarding the optional fourth key from a managed caller.
        managed_bindings={
            name: "${{ secrets." + name + " }}" for name in _MANAGED_PROVIDER_SECRETS
        },
    )


# Review the parsed jobs together before updating either digest. Both
# runs-on expressions and the plan outputs that select the runner matter
# before a review step can enforce its own provider policy.
_V6_REVIEW_JOBS_SHA256 = (
    "feb2c96e98390b654341157052523e0d9d48f0fbddb464e7f03f32043cc5cbfc"
)
# The signed three-key release (9edf136) is an approved rollback target.
# Its exact jobs omit the gateway binding. Never strip fields to match it.
_V6_ROLLBACK_JOBS_SHA256 = (
    "963f48e0a40e366e85047fa92d42a55fcb2125da7a95f60b6abf10e32ebb3c97"
)


def _require_v6_source_entry(workflow, *, provider_secrets):
    jobs = workflow["jobs"]
    plan_steps = jobs["plan"]["steps"]
    source_checkouts = [
        step for step in plan_steps if step.get("with", {}).get("path") == "v6-source"
    ]
    if len(source_checkouts) != 1:
        raise ValueError("v6 plan requires one checkout of the called workflow source")
    checkout = source_checkouts[0]
    if (
        not checkout.get("uses", "").startswith("actions/checkout@")
        or checkout["with"].get("repository") != "malsabbagh/review-sensei"
        or checkout["with"].get("ref") != "${{ job.workflow_sha }}"
        or checkout["with"].get("persist-credentials") is not False
    ):
        raise ValueError(
            "v6 plan checkout must bind to the callee SHA without credentials"
        )
    entries = [step for step in plan_steps if step.get("id") == "entry"]
    if len(entries) != 1 or not all(
        fragment in entries[0].get("run", "")
        for fragment in (
            '"$python_bin" -m pip install "$GITHUB_WORKSPACE/v6-source" "$GITHUB_WORKSPACE/v6-source/packages/python/review-sensei-github"',
            '"$python_bin" -I -m review_sensei_github.v6_workflow_event',
        )
    ):
        raise ValueError(
            "v6 plan must install both source projects and run the planner"
        )
    runner = jobs["v6"]
    steps = runner["steps"]
    install = [
        step for step in steps if step.get("name") == "Install ReviewSensei v6 runner"
    ]
    run = [step for step in steps if step.get("name") == "Run ReviewSensei v6 review"]
    if (
        runner.get("needs") != "plan"
        or len(install) != 1
        or len(run) != 1
        or any(
            step.get("env", {}).get("REVIEW_SENSEI_WORKFLOW_SHA")
            != "${{ job.workflow_sha }}"
            for step in (install[0], run[0])
        )
    ):
        raise ValueError("v6 runner installation and entry must bind to the callee SHA")
    entry = run[0]
    if (
        set(entry) != {"name", "if", "env", "run"}
        or entry["if"] != "steps.retry.outputs.mode == 'review'"
        or not isinstance(entry["run"], str)
        or any(
            key.casefold() in {"env", "defaults", "container"}
            for scope in (workflow, runner)
            for key in scope
        )
    ):
        raise ValueError("v6 review requires the approved execution environment")
    index = steps.index(entry)
    try:
        execution = json.dumps(
            jobs, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError(
            "v6 requires the approved installer and review environment"
        ) from exc
    expected = (
        _V6_REVIEW_JOBS_SHA256
        if provider_secrets == _V6_PROVIDER_INPUTS
        else _V6_ROLLBACK_JOBS_SHA256
    )
    if (
        steps.index(install[0]) + 1 != index
        or hashlib.sha256(execution).hexdigest() != expected
    ):
        raise ValueError("v6 requires the approved installer and review environment")


def validate_v6_source_surface(root: Path):
    caller_path = ".github/workflows/review-sensei-review.yml"
    text = (root / caller_path).read_text(encoding="utf-8")
    if check_workflow_text(text, source=caller_path):
        raise ValueError("v6 caller contains unpinned/unsupported Action references")
    calls = _validate_v6_surface(root, workflow_data(text), workflow_source=True)
    if not calls or set(calls) != {
        "malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml@v6"
    }:
        raise ValueError("v6 caller must invoke the public v6 workflow channel")
    return {"status": "PASS", "data_only": True, "caller_references": calls}


def validate_surface(root: Path):
    paths = [
        ".github/workflows/review-sensei-run.yml",
        ".github/workflows/review-sensei-review.yml",
    ]
    raw_workflows = [root.joinpath(path).read_bytes() for path in paths]
    texts = [raw.decode("utf-8", errors="strict") for raw in raw_workflows]
    runner, caller = map(workflow_data, texts)
    for text, path in zip(texts, paths):
        violations = check_workflow_text(text, source=path)
        if violations:
            raise ValueError(
                "promoted surface contains unpinned/unsupported Action references"
            )
    call = runner.get("on", {}).get("workflow_call")
    if not isinstance(call, dict):
        raise ValueError("promoted runner is not a reusable workflow")
    inputs = call.get("inputs", {})
    required = {"mode", "repository", "repository_id", "base_ref", "head_ref"}
    if any(
        inputs.get(name, {}).get("required") is not True
        or inputs[name].get("type") != "string"
        for name in required
    ):
        raise ValueError("reusable invocation identity contract is incompatible")
    secrets = _validate_provider_secrets(call)
    calls = _validate_caller_jobs(
        caller,
        workflow_fragment="/.github/workflows/review-sensei-run.yml@",
        inputs=inputs,
        required_inputs=required,
        secrets=secrets,
    )
    if not calls:
        calls = _validate_v6_surface(root, caller)
    if not calls:
        raise ValueError("promoted caller does not invoke the reusable runner")
    example_path = root / "examples" / "github-actions" / "review-sensei-review.yml"
    if example_path.is_file():
        example_text = example_path.read_bytes().decode("utf-8", errors="strict")
        if check_workflow_text(
            example_text, source="examples/github-actions/review-sensei-review.yml"
        ):
            raise ValueError(
                "promoted surface contains unpinned/unsupported Action references"
            )
        example_calls = _validate_caller_jobs(
            workflow_data(example_text),
            workflow_fragment="/.github/workflows/review-sensei-run.yml@",
            inputs=inputs,
            required_inputs=required,
            secrets=secrets,
        )
        if not example_calls:
            raise ValueError("example v5 caller does not invoke the reusable runner")
    jobs = runner.get("jobs", {})
    bootstrap = jobs.get("bootstrap", {})
    if bootstrap.get("permissions") != {"contents": "read"}:
        raise ValueError("bootstrap must retain read-only permission")
    for job in jobs.values():
        permissions = job.get("permissions", runner.get("permissions", {}))
        if not isinstance(permissions, dict) or any(
            v == "write" and k != "id-token" for k, v in permissions.items()
        ):
            raise ValueError("reusable runner expands repository write permissions")
    steps = [step for job in jobs.values() for step in job.get("steps", [])]
    installs = [
        step
        for step in steps
        if step.get("name")
        == "Install ReviewSensei package (PyPI first, GitHub fallback)"
    ]
    if len(installs) != 4:
        raise ValueError("expected exact installation in all four runtime lanes")
    for step in installs:
        script = step.get("run", "")
        required_fragments = [
            '"review-sensei==$expected_version"',
            '"$installed_version" != "$expected_version"',
        ]
        if "reviewsensei-core-installation:" not in texts[0]:
            required_fragments += [
                '"git+https://github.com/malsabbagh/review-sensei.git@$REVIEW_SENSEI_WORKFLOW_COMMIT"',
                "Could not find a version that satisfies the requirement review-sensei==",
            ]
        if any(
            fragment not in script for fragment in required_fragments
        ) or not step.get("env", {}).get("REVIEW_SENSEI_VERSION"):
            raise ValueError(
                "runtime installation must use the exact source manifest version"
            )
    publication = []
    lifecycle_command = (
        '"$RUNNER_TEMP/review-sensei-venv/bin/review-sensei-github" review-run'
    )
    for name in ("hosted", "local"):
        runtime_steps = jobs.get(name, {}).get("steps", [])
        owners = [step for step in runtime_steps if step.get("id") == "provider-review"]
        if len(owners) != 1:
            raise ValueError("expected one review lifecycle owner in each runtime lane")
        owner = owners[0]
        script = owner.get("run", "")
        if (
            owner.get("if") != "inputs.operation == 'review'"
            or owner.get("env", {}).get("GITHUB_TOKEN") != "${{ github.token }}"
            or owner.get("env", {}).get("POLICY_COMMIT")
            != "${{ needs.bootstrap.outputs.policy_commit }}"
            or script.count(lifecycle_command) != 1
            or '--policy-commit "$POLICY_COMMIT"' not in script
        ):
            raise ValueError(
                "review lifecycle metadata or frozen policy binding is missing"
            )
        if any(
            step.get("id") == "publish-admission"
            or step.get("name", "").startswith("Publish or promote validated")
            or re.search(
                r'review-sensei-github"\s+(?:publish|release-reservation)\b',
                step.get("run", ""),
            )
            for step in runtime_steps
        ):
            raise ValueError(
                "review lifecycle has a separate publication or cleanup owner"
            )
        publication.append(owner)
    identity = next(
        (
            step
            for step in bootstrap.get("steps", [])
            if step.get("id") == "release-identity"
        ),
        {},
    )
    if (
        identity.get("env", {}).get("REVIEW_SENSEI_WORKFLOW_REF")
        != "${{ job.workflow_ref }}"
        or identity.get("env", {}).get("REVIEW_SENSEI_WORKFLOW_SHA")
        != "${{ job.workflow_sha }}"
    ):
        raise ValueError(
            "callee identity contract changed; caller github.workflow_* is not an equivalent binding"
        )
    if 'show "$workflow_commit:pyproject.toml"' not in identity.get("run", ""):
        raise ValueError(
            "runtime version is not bound to the executing workflow commit"
        )
    installation = registry_core_contract(raw_workflows[0])
    return {
        "status": "PASS",
        "data_only": True,
        "caller_references": calls,
        "installation_lanes": len(installs),
        "publication_metadata_lanes": len(publication),
        "core_installation": installation,
        "diagnostics": [
            "actionlint/current context documentation omit job.workflow_*; observed downstream bootstrap resolved the correct callee tag object/source. This static mismatch is not a proven runtime defect; full live job/command execution remains separate."
        ],
        "limitations": [
            "No live reusable invocation, OIDC broker exchange or provider credentials",
            "Structural checks do not prove all GitHub expression/runtime semantics",
        ],
    }
