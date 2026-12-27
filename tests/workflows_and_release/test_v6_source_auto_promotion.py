"""Exercise the bare source promotion entry point without secrets or GitHub writes."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
try:
    import promote_v6_source as source
    from major_tag_surface import workflow_data
finally:
    sys.path.pop(0)

BEFORE = "a" * 40
CANDIDATE = "b" * 40
OLD_TAG = "c" * 40
NEW_TAG = "d" * 40
OTHER = "e" * 40
FINGERPRINT = "A" * 40
RUN = source.SourceRun(CANDIDATE, 12345, 2)
APP = {"RELEASE_DOCS_APP_ID": "19", "RELEASE_DOCS_APP_SLUG": "synthetic-app"}
OWNER = {"id": source.REPO_ID, "full_name": source.docs.REPOSITORY}


def fixture_files(core: str, hosted: str) -> dict[str, bytes]:
    return {
        **{name: b"unchanged workflow" for name in source.WORKFLOW_SURFACE},
        source.CORE_MANIFEST: (
            '[project]\nname = "review-sensei"\n'
            f'version = "{core}"\n'
            'dependencies = ["certifi>=2024.8.30"]\n'
        ).encode(),
        source.HOSTED_MANIFEST: (
            '[project]\nname = "review-sensei-github"\n'
            f'version = "{hosted}"\n'
            f'dependencies = ["ijson>=3.6,<4", "review-sensei=={core}"]\n'
        ).encode(),
    }


def hashes(files: dict[str, bytes]) -> dict[str, str]:
    return {name: sha256(raw).hexdigest() for name, raw in files.items()}


BASELINE = fixture_files("0.9.4", "0.3.39")
BUMPED = fixture_files("0.9.5", "0.3.40")
CALLER = source.compatibility.CALLER
CALLABLE = source.compatibility.CALLABLE
OPTIONAL = (
    b"      future_option:\n"
    b"        description: Optional future input\n"
    b"        required: false\n"
    b"        default: ''\n"
    b"        type: string\n"
)


def workflows() -> dict[str, bytes]:
    return {name: (ROOT / name).read_bytes() for name in source.WORKFLOW_SURFACE}


def add_optional(raw: bytes, block: bytes = OPTIONAL) -> bytes:
    return raw.replace(b"    secrets:\n", block + b"    secrets:\n", 1)


def run_payload() -> dict:
    return {
        "id": RUN.run_id,
        "run_attempt": RUN.run_attempt,
        "workflow_id": source.CI_ID,
        "path": source.CI_PATH,
        "head_sha": CANDIDATE,
        "head_branch": "main",
        "repository": dict(OWNER),
        "head_repository": dict(OWNER),
        "pull_requests": [],
        "event": "push",
        "status": "completed",
        "conclusion": "success",
    }


def event_payload() -> dict:
    return {
        "action": "completed",
        "repository": {**OWNER, "default_branch": "main"},
        "workflow": {"id": source.CI_ID, "path": source.CI_PATH},
        "workflow_run": run_payload(),
    }


def env() -> dict:
    return {
        "GITHUB_EVENT_NAME": "workflow_run",
        "GITHUB_REPOSITORY": source.docs.REPOSITORY,
        "GITHUB_REPOSITORY_ID": str(source.REPO_ID),
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_WORKFLOW_REF": source.WORKFLOW_REF,
        "GITHUB_WORKFLOW_SHA": CANDIDATE,
        "GITHUB_SHA": CANDIDATE,
        "GITHUB_RUN_ATTEMPT": "1",
    }


def candidate_receipt() -> dict:
    return {
        "channel": "v6",
        "mode": "v6-candidate",
        "status": "PASS",
        "source_sha": CANDIDATE,
        "tag_object": OLD_TAG,
        "previous_source_sha": BEFORE,
        "installed_ci": {"run_id": RUN.run_id, "attempt": RUN.run_attempt},
        "source_data_sha256": hashes(BUMPED),
    }


class TriggerTests(unittest.TestCase):
    def test_same_repository_main_push_of_the_canonical_workflow(self):
        self.assertEqual(source.event_identity(event_payload(), env()), RUN)

    def test_refuses_noncanonical_events_before_credential_operations(self):
        cases = (
            (("action",), "requested"),
            (("repository", "default_branch"), "next"),
            (("repository", "id"), 999),
            (("workflow", "id"), 999),
            (("workflow", "path"), ".github/workflows/same-name.yml"),
            (("workflow_run", "event"), "pull_request"),
            (("workflow_run", "event"), "workflow_dispatch"),
            (("workflow_run", "head_branch"), "review"),
            (("workflow_run", "head_sha"), OTHER),
            (("workflow_run", "head_repository", "id"), 999),
            (("workflow_run", "head_repository", "full_name"), "fork/review-sensei"),
            (("workflow_run", "repository", "full_name"), "other/review-sensei"),
            (("workflow_run", "pull_requests"), [{"number": 7}]),
            (("workflow_run", "workflow_id"), 999),
            (("workflow_run", "path"), ".github/workflows/ci-other.yml"),
            (("workflow_run", "id"), True),
            (("workflow_run", "run_attempt"), 0),
            (("workflow_run", "status"), "in_progress"),
            (("workflow_run", "conclusion"), "failure"),
            (("workflow_run", "conclusion"), "skipped"),
            (("workflow_run", "conclusion"), "cancelled"),
        )
        for keys, value in cases:
            with self.subTest(keys=keys, value=value):
                data = event_payload()
                stage = data
                for key in keys[:-1]:
                    stage = stage[key]
                stage[keys[-1]] = value
                with self.assertRaises(source.Refused):
                    source.event_identity(data, env())
        for key, value in (
            ("GITHUB_EVENT_NAME", "workflow_dispatch"),
            ("GITHUB_REPOSITORY_ID", "123"),
            ("GITHUB_REF", "refs/heads/topic"),
            ("GITHUB_WORKFLOW_REF", source.WORKFLOW_REF.replace("main", "other")),
            ("GITHUB_WORKFLOW_SHA", OTHER),
            ("GITHUB_SHA", OTHER),
            ("GITHUB_RUN_ATTEMPT", "2"),
        ):
            with self.subTest(key=key), self.assertRaises(source.Refused):
                source.event_identity(event_payload(), {**env(), key: value})

    def test_authoritative_ci_must_match_this_exact_completed_attempt(self):
        for payload in (
            None,
            {**run_payload(), "id": RUN.run_id + 1},
            {**run_payload(), "run_attempt": RUN.run_attempt + 1},
            {**run_payload(), "conclusion": "failure"},
        ):
            with (
                self.subTest(payload=payload),
                patch.object(source.prep, "ci_once", return_value=payload) as ci,
                self.assertRaises(source.Refused),
            ):
                source.require_exact_ci(RUN)
            ci.assert_called_once_with(CANDIDATE, npm=True)

    def test_required_aggregate_cannot_be_skipped_in_successful_run(self):
        run = run_payload()
        jobs = [
            {
                "name": name,
                "run_attempt": RUN.run_attempt,
                "status": "completed",
                "conclusion": "skipped" if name == "Required checks" else "success",
            }
            for name in source.prep.CI_JOBS
            | source.prep.NPM_CI_JOBS
            | {"Required checks"}
        ]

        def pages(path, key):
            if key == "workflow_runs":
                return [run]
            self.assertEqual(path, f"actions/runs/{RUN.run_id}/jobs?filter=all")
            return jobs

        with (
            patch.object(source.docs, "api_pages", side_effect=pages),
            self.assertRaisesRegex(ValueError, "Required checks"),
        ):
            source.require_exact_ci(RUN)

    def test_branch_and_forward_relation_are_both_exact(self):
        branch = {"name": "main", "protected": True, "commit": {"sha": CANDIDATE}}
        compare = {
            "status": "ahead",
            "behind_by": 0,
            "ahead_by": 2,
            "base_commit": {"sha": BEFORE},
            "merge_base_commit": {"sha": BEFORE},
        }
        with patch.object(source.docs, "api", side_effect=[branch, compare]):
            source.protected_main(CANDIDATE)
            source.verify_forward(BEFORE, CANDIDATE)
        with (
            patch.object(
                source.docs, "api", return_value={**branch, "protected": False}
            ),
            self.assertRaises(source.Refused),
        ):
            source.protected_main(CANDIDATE)
        with (
            patch.object(
                source.docs,
                "api",
                return_value={**compare, "merge_base_commit": {"sha": OTHER}},
            ),
            self.assertRaises(source.Refused),
        ):
            source.verify_forward(BEFORE, CANDIDATE)


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.main = self.enterContext(patch.object(source, "protected_main"))
        self.ci = self.enterContext(patch.object(source, "require_exact_ci"))
        self.tag = self.enterContext(
            patch.object(source.gate, "signed_major", return_value=(OLD_TAG, BEFORE))
        )
        self.forward = self.enterContext(patch.object(source, "verify_forward"))
        self.candidate = self.enterContext(
            patch.object(
                source.qualify_v6_candidate, "qualify", return_value=candidate_receipt()
            )
        )
        self.files = {BEFORE: dict(BASELINE), CANDIDATE: dict(BUMPED)}
        self.enterContext(
            patch.object(source, "surface_files", side_effect=self.files.__getitem__)
        )

    def set_candidate_files(self, files):
        self.files[CANDIDATE] = files
        self.candidate.return_value["source_data_sha256"] = hashes(files)

    def test_actual_cli_admits_the_paired_version_bump_and_exact_old_object(self):
        payload = self.directory / "event.json"
        payload.write_text(json.dumps(event_payload()), encoding="utf-8")
        output = self.directory / "output"
        with (
            patch.dict(
                os.environ,
                {
                    **env(),
                    "GITHUB_EVENT_PATH": str(payload),
                    "GITHUB_OUTPUT": str(output),
                },
                clear=True,
            ),
            patch.object(
                sys,
                "argv",
                ["promote", "admit", "--output", str(self.directory / "candidate")],
            ),
            patch.object(sys.stdout, "write"),
        ):
            self.assertEqual(source.main(), 0)
        self.assertEqual(
            output.read_text(),
            f"eligible=true\nold_object={OLD_TAG}\nold_source={BEFORE}\n",
        )
        self.candidate.assert_called_once_with(
            CANDIDATE, OLD_TAG, self.directory / "candidate"
        )
        self.assertEqual(self.main.call_count, 2)
        self.assertEqual(self.tag.call_count, 2)

    def test_writer_entry_keeps_key_and_passphrase_out_of_ambient_processes(self):
        payload = self.directory / "event.json"
        payload.write_text(json.dumps(event_payload()), encoding="utf-8")
        secrets = dict(
            zip(
                source.signer.SIGNING_SECRET_NAMES,
                ("synthetic-key", "synthetic-password"),
                strict=True,
            )
        )

        def writer(root, selected, old, previous, environ, *, signing_secrets):
            self.assertEqual((selected, old, previous), (RUN, OLD_TAG, BEFORE))
            self.assertEqual(signing_secrets, secrets)
            self.assertTrue(secrets.keys().isdisjoint(os.environ))
            self.assertTrue(secrets.keys().isdisjoint(environ))
            return {"status": "already-current"}

        with (
            patch.dict(
                os.environ,
                {**env(), **secrets, "GITHUB_EVENT_PATH": str(payload)},
                clear=True,
            ),
            patch.object(
                sys,
                "argv",
                [
                    "source",
                    "promote",
                    "--root",
                    str(self.directory),
                    "--old-object",
                    OLD_TAG,
                    "--old-source",
                    BEFORE,
                ],
            ),
            patch.object(source, "promote", side_effect=writer) as called,
            patch.object(sys.stdout, "write") as output,
        ):
            self.assertEqual(source.main(), 0)
        called.assert_called_once()
        self.assertNotIn("synthetic", "".join(c.args[0] for c in output.call_args_list))

    def test_installed_step_receipt_from_another_attempt_is_refused(self):
        self.candidate.return_value["installed_ci"]["attempt"] = RUN.run_attempt - 1
        with self.assertRaisesRegex(source.Refused, "does not bind"):
            source.admit(RUN, self.directory)

    def test_unchanged_manifests_and_hosted_only_version_updates_are_eligible(self):
        for files in (BASELINE, fixture_files("0.9.4", "0.3.40")):
            with self.subTest(files=files):
                self.set_candidate_files(files)
                self.assertIs(source.admit(RUN, self.directory)["eligible"], True)

    def test_version_fields_are_bound_to_project_not_toml_formatting(self):
        # The prior tag can contain CRLF, single-quoted values and a project
        # dotted key on the very first line. The candidate uses ordinary TOML.
        self.files[BEFORE] = {
            **BASELINE,
            source.CORE_MANIFEST: (
                b"project.version\t= '0.9.4'\r\n"
                b"project.name='review-sensei'\r\n"
                b"project.dependencies = [ 'certifi>=2024.8.30' ]\r\n"
            ),
            source.HOSTED_MANIFEST: (
                b"[project]\r\nname='review-sensei-github'\r\n"
                b"version  =  '0.3.39'\r\n"
                b"dependencies = [ 'ijson>=3.6,<4', 'review-sensei==0.9.4' ]\r\n"
            ),
        }
        self.assertIs(source.admit(RUN, self.directory)["eligible"], True)

    def test_only_project_version_and_hosted_pin_can_change(self):
        core = source.CORE_MANIFEST
        # Unrelated keys bearing the same value remain ordinary data, NOT
        # version or dependency fields eligible for replacement.
        unrelated = (
            b'\n[tool.example]\nversion = "0.9.4"\n'
            b'build_hint = "review-sensei==0.9.4"\ncount = 1\n'
        )
        self.files[BEFORE] = {**BASELINE, core: BASELINE[core] + unrelated}
        self.set_candidate_files({**BUMPED, core: BUMPED[core] + unrelated})
        self.assertIs(source.admit(RUN, self.directory)["eligible"], True)
        for changed in (
            unrelated.replace(b'version = "0.9.4"', b'version = "0.9.5"'),
            unrelated.replace(b"review-sensei==0.9.4", b"review-sensei==0.9.5"),
            unrelated.replace(b"count = 1", b"count = true"),
            unrelated.replace(b"count = 1", b"count = 1.0"),
        ):
            with self.subTest(changed=changed):
                self.set_candidate_files({**BUMPED, core: BUMPED[core] + changed})
                with self.assertRaisesRegex(source.Refused, "manual cutover"):
                    source.admit(RUN, self.directory)

    def test_candidate_cannot_add_a_second_hosted_engine_pin(self):
        hosted = source.HOSTED_MANIFEST
        for extra_pin in (b'"review-sensei==0.9.5"', b'"review-sensei>=0.9.4"'):
            with self.subTest(extra_pin=extra_pin):
                self.set_candidate_files(
                    {
                        **BUMPED,
                        hosted: BUMPED[hosted].replace(
                            b'0.9.5"]', b'0.9.5", ' + extra_pin + b"]", 1
                        ),
                    }
                )
                with self.assertRaisesRegex(
                    source.Refused, "valid matched Python package pair"
                ):
                    source.admit(RUN, self.directory)

    def test_changed_workflows_and_non_version_manifest_bytes_require_cutover(self):
        cases = (
            *((name, b"workflow changed") for name in source.WORKFLOW_SURFACE),
            (
                source.CORE_MANIFEST,
                BUMPED[source.CORE_MANIFEST].replace(b"certifi>=", b"certifi=="),
            ),
            (
                source.HOSTED_MANIFEST,
                BUMPED[source.HOSTED_MANIFEST]
                + b'\n[build-system]\nbuild-backend = "changed"\n',
            ),
        )
        for name, raw in cases:
            with self.subTest(name=name):
                self.set_candidate_files({**BUMPED, name: raw})
                with self.assertRaisesRegex(source.Refused, "manual cutover"):
                    source.admit(RUN, self.directory)

    def test_existing_workflows_allow_proved_documentation_and_inert_input_changes(
        self,
    ):
        prior = workflows()
        self.files[BEFORE] = {**BASELINE, **prior}
        self.set_candidate_files(
            {
                **BUMPED,
                CALLER: b"# Reader-facing documentation\n" + prior[CALLER],
                CALLABLE: add_optional(prior[CALLABLE]),
            }
        )
        result = source.admit(RUN, self.directory)
        self.assertIs(result["eligible"], True)
        self.assertEqual(
            result["workflow_compatibility"],
            {
                CALLER: "header-documentation-only",
                CALLABLE: "unobserved-empty-default-inputs",
            },
        )
        self.candidate.assert_called_once()

    def test_contract_break_and_unproven_execution_drift_are_distinct_holds(self):
        prior = workflows()
        self.files[BEFORE] = {**BASELINE, **prior}
        incompatible = prior[CALLABLE].replace(
            b"        default: pull_request", b"        default: issue_comment", 1
        )
        behavior = add_optional(prior[CALLABLE]).replace(
            b"          REPOSITORY: ${{ inputs.repository }}",
            b"          REPOSITORY: ${{ inputs.future_option || inputs.repository }}",
            1,
        )
        for raw, status in (
            (incompatible, "workflow-contract-incompatible"),
            (behavior, "workflow-compatibility-unproven"),
            (b"on: [broken", "workflow-contract-analysis-unavailable"),
        ):
            with self.subTest(status=status):
                self.set_candidate_files({**BUMPED, **prior, CALLABLE: raw})
                with self.assertRaises(source.WorkflowHold) as caught:
                    source.admit(RUN, self.directory)
                self.assertEqual(caught.exception.status, status)
                self.assertEqual(caught.exception.paths, [CALLABLE])
        self.candidate.assert_not_called()

    def test_hold_cli_reports_exact_ci_without_signer_outputs(self):
        prior = workflows()
        self.files[BEFORE] = {**BASELINE, **prior}
        self.set_candidate_files({**BUMPED, **prior, CALLABLE: b"on: [broken"})
        payload = self.directory / "event.json"
        payload.write_text(json.dumps(event_payload()), encoding="utf-8")
        output = self.directory / "output"
        with (
            patch.dict(
                os.environ,
                {
                    **env(),
                    "GITHUB_EVENT_PATH": str(payload),
                    "GITHUB_OUTPUT": str(output),
                },
                clear=True,
            ),
            patch.object(
                sys,
                "argv",
                ["promote", "admit", "--output", str(self.directory / "candidate")],
            ),
            patch.object(sys.stdout, "write") as stdout,
            patch.object(sys.stderr, "write"),
        ):
            self.assertEqual(source.main(), 1)
        self.assertEqual(
            json.loads("".join(call.args[0] for call in stdout.call_args_list)),
            {
                "source": CANDIDATE,
                "run_id": RUN.run_id,
                "run_attempt": RUN.run_attempt,
                "status": "workflow-contract-analysis-unavailable",
                "workflow_paths": [CALLABLE],
            },
        )
        self.assertFalse(output.exists())

    def test_inconsistent_pin_and_wrong_candidate_surface_receipt_are_refused(self):
        self.set_candidate_files(
            {
                **BUMPED,
                source.HOSTED_MANIFEST: BUMPED[source.HOSTED_MANIFEST].replace(
                    b"review-sensei==0.9.5", b"review-sensei==0.9.4"
                ),
            }
        )
        with self.assertRaisesRegex(
            source.Refused, "valid matched Python package pair"
        ):
            source.admit(RUN, self.directory)
        self.set_candidate_files(BUMPED)
        self.candidate.return_value["source_data_sha256"][source.CORE_MANIFEST] = (
            "9" * 64
        )
        with self.assertRaisesRegex(source.Refused, "exact surface"):
            source.admit(RUN, self.directory)

    def test_changed_old_signed_lease_cannot_auto_promote(self):
        self.tag.side_effect = [(OLD_TAG, BEFORE), (OTHER, BEFORE)]
        with self.assertRaisesRegex(source.Refused, "lease changed"):
            source.admit(RUN, self.directory)

    def test_replaying_current_source_does_not_requalify_or_expose_a_lease(self):
        self.tag.return_value = (NEW_TAG, CANDIDATE)
        result = source.admit(RUN, self.directory)
        self.assertIs(result["eligible"], False)
        self.assertEqual(result["status"], "already-current")
        self.assertNotIn("old_object", result)
        self.candidate.assert_not_called()


class PromotionTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.env = {source.ACTIVATE: "true", **APP}
        self.events: list[str] = []
        self.git = self.enterContext(
            patch.object(
                source.signer, "git", side_effect=[CANDIDATE, source.REPOSITORY_URL]
            )
        )
        self.main = self.enterContext(
            patch.object(
                source,
                "protected_main",
                side_effect=lambda *_: self.events.append("main"),
            )
        )
        self.ci = self.enterContext(
            patch.object(
                source,
                "require_exact_ci",
                side_effect=lambda *_: self.events.append("CI"),
            )
        )
        self.tags = iter([(OLD_TAG, BEFORE), (OLD_TAG, BEFORE), (NEW_TAG, CANDIDATE)])

        def tag(name):
            self.assertEqual(name, "v6")
            self.events.append("tag")
            return next(self.tags)

        self.read = self.enterContext(
            patch.object(source.gate, "signed_major", side_effect=tag)
        )
        self.sleep = self.enterContext(patch("time.sleep"))
        self.enterContext(patch.object(source, "verify_forward"))
        self.smoke = self.enterContext(
            patch.object(source.qualify_v6_candidate, "installed_entry_smoke")
        )
        self.files = {BEFORE: dict(BASELINE), CANDIDATE: dict(BUMPED)}
        self.enterContext(
            patch.object(source, "surface_files", side_effect=self.files.__getitem__)
        )
        self.identity = self.enterContext(
            patch.object(
                source.signer,
                "signing_identity",
                return_value=(FINGERPRINT, "fixture@invalid"),
            )
        )
        self.app = self.enterContext(patch.object(source.bot, "check"))
        self.registered = self.enterContext(
            patch.object(source.signer, "registered_identity")
        )
        self.generated = [("v6", NEW_TAG)]

        @contextmanager
        def signing(root, revision, tags, fingerprint, email, *, signing_secrets):
            self.assertEqual(signing_secrets, {})
            self.assertEqual(
                (root, revision, fingerprint), (self.directory, CANDIDATE, FINGERPRINT)
            )
            self.assertEqual(tags, [("v6", f"ReviewSensei v6 source {CANDIDATE}")])
            self.events.append("sign")
            yield {"GH_TOKEN": "fixture-token"}, self.generated
            self.events.append("cleanup")

        self.sign = self.enterContext(
            patch.object(source.signer, "local_signed_tags", side_effect=signing)
        )
        self.push = self.enterContext(
            patch.object(
                source, "leased_push", side_effect=lambda *_: self.events.append("push")
            )
        )

    def invoke(self):
        return source.promote(self.directory, RUN, OLD_TAG, BEFORE, self.env)

    def test_paired_bump_has_a_single_leased_write_and_exact_signed_readback(self):
        for path in (source.CORE_MANIFEST, source.HOSTED_MANIFEST):
            self.files[BEFORE][path] = BASELINE[path].replace(b"\n", b"\r\n")
        result = self.invoke()
        self.assertEqual(result["tag_object"], NEW_TAG)
        self.assertEqual(result["status"], "promoted")
        self.assertEqual(
            self.events,
            [
                "CI",
                "tag",
                "main",
                "sign",
                "CI",
                "tag",
                "main",
                "push",
                "tag",
                "cleanup",
            ],
        )
        self.sleep.assert_not_called()
        self.assertEqual(self.app.call_count, 2)
        self.assertEqual(self.registered.call_count, 2)
        self.push.assert_called_once_with(
            self.directory, NEW_TAG, OLD_TAG, {"GH_TOKEN": "fixture-token"}
        )

    def test_default_off_even_with_an_exact_successful_event(self):
        self.env.pop(source.ACTIVATE)
        with self.assertRaisesRegex(source.Refused, "disabled"):
            self.invoke()
        self.git.assert_not_called()
        self.identity.assert_not_called()
        self.sign.assert_not_called()
        self.push.assert_not_called()

    def test_write_job_independently_refuses_workflow_and_build_changes(self):
        cases = (
            (".github/workflows/review-sensei-v6.yml", b"different workflow"),
            (
                source.CORE_MANIFEST,
                BUMPED[source.CORE_MANIFEST]
                + b'\n[build-system]\nbuild-backend = "changed"\n',
            ),
        )
        for name, raw in cases:
            with self.subTest(name=name):
                self.files[CANDIDATE] = {**BUMPED, name: raw}
                self.git.side_effect = [CANDIDATE, source.REPOSITORY_URL]
                self.tags = iter([(OLD_TAG, BEFORE)])
                with self.assertRaisesRegex(source.Refused, "manual cutover"):
                    self.invoke()
        self.identity.assert_not_called()
        self.sign.assert_not_called()
        self.push.assert_not_called()

    def test_signer_independently_repeats_compatible_change_proof(self):
        prior = workflows()
        self.files[BEFORE] = {**BASELINE, **prior}
        self.files[CANDIDATE] = {
            **BUMPED,
            **prior,
            CALLABLE: add_optional(prior[CALLABLE]),
        }
        result = self.invoke()
        self.assertEqual(
            result["workflow_compatibility"][CALLABLE],
            "unobserved-empty-default-inputs",
        )
        self.push.assert_called_once()

    def test_signer_refuses_input_addition_observable_by_existing_workflow(self):
        original = workflows()
        for old_expression in (
            b"${{ toJSON(inputs) }}",
            b"${{ inputs['future_option'] }}",
            b"${{ inputs.future_option }}",
            b"${{ INPUTS.Future_Option }}",
            b"${{ inputs[vars.POLICY_INPUT] }}",
        ):
            with self.subTest(expression=old_expression):
                old = original[CALLABLE].replace(
                    b"${{ inputs.repository }}", old_expression, 1
                )
                self.files[BEFORE] = {**BASELINE, **original, CALLABLE: old}
                self.files[CANDIDATE] = {
                    **BUMPED,
                    **original,
                    CALLABLE: add_optional(old),
                }
                self.git.side_effect = [CANDIDATE, source.REPOSITORY_URL]
                self.tags = iter([(OLD_TAG, BEFORE)])
                with self.assertRaisesRegex(source.WorkflowHold, "unproven"):
                    self.invoke()
        self.sign.assert_not_called()
        self.push.assert_not_called()

    def test_signer_refuses_required_duplicate_or_nonempty_default_additions(self):
        prior = workflows()
        self.files[BEFORE] = {**BASELINE, **prior}
        for raw in (
            add_optional(prior[CALLABLE], OPTIONAL.replace(b"false", b"true")),
            add_optional(prior[CALLABLE], OPTIONAL.replace(b"''", b"enabled")),
            add_optional(
                prior[CALLABLE], OPTIONAL.replace(b"future_option", b"repository")
            ),
            add_optional(prior[CALLABLE], OPTIONAL + OPTIONAL),
        ):
            with self.subTest(raw=raw[raw.index(b"    inputs:") :][:80]):
                self.files[CANDIDATE] = {**BUMPED, **prior, CALLABLE: raw}
                self.git.side_effect = [CANDIDATE, source.REPOSITORY_URL]
                self.tags = iter([(OLD_TAG, BEFORE)])
                with self.assertRaisesRegex(source.WorkflowHold, "unproven"):
                    self.invoke()
        self.sign.assert_not_called()
        self.push.assert_not_called()

    def test_proof_cannot_discard_setup_markers_or_shell_comments(self):
        prior = workflows()
        for path, current in (
            (CALLER, prior[CALLER].replace(b"setup version: 5", b"setup version: 6")),
            (
                CALLABLE,
                prior[CALLABLE].replace(
                    b"          set -euo pipefail",
                    b"          # Updated executable block\n          set -euo pipefail",
                    1,
                ),
            ),
            (
                CALLER,
                b"# not a plain ASCII comment\xc2\x85permissions: write-all\n"
                + prior[CALLER],
            ),
        ):
            with self.subTest(path=path):
                self.assertIsNone(
                    source.compatibility.prove(path, prior[path], current)
                )

    def test_write_job_independently_refuses_missing_installed_smoke(self):
        self.smoke.side_effect = ValueError("installed v6 candidate smoke skipped")
        with self.assertRaisesRegex(ValueError, "smoke skipped"):
            self.invoke()
        self.sign.assert_not_called()
        self.push.assert_not_called()

    def test_source_advance_while_signing_prevents_push(self):
        self.main.side_effect = [None, source.Refused("protected main advanced")]
        with self.assertRaisesRegex(source.Refused, "advanced"):
            self.invoke()
        self.sign.assert_called_once()
        self.push.assert_not_called()

    def test_ci_rerun_and_tag_race_after_signing_are_not_retried(self):
        self.tags = iter([(OLD_TAG, BEFORE), (OTHER, BEFORE)])
        with self.assertRaisesRegex(source.Refused, "lease changed"):
            self.invoke()
        self.push.assert_not_called()
        self.git.side_effect = [CANDIDATE, source.REPOSITORY_URL]
        self.tags = iter([(OLD_TAG, BEFORE)])
        self.ci.side_effect = [None, source.Refused("CI rerun started")]
        with self.assertRaisesRegex(source.Refused, "CI rerun"):
            self.invoke()
        self.push.assert_not_called()

    def test_no_re_sign_when_same_source_is_already_live(self):
        self.tags = iter([(NEW_TAG, CANDIDATE)])
        result = self.invoke()
        self.assertEqual(result["status"], "already-current")
        self.sign.assert_not_called()
        self.push.assert_not_called()

    def test_even_same_source_wrong_signed_object_is_not_claimed_as_promoted(self):
        self.tags = iter([(OLD_TAG, BEFORE), (OLD_TAG, BEFORE), (OTHER, CANDIDATE)])
        with self.assertRaisesRegex(source.Refused, "exact signed promoted object"):
            self.invoke()
        self.sleep.assert_not_called()
        self.push.assert_called_once()

    def test_old_signed_readback_converges_without_repeating_the_write(self):
        self.tags = iter([(OLD_TAG, BEFORE)] * 3 + [(NEW_TAG, CANDIDATE)])
        self.sleep.side_effect = lambda _: self.events.append("wait")
        result = self.invoke()
        self.assertEqual(result["status"], "promoted")
        self.assertEqual(result["tag_object"], NEW_TAG)
        self.assertEqual(result["source"], CANDIDATE)
        self.sleep.assert_called_once_with(15)
        self.main.assert_called_with(CANDIDATE)
        self.assertEqual(
            self.events[-6:], ["push", "tag", "cleanup", "wait", "main", "tag"]
        )
        self.sign.assert_called_once()
        self.push.assert_called_once_with(
            self.directory, NEW_TAG, OLD_TAG, {"GH_TOKEN": "fixture-token"}
        )

    def test_old_signed_readback_is_bounded_even_if_a_later_read_would_match(self):
        self.tags = iter([(OLD_TAG, BEFORE)] * 5 + [(NEW_TAG, CANDIDATE)])
        with self.assertRaisesRegex(source.Refused, "previous signed object"):
            self.invoke()
        self.assertEqual(self.sleep.call_count, 2)
        self.assertEqual(next(self.tags), (NEW_TAG, CANDIDATE))
        self.sign.assert_called_once()
        self.push.assert_called_once()

    def test_delayed_readback_stops_at_a_different_object_source_or_error(self):
        for observation, error in (
            ((OTHER, CANDIDATE), "exact signed promoted object"),
            ((NEW_TAG, OTHER), "exact signed promoted object"),
            ((OLD_TAG, OTHER), "exact signed promoted object"),
            (ValueError("signature not verified"), "signature not verified"),
        ):
            with self.subTest(observation=observation):
                self.git.side_effect = [CANDIDATE, source.REPOSITORY_URL]
                self.read.side_effect = [(OLD_TAG, BEFORE)] * 3 + [
                    observation,
                    (NEW_TAG, CANDIDATE),
                ]
                for mock in (self.read, self.sleep, self.sign, self.push):
                    mock.reset_mock()
                with self.assertRaisesRegex(ValueError, error):
                    self.invoke()
                self.assertEqual(self.read.call_count, 4)
                self.sleep.assert_called_once_with(15)
                self.sign.assert_called_once()
                self.push.assert_called_once()

    def test_main_advance_during_readback_holds_without_another_write(self):
        self.tags = iter([(OLD_TAG, BEFORE)] * 3 + [(NEW_TAG, CANDIDATE)])
        self.main.side_effect = [None, None, source.Refused("protected main advanced")]
        with self.assertRaisesRegex(source.Refused, "protected main advanced"):
            self.invoke()
        self.assertEqual(next(self.tags), (NEW_TAG, CANDIDATE))
        self.push.assert_called_once()

    def test_wrong_signer_result_does_not_write_any_other_tag(self):
        self.generated = [("v6-stable", NEW_TAG)]
        with self.assertRaisesRegex(source.Refused, "unexpected tag"):
            self.invoke()
        self.push.assert_not_called()


class TransportAndWorkflowTests(unittest.TestCase):
    def test_command_is_exactly_one_lease_and_one_bare_ref_on_fixed_origin(self):
        with patch.object(source.subprocess, "run") as run:
            source.leased_push(
                Path("fixture"), NEW_TAG, OLD_TAG, {"GH_TOKEN": "fixture"}
            )
        args = run.call_args.args[0]
        self.assertEqual(
            args[-5:],
            [
                "push",
                "--no-follow-tags",
                f"--force-with-lease=refs/tags/v6:{OLD_TAG}",
                source.REPOSITORY_URL,
                f"{NEW_TAG}:refs/tags/v6",
            ],
        )
        self.assertNotIn("fixture-token", args)
        self.assertIs(run.call_args.kwargs["capture_output"], True)
        self.assertEqual(run.call_args.kwargs["timeout"], 60)

    def test_uninitialized_reused_or_deleted_lease_never_writes(self):
        for old, new in (("0" * 40, NEW_TAG), (OLD_TAG, OLD_TAG), (OLD_TAG, "0" * 40)):
            with (
                self.subTest(old=old, new=new),
                patch.object(source.subprocess, "run") as run,
                self.assertRaises(source.Refused),
            ):
                source.leased_push(Path("fixture"), new, old, {})
            run.assert_not_called()

    def test_uncertain_push_returns_to_caller_without_a_second_write(self):
        for error in (subprocess.TimeoutExpired("git", 60), OSError()):
            with (
                self.subTest(error=error),
                patch.object(source.subprocess, "run", side_effect=error) as run,
            ):
                source.leased_push(Path("fixture"), NEW_TAG, OLD_TAG, {})
            run.assert_called_once()

    def test_workflow_keeps_read_and_signing_jobs_separate(self):
        path = ROOT / ".github/workflows/promote-v6-source.yml"
        raw = path.read_text(encoding="utf-8")
        workflow = workflow_data(raw)
        self.assertEqual(
            workflow["on"],
            {
                "workflow_run": {
                    "workflows": ["CI"],
                    "branches": ["main"],
                    "types": ["completed"],
                }
            },
        )
        self.assertEqual(
            workflow["permissions"], {"actions": "read", "contents": "read"}
        )
        self.assertEqual(workflow["cache-mode"], "none")
        self.assertNotIn("download-artifact", raw)
        self.assertNotIn("actions/cache", raw)
        read, write = (workflow["jobs"][name] for name in ("admit", "promote"))
        self.assertIn("head_sha == github.sha", read["if"])
        self.assertNotIn("secrets.", json.dumps(read))
        self.assertEqual(write["environment"], "release-docs-main")
        self.assertEqual(write["needs"], "admit")
        self.assertIn("vars.V6_SOURCE_AUTO_PROMOTION == 'true'", write["if"])
        for job in (read, write):
            checkout = job["steps"][0]["with"]
            self.assertEqual(checkout["ref"], "${{ github.sha }}")
            self.assertIs(checkout["persist-credentials"], False)
        tokens = [s["with"] for s in write["steps"] if s.get("id") == "release-token"]
        self.assertEqual(len(tokens), 1)
        self.assertEqual(tokens[0]["repositories"], "review-sensei")
        self.assertEqual(tokens[0]["permission-actions"], "read")
        self.assertEqual(tokens[0]["permission-contents"], "write")
        self.assertNotIn("permission-workflows", tokens[0])
