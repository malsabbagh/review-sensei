#!/usr/bin/env python3
"""Validate the ReviewSensei site manifest against schema and repository facts."""

from __future__ import annotations

import argparse
import ast
import importlib.util
import json
import sys
import tomllib
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from jsonschema import Draft202012Validator, ValidationError

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MANIFEST = ROOT / "docs" / "site" / "data" / "site-manifest.json"
DEFAULT_SCHEMA = ROOT / "docs" / "site" / "schemas" / "site-manifest.schema.json"
NPM_LAUNCHER_RELATIVE = Path("packages") / "npm" / "cli" / "package.json"
REGISTRY_RELATIVE_PATH = Path("src") / "review_sensei" / "providers" / "registry.py"


class SiteManifestError(ValueError):
    """Raised when the site manifest fails validation."""


def _load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise SiteManifestError(f"could not read JSON from {path}") from exc


def project_version(root: Path) -> str:
    try:
        with (root / "pyproject.toml").open("rb") as handle:
            project = tomllib.load(handle).get("project", {})
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise SiteManifestError("project metadata could not be read") from exc
    version = project.get("version") if isinstance(project, dict) else None
    if not isinstance(version, str) or not version:
        raise SiteManifestError("project version is missing")
    return version


def npm_launcher_version(root: Path) -> str:
    launcher = root / NPM_LAUNCHER_RELATIVE
    if not launcher.exists():
        raise SiteManifestError("npm launcher package.json is missing")
    value = _load_json(launcher)
    if not isinstance(value, dict):
        raise SiteManifestError("npm launcher package.json is invalid")
    version = value.get("version")
    if not isinstance(version, str) or not version:
        raise SiteManifestError("npm launcher version is missing")
    return version


def registered_provider_names(root: Path) -> frozenset[str]:
    """Return registry keys from direct ``registry.register("name", ...)`` calls.

    AST inspection is intentionally limited to literal registrations in
    ``registry.py``. Indirect registration helpers are out of scope and must
    not be used for production provider keys without updating this check.
    """
    registry_path = root / REGISTRY_RELATIVE_PATH
    try:
        tree = ast.parse(registry_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, SyntaxError) as exc:
        raise SiteManifestError("provider registry could not be parsed") from exc
    names: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if not (
            isinstance(func, ast.Attribute)
            and func.attr == "register"
            and isinstance(func.value, ast.Name)
            and func.value.id == "registry"
        ):
            continue
        if not node.args:
            continue
        first = node.args[0]
        if isinstance(first, ast.Constant) and isinstance(first.value, str):
            names.append(first.value)
    if not names:
        raise SiteManifestError("provider registry registrations could not be parsed")
    return frozenset(names)


def validate_schema(document: Any, schema: dict[str, Any]) -> None:
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema).validate(document)


def validate_evidence_paths(root: Path, document: dict[str, Any]) -> None:
    missing: list[str] = []
    for entry in document["providers"]:
        path_text = entry["source_path"]
        if path_text is not None and not (root / path_text).is_file():
            missing.append(path_text)
    workflow = document["support_snapshot"]["workflow"]
    if workflow is not None and not (root / workflow["path"]).is_file():
        missing.append(workflow["path"])
    release = document["release_facts"]
    for reference in release["workflow_references"]:
        if not (root / reference["path"]).is_file():
            missing.append(reference["path"])
    for path_text in release.get("documentation", ()):
        if not (root / path_text).exists():
            missing.append(path_text)
    compatibility_manifest = release.get("compatibility_manifest")
    if isinstance(compatibility_manifest, str) and compatibility_manifest:
        if not (root / compatibility_manifest).exists():
            missing.append(compatibility_manifest)
    if missing:
        raise SiteManifestError(
            "manifest evidence references missing paths: "
            + ", ".join(sorted(set(missing)))
        )


def validate_release_alignment(root: Path, document: dict[str, Any]) -> None:
    release = document["release_facts"]
    expected = project_version(root)
    manifest_version = release["version"]

    # Main may prepare the next package version while its source site still
    # records the last documentation cutoff. Release generation binds a staged
    # copy to the actual tag; source metadata must never claim a future version.
    def numeric(version: str) -> tuple[int, ...]:
        return tuple(int(part) for part in version.split("."))

    if numeric(manifest_version) > numeric(expected):
        raise SiteManifestError(
            f"release_facts.version {manifest_version!r} is newer than "
            f"pyproject.toml {expected!r}"
        )
    npm_version = npm_launcher_version(root)
    if expected != npm_version:
        raise SiteManifestError(
            f"pyproject.toml version {expected!r} does not match "
            f"{NPM_LAUNCHER_RELATIVE} {npm_version!r}"
        )
    expected_tag = f"v{manifest_version}"
    if release["tag"] != expected_tag:
        raise SiteManifestError(
            f"release_facts.tag {release['tag']!r} does not match {expected_tag!r}"
        )


def _declared_decision_names(path: Path) -> set[str]:
    # Decision adapters referenced by the site declare a literal class name
    # field. Like the primary registry check, this is a source sanity check;
    # it does not import candidate code or establish package/run provenance.
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, SyntaxError) as exc:
        raise SiteManifestError("could not inspect decision adapter source") from exc
    return {
        value.value
        for cls in tree.body
        if isinstance(cls, ast.ClassDef)
        for node in cls.body
        if isinstance(node, (ast.Assign, ast.AnnAssign))
        for target in (node.targets if isinstance(node, ast.Assign) else [node.target])
        if isinstance(target, ast.Name) and target.id == "name"
        if isinstance(value := node.value, ast.Constant)
        and isinstance(value.value, str)
    }


def validate_provider_consistency(root: Path, document: dict[str, Any]) -> None:
    # Registry membership is a source fact for primary providers, never evidence
    # about a wheel, the signed workflow, a different role, or a real model run.
    registered = registered_provider_names(root)
    snapshot = document["support_snapshot"]
    wheel = snapshot["wheel"]
    workflow = snapshot["workflow"]
    if (
        wheel is not None
        and wheel["filename"] != f"review_sensei-{wheel['version']}-py3-none-any.whl"
    ):
        raise SiteManifestError("package filename does not match its pinned version")
    decision_names: dict[Path, set[str]] = {}
    seen_ids: set[str] = set()
    seen_routes: set[tuple[Any, ...]] = set()
    for entry in document["providers"]:
        key, role = entry["id"], entry["role"]
        if key in seen_ids:
            raise SiteManifestError(f"duplicate provider role id {key!r}")
        seen_ids.add(key)
        identity_fields = (
            "role",
            "adapter",
            "profile",
            "model",
            "destination",
            "credential_ref",
        )
        identity = tuple(entry[field] for field in identity_fields)
        # The schema restricts URL shape (including no userinfo/query); parsing
        # also rejects malformed or out-of-range numeric ports.
        try:
            port = urlsplit(entry["destination"]).port
            if port == 0:
                raise ValueError("port cannot be zero")
        except ValueError as exc:
            raise SiteManifestError(f"invalid inference port for {key!r}") from exc
        if role == "decision" and entry["source_path"] is not None:
            path = root / entry["source_path"]
            if path not in decision_names:
                decision_names[path] = _declared_decision_names(path)
            if entry["adapter"] not in decision_names[path]:
                raise SiteManifestError(
                    f"unknown decision adapter in source for {key!r}"
                )
        if identity in seen_routes:
            raise SiteManifestError(f"duplicate provider/model route for {key!r}")
        seen_routes.add(identity)
        if (
            role == "primary"
            and entry["source_path"]
            and entry["adapter"] not in registered
        ):
            raise SiteManifestError(f"unknown primary adapter for {key!r}")
        if role == "decision" and entry["selection"] != "opt-in":
            raise SiteManifestError("decision routes must explicitly opt in")
        if wheel is None and entry["wheel_contains_route"] is not None:
            raise SiteManifestError(f"wheel status requires an exact wheel for {key!r}")
        if workflow is None and entry["hosted_route"] != "unverified":
            raise SiteManifestError(
                f"hosted status requires a signed workflow for {key!r}"
            )
        observed = entry["qualification"]
        if observed is None:
            continue
        if (
            workflow is None
            or entry["hosted_route"] != "eligible"
            or (
                observed["workflow_commit"] != workflow["commit"]
                or any(observed[field] != entry[field] for field in identity_fields)
            )
        ):
            raise SiteManifestError(
                f"hosted qualification does not match route {key!r}"
            )


def validate_site_manifest(
    document: Any,
    *,
    root: Path = ROOT,
    schema: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if not isinstance(document, dict):
        raise SiteManifestError("site manifest must be a JSON object")
    if schema is None:
        schema = _load_json(DEFAULT_SCHEMA)
        if not isinstance(schema, dict):
            raise SiteManifestError("site manifest schema is invalid")
    try:
        validate_schema(document, schema)
    except ValidationError as exc:
        raise SiteManifestError(f"schema validation failed: {exc.message}") from exc
    validate_release_alignment(root, document)
    validate_evidence_paths(root, document)
    validate_provider_consistency(root, document)
    # The same module is used by standalone validation, page generation and
    # release staging (some invoke this script without scripts/ on sys.path).
    helper = Path(__file__).with_name("site_claim_evidence.py")
    spec = importlib.util.spec_from_file_location("site_claim_evidence", helper)
    if spec is None or spec.loader is None:
        raise SiteManifestError("website evidence verifier is unavailable")
    verifier = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(verifier)
    try:
        verifier.validate(document, root)
    except verifier.EvidenceError as exc:
        raise SiteManifestError(str(exc)) from exc
    return document


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--manifest",
        type=Path,
        default=DEFAULT_MANIFEST,
        help="Path to site-manifest.json",
    )
    parser.add_argument(
        "--schema",
        type=Path,
        default=DEFAULT_SCHEMA,
        help="Path to site-manifest.schema.json",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Repository root for evidence and version checks",
    )
    args = parser.parse_args(argv)
    try:
        document = _load_json(args.manifest)
        schema = _load_json(args.schema)
        if not isinstance(schema, dict):
            raise SiteManifestError("site manifest schema is invalid")
        validate_site_manifest(document, root=args.root, schema=schema)
    except SiteManifestError as exc:
        print(f"site manifest validation failed: {exc}", file=sys.stderr)
        return 1
    print(
        "site manifest validation passed "
        f"(release {document['release_facts']['version']}, "
        f"{len(document['providers'])} providers)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
