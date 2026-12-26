"""Private transport for the enrolled CodeSensei host (synthetic or operator).

The caller owns live GitHub admission and the exclusive Review session. No
event field selects a path, executable, runtime, handler or controller.
"""

from __future__ import annotations

import hmac
import re
import stat
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path

from review_sensei.autofix import private
from review_sensei.autofix.admission import refuse
from review_sensei.autofix.contract import (
    Document,
    canonical,
    digest,
    parse_document,
    validate_request,
    validate_verification,
)
from review_sensei.autofix.installed import Installation, sha
from review_sensei.errors import ReviewInputError
from review_sensei.patches import MAX_PATCH_BYTES
from review_sensei.schemas import validate_public_document

_EXTENSION = "code-sensei:autofix-host-v1"
_RESPONSE = b"code-sensei:autofix-host-response/1\x00"
_ADMISSION = b"code-sensei:autofix-host-admission/1\x00"


def _sealed(key: bytes, domain: bytes, body: Document) -> Document:
    return {
        **body,
        "mac_sha256": hmac.digest(key, domain + canonical(body), "sha256").hex(),
    }


def _request(
    root: Path,
    path: Path,
    key: str,
    *,
    qualification: str = "synthetic",
    expected_configuration_sha256: str | None = None,
) -> Document:
    private.directory(root)
    private.directory(root / "records")
    if path.parent.parent != root / "records" or path.name != "request.json":
        refuse("host_request_invalid")
    raw = private.read(path)
    request = parse_document(raw)
    validate_request(request, now=int(time.time()))
    subject = digest(
        {
            "repository": request["repository_id"],
            "pr": request["pull_request"],
            "head": request["head_sha"],
            "finding": request["finding_id"],
        }
    )
    if (
        path != root / "records" / subject / "request.json"
        or canonical(request) != raw
        or request["operation_key"] != key
        or request["source_kind"] != "issue_comment"
        or request["head_repository_id"] != request["repository_id"]
        or (
            expected_configuration_sha256 is not None
            and request["configuration_sha256"] != expected_configuration_sha256
        )
        or (
            qualification == "synthetic"
            and (
                request["provider"] != "codex" or request["model"] != "synthetic-model"
            )
        )
        or (qualification == "operator" and request["model"] == "synthetic-model")
    ):
        refuse("host_request_invalid")
    return request


def _first(
    directory: Path, phase: str, secret: bytes, binding: Document, *, observe: bool
) -> bool:
    """Only the first durable transport intent may send a new operation."""
    marker = directory / f"host-{phase}.intent"
    intent = {**binding, "phase": phase}
    if private.exists(marker):
        if private.reopen(marker, secret) != intent:
            refuse("host_intent_changed")
        return False
    if observe:
        refuse("host_intent_missing")
    private.record(marker, secret, intent)
    return True


@dataclass(frozen=True, repr=False)
class HostRuntime:
    installation: Installation
    controller: Path
    service: Path
    controller_id: str
    qualification: str = "synthetic"
    configuration_sha256: str | None = None

    def _key(self, root: Path) -> bytes:
        if (
            self.qualification not in ("synthetic", "operator")
            or (self.qualification == "synthetic") != (self.installation.home is None)
            or (
                self.qualification == "operator"
                and (
                    type(self.configuration_sha256) is not str
                    or not re.fullmatch(r"[0-9a-f]{64}", self.configuration_sha256)
                )
            )
            or (
                self.configuration_sha256 is not None
                and (
                    type(self.configuration_sha256) is not str
                    or not re.fullmatch(r"[0-9a-f]{64}", self.configuration_sha256)
                )
            )
            or type(self.controller_id) is not str
            or not re.fullmatch(
                r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}",
                self.controller_id,
            )
        ):
            refuse("host_unqualified")
        paths = [
            private.directory(root),
            private.directory(self.controller),
            private.directory(self.service),
            self.installation.state,
            self.installation.repository,
            self.installation.executable.parent.parent,
        ]
        if self.installation.home is not None:
            paths.append(private.directory(self.installation.home))
        private.separate(*paths)
        path = self.service / "admission.key"
        key = private.read(path, maximum=32)
        if len(key) != 32 or stat.S_IMODE(path.lstat().st_mode) != 0o400:
            refuse("host_service_invalid")
        return key

    def _call(
        self,
        root: Path,
        phase: str,
        secret: bytes,
        binding: Document,
        arguments: list[str],
    ) -> Document:
        self.installation.check(root)
        if not hmac.compare_digest(self._key(root), secret):
            refuse("host_service_changed")
        envelope = self.installation.command(
            ["autofix-host", phase, "--controller", str(self.controller), *arguments],
            key=binding["operation_key"],
            hosted=True,
        )
        data = envelope["data"]
        expected = _sealed(
            secret,
            _RESPONSE,
            {
                "schema": "sensei.autofix-host-response/1",
                **binding,
                "phase": phase,
                "qualification": self.qualification,
                "live_enabled": self.qualification == "operator",
                "accepted": False,
                "workspace_reusable": False,
                "data_sha256": digest(data),
            },
        )
        # Compare canonical bytes, not dict equality (False and 0 are distinct).
        if not hmac.compare_digest(
            canonical(envelope.get("extensions")), canonical({_EXTENSION: expected})
        ) or not hmac.compare_digest(self._key(root), secret):
            refuse("host_response_invalid")
        return data

    @staticmethod
    def _check_admission(
        path: Path,
        secret: bytes,
        binding: Document,
        expires_at: int,
        authorization: Document | None,
    ) -> None:
        raw = private.read(path, maximum=4096)
        registration = parse_document(raw).get("registration_sha256")
        if type(registration) is not str or not re.fullmatch(
            r"[0-9a-f]{64}", registration
        ):
            refuse("host_admission_invalid")
        expected = _sealed(
            secret,
            _ADMISSION,
            {
                "schema": "sensei.autofix-host-admission/1",
                **binding,
                "registration_sha256": registration,
                "expires_at": expires_at,
            },
        )
        if not hmac.compare_digest(raw, canonical(expected)) or (
            authorization is not None
            and authorization != {"state": "authorized", "admission_sha256": sha(raw)}
        ):
            refuse("host_admission_invalid")
        # Preserve the precise signed admission. A different registration or
        # a lost authorization response cannot silently replace it on recovery.
        receipt = path.with_suffix(".receipt")
        confirmed = {**binding, "admission_sha256": sha(raw)}
        if authorization is not None:
            private.record(receipt, secret, confirmed)
        elif (
            not private.exists(receipt) or private.reopen(receipt, secret) != confirmed
        ):
            refuse("host_admission_unconfirmed")

    def invoke(
        self,
        action: str,
        *,
        root: Path,
        request_path: Path | None = None,
        key: str | None = None,
        read_only: bool = False,
        output: Path | None = None,
    ) -> Document:
        """Bind the first admitted baseline. Recover all recorded phases by observation."""
        try:
            return self._invoke(action, root, request_path, key, read_only, output)
        except (OSError, RuntimeError, zipfile.BadZipFile):
            raise ReviewInputError(
                "autofix_host_unavailable", diagnostic="autofix_host_unavailable"
            ) from None

    def _invoke(
        self,
        action: str,
        root: Path,
        request_path: Path | None,
        key: str | None,
        read_only: bool,
        output: Path | None,
    ) -> Document:
        if (
            action not in ("capabilities", "baseline", "propose", "read", "verify")
            or type(read_only) is not bool
            or read_only
            and action not in ("baseline", "verify")
            or output is not None
            and action != "read"
        ):
            refuse("invalid_command")
        binding: Document = {
            "controller_id": self.controller_id,
            "operation_key": key,
            "request_sha256": None,
        }
        if action == "capabilities":
            if request_path is not None or key is not None:
                refuse("invalid_command")
            caps = self._call(root, action, self._key(root), binding, [])
            validate_public_document(caps, "autofix-capabilities")
            rows = caps["profiles"]
            if self.qualification == "synthetic":
                if (
                    len(rows) != 1
                    or caps["default_provider"] not in (None, "codex")
                    or rows[0]["provider"] != "codex"
                    or rows[0]["model"] != "synthetic-model"
                    or rows[0]["backend"] is not None
                    or rows[0]["context"] != "native-only"
                    or rows[0]["effort"] != "high"
                ):
                    refuse("host_unqualified")
            elif not rows or any(row["model"] == "synthetic-model" for row in rows):
                refuse("host_unqualified")
            elif not any(
                row["configuration_sha256"] == self.configuration_sha256 for row in rows
            ):
                refuse("host_unqualified")
            return caps
        if request_path is None or key is None:
            refuse("invalid_command")
        record = request_path.parent
        if output is not None and (
            output != record / "proposal.patch" or private.exists(output)
        ):
            refuse("host_export_invalid")
        request = _request(
            root,
            request_path,
            key,
            qualification=self.qualification,
            expected_configuration_sha256=self.configuration_sha256,
        )
        binding["request_sha256"] = digest(request)
        secret = self._key(root)
        proof = record / "host-admission.json"
        args = ["--request", str(request_path)]
        first = _first(
            record,
            "admission",
            secret,
            binding,
            observe=action != "baseline"
            or read_only
            or any(
                private.exists(record / name)
                for name in (
                    "host-admission.json",
                    "host-admission.receipt",
                    "host-propose.intent",
                    "host-verify.intent",
                )
            ),
        )
        authorization = None
        if first:
            authorization = self._call(
                root,
                "authorize",
                secret,
                binding,
                [
                    *args,
                    "--review-service",
                    str(self.service),
                    "--admission-output",
                    str(proof),
                ],
            )
        self._check_admission(
            proof, secret, binding, request["expires_at"], authorization
        )
        args += ["--admission", str(proof)]
        verified_patch = None
        if action == "baseline":
            if not first:
                args.append("--read-only")
        else:
            propose = _first(
                record,
                "propose",
                secret,
                binding,
                observe=action != "propose"
                or private.exists(record / "host-verify.intent"),
            )
            if action == "propose" and not propose:
                action = "read"
            if action == "verify" or output is not None:
                if (
                    not _first(
                        record,
                        "verify",
                        secret,
                        binding,
                        observe=read_only or output is not None,
                    )
                    and action == "verify"
                ):
                    args.append("--read-only")
            if output is not None:
                # An intent alone proves only an attempt. Read the original
                # verifier's receipt before allowing a source-bearing export.
                verified = self._call(
                    root, "verify", secret, binding, [*args, "--read-only"]
                )
                validate_verification(verified, request, now=int(time.time()))
                if (
                    verified["status"] != "verified"
                    or verified["evidence"] != "matched"
                    or verified["independently_accepted"] is not False
                    or verified["publication"] is not None
                ):
                    refuse("host_export_unverified")
                verified_patch = verified["patch_sha256"]
                args += [
                    "--review-service",
                    str(self.service),
                    "--patch-output",
                    str(output),
                ]
        data = self._call(root, action, secret, binding, args)
        if output is not None and (
            data.get("state") != "proposal_ready"
            or data.get("patch_sha256") != verified_patch
            or data.get("patch_sha256")
            != sha(private.read(output, maximum=MAX_PATCH_BYTES))
        ):
            refuse("host_export_changed")
        return data
