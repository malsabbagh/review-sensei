"""GitHub App installation-time setup bootstrap.

This module creates a reviewable setup pull request when a repository is newly
selected by a ReviewSensei GitHub App installation or needs a generated setup
migration. It is intentionally outside the provider-neutral review core and
never writes credentials, private keys, installation tokens, or raw webhook
bodies into generated files.
"""

from __future__ import annotations

import base64
import binascii
import functools
import hashlib
import json
import re
import threading
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from importlib.resources import files as package_files
from typing import Any, Protocol, runtime_checkable
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

from review_sensei.configuration import (
    LegacySetupImport,
    import_legacy_setup_configuration,
)

from .errors import (
    GitHubSetupError,
    GitHubSetupTransientError,
)
from .webhooks import REPOSITORY_SLUG_PATTERN, VerifiedDelivery

MAX_SETUP_RESPONSE_BYTES = 512 * 1024
MAX_SETUP_FILE_BYTES = 128 * 1024
DEFAULT_SETUP_BRANCH = "review-sensei/setup"
DEFAULT_SETUP_TITLE = "ReviewSensei review setup"
SETUP_COMMIT_MESSAGE = "Add ReviewSensei review setup files"
SETUP_BRANCH_PREFIX = "review-sensei/setup-v5"
SETUP_APP_LOGIN = "reviewsensei[bot]"
REQUIRED_SETUP_PERMISSIONS = frozenset({"contents", "pull_requests", "workflows"})
SETUP_VERSION = 5
SETUP_VERSION_MARKER = f"ReviewSensei setup version: {SETUP_VERSION}"
WORKFLOW_PATH = ".github/workflows/review-sensei-review.yml"
UNINSTALL_WORKFLOW_PATH = ".github/workflows/review-sensei-uninstall.yml"
# The canonical configuration surface is a root file, read by the package from
# the trusted policy commit. Setup generates it once with the setup-time
# backend choice and never rewrites it: the file belongs to the operator.
CONFIG_PATH = ".reviewsensei.yml"
# The retired setup-v5 configuration location. Nothing reads it any more (there
# is no dual-read), and the uninstall flow still removes it, so an installation
# that migrates does not leave a second, silently ignored configuration behind.
LEGACY_CONFIG_PATH = ".github/review-sensei/config.yml"
SETUP_FILE_PATHS = (WORKFLOW_PATH, UNINSTALL_WORKFLOW_PATH, CONFIG_PATH)
# Setup creates no behavioral repository variables. The configuration file is
# the canonical surface; the only two optional Actions overrides the product
# consumes are REVIEWSENSEI_PROVIDER and REVIEWSENSEI_MODEL, read once by the
# reusable workflow itself. Setup never creates, reads, or rewrites either one.
PUBLIC_WORKFLOW_SHA_PATTERN = re.compile(r"^[a-f0-9]{40}$")
PUBLIC_WORKFLOW_TAG_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
# The public tag is the only setup-v5 update channel. The Worker validates the
# tag before creating the caller, and the broker resolves the same tag when it
# authorizes a workflow run.
DEFAULT_PUBLIC_WORKFLOW_TAG = "v5"
BROKER_ACCEPTED_PUBLIC_WORKFLOW_TAGS = ("v4", "v5")
PUBLIC_REPOSITORY = "malsabbagh/review-sensei"
PUBLIC_WORKFLOW_PATH = ".github/workflows/review-sensei-run.yml"
RELEASED_RUNNER_SWITCH_V4_SHA256 = (
    "222c520f06ff3de44d57c5c4176ece68d0682e422c45df121c719438ec415f5e"
)
# Frozen bytes of artifacts that already exist in installations. Recognition
# must not be derived from the live templates: an edit to the current setup-v5
# bytes must never change what these historical artifacts look like.
MERGE_FOCUSED_V4_CALLER_SHA256 = (
    "ce69d43119e2573853545edf90e595cda93fc0f4a018ede87aa5b604f6ab7742"
)
MERGE_FOCUSED_V4_CONFIG_SHA256 = (
    "2a81144f0c22d295b8be49474979f9fa073271b3c763da302ba4f0fcf68cefb0"
)
HISTORICAL_V4_UNINSTALL_SHA256 = (
    "e349ede8fa3eca6a303a04d688679b1abc41d13c31ba0d10651c376e9c77a6ec"
)
# Retained for exact setup-v3 and SHA-pinned setup-v4 migration recognition.
DEFAULT_PUBLIC_WORKFLOW_SHA = "f" * 40
SETUP_VERSION_PATTERN = re.compile(
    r"(?m)^[ \t]*#[ \t]*ReviewSensei setup version:[ \t]*(?P<version>[0-9]+)[ \t]*$"
)
SETUP_VERSION_PREFIX = "ReviewSensei setup version:"
PUBLIC_WORKFLOW_REFERENCE_PATTERN = re.compile(
    r"malsabbagh/review-sensei/\.github/workflows/review-sensei-run\.yml@"
    r"(?P<sha>[a-f0-9]{40})"
)
PUBLIC_WORKFLOW_TAG_REFERENCE_PATTERN = re.compile(
    r"malsabbagh/review-sensei/\.github/workflows/review-sensei-run\.yml@"
    r"(?P<tag>[A-Za-z0-9][A-Za-z0-9._-]{0,127})"
)
LEGACY_V3_SOURCE_INPUTS = (
    "      source_kind:\n"
    "        description: Source kind for manual dispatch (issue or inline)\n"
    "        required: false\n"
    "      source_comment_id:\n"
    "        description: Source comment ID for manual reply\n"
    "        required: false\n"
    "      source_updated_at:\n"
    "        description: Timestamp of source comment\n"
    "        required: false\n"
    "      root_comment_id:\n"
    "        description: Root comment ID for manual reply thread\n"
    "        required: false\n"
)
LEGACY_V3_UNINSTALL_BODY = (
    "Remove the ReviewSensei workflow, cleanup workflow, and generated "
    "configuration. ReviewSensei learnings and repository secrets are left "
    "untouched."
)


def _setup_marker_version(content: str) -> int | None:
    match = SETUP_VERSION_PATTERN.search(content)
    if match is None:
        return None
    try:
        return int(match.group("version"))
    except ValueError:
        return None


# Both channels previously wrote these exact root configs on fresh installs.
PREVIOUS_FULL_CONFIG_SHA256 = (
    "51475979c1354e5f6c5b0c4aad6350345d63d12023ed2f8b364ed6b4ee689bc6"
)
PREVIOUS_FULL_CONFIG_SHA256S = frozenset(
    {
        PREVIOUS_FULL_CONFIG_SHA256,
        # Starter v5 root config before adding review_deadline_seconds: 600.
        "186640f3a23648e779dee8c14ba65c3df384f4f432d99bc7885bd4fd56fe7366",
        # Starter v6 root config before adding review_deadline_seconds: 600.
        "5b17db2a011851a2903f43247713b871d151fcc135054b8adad3361fdaf4fac9",
    }
)

LEGACY_SHA256 = {
    WORKFLOW_PATH: frozenset(
        {
            # Released setup-v2 Python output.
            "415ae46804c95dc388c4daa8f31db195a4dfba97ab6de03e1837c7f34d4db3d6",
            # Released setup-v2 Worker output.
            "f32527ebe4476eeadc7fc607d2529190a42a4c39820c9c35e3ae3497c1dc15b2",
            # Pre-marker Worker and Python outputs released in 8afa49f.
            "f273b9c220a4e1e8336b776f919f7a83b78d9cc6473ad8920f9a7cd1fe250078",
            "bb43f1cf081a46e03fa83baa4906759e202a9b8915c9f38db2cb0cd7ddd79be8",
            # Released intermediate pre-marker Worker output.
            "4888b04a0e577cb95ceaaabb0b612b55c8cd0aa30aba86fdbfac716d772d57ea",
        }
    ),
    UNINSTALL_WORKFLOW_PATH: frozenset(
        {
            "6d330e41a8df5fe7e1a54875091ffc353bbacf6fde727dc28d7bbdc76aedeca0",
            "350dcf9960e1c325a2ce1e6189ffeb5d993dfc053511791991c67044a0a3edf3",
            "e4f56f488214db287b05ee45adb3c84db98060d9b73412a459b7f78f087321a5",
        }
    ),
    # The retired v5 configuration location. Its released bytes stay recognized
    # so a stale artifact at that path is never mistaken for operator content.
    LEGACY_CONFIG_PATH: frozenset(
        {
            "a1ebe48445cab35ffde125b7a8a66253d7a007cbed11dc03118c0b9b14d9a58b",
            "d20c350134df752db4d03a67676c5ee244b1f7421650c620e36fa8ecb22e24af",
            "904d1ef6d8afbdb7a5dc1e9d04f6a0bff87d8a04eb8c1a561a17ed2d877e4987",
        }
    ),
}


def _looks_like_legacy_setup(path: str, content: str) -> bool:
    """Recognize previously generated files by their exact digest and path."""

    expected = LEGACY_SHA256.get(path)
    if expected is None:
        return False
    return hashlib.sha256(content.encode("utf-8")).hexdigest() in expected


def _looks_like_current_setup(
    path: str,
    content: str,
    *,
    public_workflow_tag: str = DEFAULT_PUBLIC_WORKFLOW_TAG,
) -> bool:
    """Recognize the current v5 setup and its equivalent earlier root config."""

    expected = {
        WORKFLOW_PATH: _tagged_workflow(public_workflow_tag),
        UNINSTALL_WORKFLOW_PATH: _current_uninstall_workflow(),
        CONFIG_PATH: _current_config_file(),
    }
    return expected.get(path) == content or (
        path == CONFIG_PATH
        and hashlib.sha256(content.encode("utf-8")).hexdigest()
        in PREVIOUS_FULL_CONFIG_SHA256S
    )


def _historical_v3_workflow(
    public_workflow_sha: str = DEFAULT_PUBLIC_WORKFLOW_SHA,
) -> str:
    """Return the previously released setup-v3 workflow template.

    The first setup-v3 release already carried the source metadata expressions,
    but did not declare their manual-dispatch inputs. It also used the original
    trusted-local job name and head-ref fallback. Keep this exact compatibility
    shape so real installations can be recognized as managed stale content.
    """

    return (
        _immutable_workflow(public_workflow_sha)
        .replace(LEGACY_V3_SOURCE_INPUTS, "")
        .replace("  trusted-local-manual:\n", "  manual-or-trusted-local:\n")
        .replace(
            "      head_ref: ${{ inputs.head_ref || '' }}\n",
            "      head_ref: ${{ inputs.head_ref || github.event.pull_request.head.ref || '' }}\n",
        )
    )


def _historical_v3_uninstall_workflow() -> str:
    """Return the previously released setup-v3 uninstall workflow template."""

    return _uninstall_workflow().replace(
        '              "--body", "Remove generated ReviewSensei setup files; '
        'learnings and secrets remain untouched.",\n',
        f'              "--body", "{LEGACY_V3_UNINSTALL_BODY}",\n',
    )


def _looks_like_managed_v3_setup(path: str, content: str) -> bool:
    """Recognize a released v3 artifact generated for any valid public SHA."""

    if path == WORKFLOW_PATH:
        matches = [
            match.group("sha")
            for match in PUBLIC_WORKFLOW_REFERENCE_PATTERN.finditer(content)
        ]
        if len(matches) != 2 or len(set(matches)) != 1:
            return False
        public_workflow_sha = matches[0]
        return content in {
            _immutable_workflow(public_workflow_sha),
            _historical_v3_workflow(public_workflow_sha),
        }
    if path == UNINSTALL_WORKFLOW_PATH:
        return content in {_uninstall_workflow(), _historical_v3_uninstall_workflow()}
    if path == LEGACY_CONFIG_PATH:
        return content == _config_file()
    return False


def _looks_like_managed_v4_setup(path: str, content: str) -> bool:
    """Recognize setup-v4 artifacts from either pinning contract.

    The workflow accepts the pre-cutover and released caller variants. The
    uninstall has a single shipped shape (the historical bytes), while the
    config has two (pre-cutover and historical).
    """

    if path == WORKFLOW_PATH:
        sha_matches = [
            match.group("sha")
            for match in PUBLIC_WORKFLOW_REFERENCE_PATTERN.finditer(content)
        ]
        if len(sha_matches) == 2 and len(set(sha_matches)) == 1:
            try:
                if content == _pinned_v4_workflow(sha_matches[0]):
                    return True
            except GitHubSetupError:
                return False
        tag_matches = [
            match.group("tag")
            for match in PUBLIC_WORKFLOW_TAG_REFERENCE_PATTERN.finditer(content)
        ]
        if len(tag_matches) not in {1, 2} or len(set(tag_matches)) != 1:
            return False
        try:
            return content in {
                _merge_focused_v4_workflow(tag_matches[0]),
                _released_runner_switch_v4_workflow(tag_matches[0]),
                _provider_parity_workflow(tag_matches[0]),
                _provider_parity_workflow_before_draft_skip(tag_matches[0]),
                _historical_tagged_v4_workflow(tag_matches[0]),
                _previous_provider_parity_workflow(tag_matches[0]),
                _historical_provider_parity_workflow(tag_matches[0]),
            }
        except GitHubSetupError:
            return False
    if path == UNINSTALL_WORKFLOW_PATH:
        return content == _historical_v4_uninstall_workflow()
    if path == LEGACY_CONFIG_PATH:
        return content in {
            _v4_with_review_mode_config_file(),
            _historical_v4_config_file(),
        }
    return False


def _looks_like_managed_v5_setup(path: str, content: str) -> bool:
    """Recognize a released setup-v5 artifact that is not the current bytes.

    Only the caller and the uninstall workflow have released setups to
    recognize. The caller may follow any valid tag and is accepted in known
    released shapes: the invocation-only caller and the historical caller that
    carried the workflow policy. The uninstall has the single released shape.
    The configuration file recognizes the released backend-only document so a
    repository that installed that exact file can receive the full default
    list. Any other content at that path is operator-owned and is not migrated.
    """

    if path == WORKFLOW_PATH:
        tag_matches = [
            match.group("tag")
            for match in PUBLIC_WORKFLOW_TAG_REFERENCE_PATTERN.finditer(content)
        ]
        if len(tag_matches) != 1 or len(set(tag_matches)) != 1:
            return False
        try:
            return content in {
                _tagged_workflow(tag_matches[0]),
                _historical_v5_workflow(tag_matches[0]),
                _sensei_only_v5_workflow(tag_matches[0]),
                _keyword_rescan_v5_workflow(tag_matches[0]),
                _retag_frozen_caller(
                    _pre_override_reason_v5_caller_bytes(), tag_matches[0]
                ),
                _retag_frozen_caller(_pre_batch_100_v5_caller_bytes(), tag_matches[0]),
                _pre_recovery_v5_workflow(tag_matches[0]),
                _historical_prepared_recovery_v5_workflow(tag_matches[0]),
                _prepared_recovery_workflow(tag_matches[0]),
            }
        except GitHubSetupError:
            return False
    if path == UNINSTALL_WORKFLOW_PATH:
        return content == _historical_v5_uninstall_workflow()
    if path == CONFIG_PATH:
        return content == _released_minimal_v5_config_file()
    return False


def _is_managed_legacy_configuration(content: str) -> bool:
    """Recognize released generated bytes at the retired configuration path.

    A file that is exactly what an earlier setup wrote carries no operator
    intent beyond the packaged defaults, so it is replaced rather than
    imported. Anything else there is operator content and is imported once.
    """

    return (
        _looks_like_legacy_setup(LEGACY_CONFIG_PATH, content)
        or _looks_like_managed_v3_setup(LEGACY_CONFIG_PATH, content)
        or _looks_like_managed_v4_setup(LEGACY_CONFIG_PATH, content)
    )


def _classify_setup_files(
    files: dict[str, str | None],
    *,
    public_workflow_tag: str = DEFAULT_PUBLIC_WORKFLOW_TAG,
) -> str:
    """Return absent, migration, current, or unknown for known setup paths.

    A setup is migrated only when every present file is either current, a
    managed stale-v4/v3 workflow, an older ReviewSensei-generated file, or a
    missing companion file. Any foreign content or future version causes a
    no-write result instead.
    """

    present = {path: content for path, content in files.items() if content is not None}
    if not present:
        return "absent"

    has_managed = False
    has_current = False
    for path, content in present.items():
        if content is None:
            continue
        marker = _setup_marker_version(content)
        if SETUP_VERSION_PREFIX in content and marker is None:
            return "unknown"
        if marker is not None:
            if marker > SETUP_VERSION:
                return "unknown"
            if marker == SETUP_VERSION:
                if _looks_like_current_setup(
                    path,
                    content,
                    public_workflow_tag=public_workflow_tag,
                ):
                    has_current = True
                elif _looks_like_managed_v5_setup(path, content):
                    has_managed = True
                elif _looks_like_managed_v4_setup(path, content):
                    has_managed = True
                else:
                    return "unknown"
                continue
            if marker == 4:
                if not _looks_like_managed_v4_setup(path, content):
                    return "unknown"
                has_managed = True
                continue
            if marker == 3:
                if not _looks_like_managed_v3_setup(path, content):
                    return "unknown"
                has_managed = True
                continue
            if not _looks_like_legacy_setup(path, content):
                return "unknown"
            has_managed = True
            continue
        if _looks_like_legacy_setup(path, content):
            has_managed = True
            continue
        return "unknown"

    if len(present) == len(SETUP_FILE_PATHS) and has_current and not has_managed:
        return "current"
    if has_managed or has_current:
        return "migration"
    return "unknown"


@dataclass(frozen=True)
class SetupFile:
    """One generated repository file for the setup plan."""

    path: str
    content: str

    def __post_init__(self) -> None:
        if not self.path or not self.path.strip():
            raise GitHubSetupError("Setup file path must be non-empty")
        if self.path.startswith("/") or ".." in self.path.split("/"):
            raise GitHubSetupError("Setup file path must be repository-relative")


@dataclass(frozen=True)
class SetupPlan:
    """Generated setup branch contents for one repository."""

    repository: str
    branch_name: str
    base_branch: str | None
    title: str
    body: str
    files: tuple[SetupFile, ...]


def _validate_public_workflow_sha(value: str) -> str:
    if (
        not isinstance(value, str)
        or PUBLIC_WORKFLOW_SHA_PATTERN.fullmatch(value) is None
    ):
        raise GitHubSetupError(
            "PUBLIC_WORKFLOW_SHA must be exactly 40 lowercase hexadecimal characters"
        )
    return value


def _broker_accepted_public_workflow_tags(configured_tag: str) -> tuple[str, ...]:
    """Return the configured channel plus in-flight migration tags."""

    configured = _validate_public_workflow_tag(configured_tag)
    accepted = dict.fromkeys(
        (configured, *BROKER_ACCEPTED_PUBLIC_WORKFLOW_TAGS),
        None,
    )
    for tag in BROKER_ACCEPTED_PUBLIC_WORKFLOW_TAGS:
        _validate_public_workflow_tag(tag)
    return tuple(accepted)


def _public_workflow_tag_from_job_ref(job_workflow_ref: str) -> str | None:
    prefix = f"{PUBLIC_REPOSITORY}/{PUBLIC_WORKFLOW_PATH}@refs/tags/"
    if not job_workflow_ref.startswith(prefix) or len(job_workflow_ref) <= len(prefix):
        return None
    try:
        return _validate_public_workflow_tag(job_workflow_ref[len(prefix) :])
    except GitHubSetupError:
        return None


def _validate_public_workflow_tag(value: str) -> str:
    if (
        not isinstance(value, str)
        or PUBLIC_WORKFLOW_TAG_PATTERN.fullmatch(value) is None
        or ".." in value
        or value.endswith(".")
        or value.endswith(".lock")
    ):
        raise GitHubSetupError(
            "PUBLIC_WORKFLOW_TAG must be a valid single-segment git tag"
        )
    return value


def _legacy_setup_branch(base_sha: str, public_workflow_sha: str) -> str:
    if (
        not isinstance(base_sha, str)
        or PUBLIC_WORKFLOW_SHA_PATTERN.fullmatch(base_sha) is None
    ):
        raise GitHubSetupError("Setup branch inputs were invalid")
    public_sha = _validate_public_workflow_sha(public_workflow_sha)
    return f"review-sensei/setup-v3-{base_sha[:12]}-{public_sha[:12]}"


def _setup_branch(
    base_sha: str,
    public_workflow_tag: str,
) -> str:
    if (
        not isinstance(base_sha, str)
        or PUBLIC_WORKFLOW_SHA_PATTERN.fullmatch(base_sha) is None
    ):
        raise GitHubSetupError("Setup branch inputs were invalid")
    tag = _validate_public_workflow_tag(public_workflow_tag)
    return f"{SETUP_BRANCH_PREFIX}-{base_sha[:12]}-{tag}"


def _immutable_workflow(public_workflow_sha: str = DEFAULT_PUBLIC_WORKFLOW_SHA) -> str:
    """Return the thin setup-v3 caller for the immutable public workflow."""

    sha = _validate_public_workflow_sha(public_workflow_sha)
    reusable = "malsabbagh/review-sensei/.github/workflows/review-sensei-run.yml@" + sha
    return f"""\
# ReviewSensei setup version: 3
name: ReviewSensei review

on:
  pull_request:
    types: [opened, reopened, synchronize, ready_for_review]
  workflow_dispatch:
    inputs:
      operation:
        description: Review the selected pull request
        required: true
        default: review
        type: choice
        options: [review]
      base_ref:
        description: Repository default branch (must match the repository setting)
        required: true
      head_ref:
        description: Head branch or ref to review
        required: true
      head_repository:
        description: Optional owner/repo slug for fork review
        required: false
      pull_request_number:
        description: Pull request number to review for manual dispatch
        required: true
      head_sha:
        description: Exact pull request head commit SHA
        required: true
      base_sha:
        description: Exact reviewed base commit SHA
        required: false
      review_sensei_version:
        description: Exact ReviewSensei package version (X.Y.Z or vX.Y.Z)
        required: true
      source_kind:
        description: Source kind for manual dispatch (issue or inline)
        required: false
      source_comment_id:
        description: Source comment ID for manual reply
        required: false
      source_updated_at:
        description: Timestamp of source comment
        required: false
      root_comment_id:
        description: Root comment ID for manual reply thread
        required: false
  issue_comment:
    types: [created]
  pull_request_review_comment:
    types: [created]

permissions:
  contents: read
  pull-requests: read
  issues: read
  id-token: write

jobs:
  automatic-cloud-review:
    if: >-
      github.event_name == 'pull_request' &&
      vars.REVIEWSENSEI_AUTO_REVIEW == 'true' &&
      vars.REVIEWSENSEI_GITHUB_WRITES == 'true' &&
      vars.REVIEWSENSEI_PROVIDER_MODE == 'cloud' &&
      github.event.pull_request.head.repo.full_name == github.repository
    uses: {reusable}
    with:
      mode: automatic
      operation: review
      repository: ${{{{ github.repository }}}}
      repository_id: ${{{{ github.repository_id }}}}
      pull_request_number: ${{{{ github.event.pull_request.number }}}}
      base_ref: ${{{{ github.event.pull_request.base.ref }}}}
      base_sha: ${{{{ github.event.pull_request.base.sha }}}}
      head_ref: ${{{{ github.event.pull_request.head.ref }}}}
      head_repository: ${{{{ github.event.pull_request.head.repo.full_name }}}}
      head_sha: ${{{{ github.event.pull_request.head.sha }}}}
      review_sensei_version: ${{{{ vars.REVIEWSENSEI_VERSION }}}}
      review_mode: ${{{{ vars.REVIEWSENSEI_REVIEW_MODE || 'merge-focused' }}}}
      enable_review: ${{{{ vars.REVIEWSENSEI_AUTO_REVIEW }}}}
      enable_auto_approve: ${{{{ vars.REVIEWSENSEI_AUTO_APPROVE || 'true' }}}}
      enable_github_writes: ${{{{ vars.REVIEWSENSEI_GITHUB_WRITES }}}}
      enable_learning_prs: ${{{{ vars.REVIEWSENSEI_LEARNING_PRS }}}}
      enable_mention_replies: ${{{{ vars.REVIEWSENSEI_MENTION_REPLIES }}}}
      upload_artifacts: ${{{{ vars.REVIEWSENSEI_UPLOAD_ARTIFACTS }}}}
    secrets:
      OLLAMA_API_KEY: ${{{{ secrets.OLLAMA_API_KEY }}}}

  trusted-local-manual:
    if: >-
      (github.event_name == 'workflow_dispatch' ||
      (github.event_name == 'issue_comment' &&
      github.event.action == 'created' &&
      github.event.issue.pull_request &&
      contains(github.event.comment.body, '@sensei') &&
      (github.event.comment.author_association == 'OWNER' ||
      github.event.comment.author_association == 'MEMBER' ||
      github.event.comment.author_association == 'COLLABORATOR') &&
      github.event.comment.user.type != 'Bot') ||
      (github.event_name == 'pull_request_review_comment' &&
      github.event.action == 'created' &&
      contains(github.event.comment.body, '@sensei') &&
      (github.event.comment.author_association == 'OWNER' ||
      github.event.comment.author_association == 'MEMBER' ||
      github.event.comment.author_association == 'COLLABORATOR') &&
      github.event.comment.user.type != 'Bot')) &&
      vars.REVIEWSENSEI_PROVIDER_MODE != 'cloud'
    uses: {reusable}
    with:
      mode: manual
      review_mode: ${{{{ vars.REVIEWSENSEI_REVIEW_MODE || 'merge-focused' }}}}
      operation: ${{{{ inputs.operation || (github.event_name == 'workflow_dispatch' && 'review') || 'reply' }}}}
      repository: ${{{{ github.repository }}}}
      repository_id: ${{{{ github.repository_id }}}}
      pull_request_number: ${{{{ inputs.pull_request_number || github.event.issue.number || github.event.pull_request.number }}}}
      base_ref: ${{{{ inputs.base_ref || github.event.pull_request.base.ref || github.event.repository.default_branch }}}}
      base_sha: ${{{{ inputs.base_sha || github.event.pull_request.base.sha }}}}
      head_ref: ${{{{ inputs.head_ref || '' }}}}
      head_repository: ${{{{ inputs.head_repository || github.event.pull_request.head.repo.full_name || github.repository }}}}
      head_sha: ${{{{ inputs.head_sha || github.event.pull_request.head.sha }}}}
      source_kind: ${{{{ inputs.source_kind || (github.event_name == 'pull_request_review_comment' && 'inline') || 'issue' }}}}
      source_comment_id: ${{{{ inputs.source_comment_id || github.event.comment.id }}}}
      source_updated_at: ${{{{ inputs.source_updated_at || github.event.comment.updated_at }}}}
      root_comment_id: ${{{{ inputs.root_comment_id || github.event.comment.in_reply_to_id || github.event.comment.id }}}}
      review_sensei_version: ${{{{ inputs.review_sensei_version || vars.REVIEWSENSEI_VERSION }}}}
      enable_review: ${{{{ (inputs.operation || (github.event_name == 'workflow_dispatch' && 'review') || 'reply') == 'review' && vars.REVIEWSENSEI_AUTO_REVIEW || 'false' }}}}
      enable_auto_approve: ${{{{ vars.REVIEWSENSEI_AUTO_APPROVE || 'true' }}}}
      enable_github_writes: ${{{{ vars.REVIEWSENSEI_GITHUB_WRITES }}}}
      enable_learning_prs: ${{{{ vars.REVIEWSENSEI_LEARNING_PRS }}}}
      enable_mention_replies: ${{{{ vars.REVIEWSENSEI_MENTION_REPLIES }}}}
      upload_artifacts: ${{{{ vars.REVIEWSENSEI_UPLOAD_ARTIFACTS }}}}
    secrets:
      OLLAMA_API_KEY: ${{{{ secrets.OLLAMA_API_KEY }}}}
"""


def _pinned_v4_workflow(
    public_workflow_sha: str = DEFAULT_PUBLIC_WORKFLOW_SHA,
) -> str:
    """Return setup-v4 with the install-time resolved SHA pin."""

    return _immutable_workflow(public_workflow_sha).replace(
        "# ReviewSensei setup version: 3", "# ReviewSensei setup version: 4", 1
    )


def _historical_tagged_v4_workflow(
    public_workflow_tag: str = DEFAULT_PUBLIC_WORKFLOW_TAG,
) -> str:
    """Return the released local/manual and cloud/automatic setup-v4 caller."""

    tag = _validate_public_workflow_tag(public_workflow_tag)
    return (
        _immutable_workflow()
        .replace(
            "malsabbagh/review-sensei/.github/workflows/review-sensei-run.yml@"
            + DEFAULT_PUBLIC_WORKFLOW_SHA,
            "malsabbagh/review-sensei/.github/workflows/review-sensei-run.yml@" + tag,
        )
        .replace(
            "# ReviewSensei setup version: 3", "# ReviewSensei setup version: 4", 1
        )
    )


def _provider_parity_workflow(public_workflow_tag: str) -> str:
    """Return the pre-resolve-trigger setup-v4 caller for managed migration.

    Current tag-following installs come from ``_tagged_workflow`` /
    ``_resolve_trigger_workflow``. This template is stale managed content only.
    """

    tag = _validate_public_workflow_tag(public_workflow_tag)
    return """\
# ReviewSensei setup version: 4
name: ReviewSensei review

# The installer and this example follow the operator-managed v5 git tag. Moving
# that tag is the public setup-v4 release action. The reusable workflow installs
# the requested package from PyPI first and falls back to its executing commit
# only when the package version is not yet published.
on:
  pull_request:
    types: [opened, reopened, synchronize, ready_for_review]
  workflow_dispatch:
    inputs:
      operation:
        description: Review the selected pull request
        required: true
        default: review
        type: choice
        options: [review]
      base_ref:
        description: Repository default branch (must match the repository setting)
        required: true
      head_ref:
        description: Head branch or ref to review
        required: true
      head_repository:
        description: Optional owner/repo slug for fork review
        required: false
      pull_request_number:
        description: Pull request number to review
        required: true
      head_sha:
        description: Exact pull request head commit SHA
        required: true
      base_sha:
        description: Exact reviewed base commit SHA
        required: false
      review_sensei_version:
        description: Exact ReviewSensei package version (X.Y.Z or vX.Y.Z)
        required: true
      pull_request_title:
        description: Authoritative pull request title for review context
        required: false
      stages_dir:
        description: Trusted-base stage JSON directory (optional)
        required: false
      categories_dir:
        description: Trusted-base category JSON directory (optional)
        required: false
      source_kind:
        description: Source kind for manual dispatch (issue or inline)
        required: false
      source_comment_id:
        description: Source comment ID for manual reply
        required: false
      source_updated_at:
        description: Timestamp of source comment
        required: false
      root_comment_id:
        description: Root comment ID for manual reply thread
        required: false
  issue_comment:
    types: [created]
  pull_request_review_comment:
    types: [created]

permissions:
  contents: read
  pull-requests: write
  issues: write
  id-token: write

jobs:
  review-or-reply:
    if: >-
      (github.event_name == 'pull_request' &&
      vars.REVIEWSENSEI_AUTO_REVIEW == 'true' &&
      github.event.pull_request.draft != true &&
      github.event.pull_request.head.repo.full_name == github.repository) ||
      github.event_name == 'workflow_dispatch' ||
      ((github.event_name == 'issue_comment' &&
      github.event.action == 'created' &&
      github.event.issue.pull_request &&
      contains(github.event.comment.body, '@sensei') &&
      (github.event.comment.author_association == 'OWNER' ||
      github.event.comment.author_association == 'MEMBER' ||
      github.event.comment.author_association == 'COLLABORATOR') &&
      github.event.comment.user.type != 'Bot') ||
      (github.event_name == 'pull_request_review_comment' &&
      github.event.action == 'created' &&
      contains(github.event.comment.body, '@sensei') &&
      (github.event.comment.author_association == 'OWNER' ||
      github.event.comment.author_association == 'MEMBER' ||
      github.event.comment.author_association == 'COLLABORATOR') &&
      github.event.comment.user.type != 'Bot')) &&
      vars.REVIEWSENSEI_GITHUB_WRITES == 'true' &&
      vars.REVIEWSENSEI_MENTION_REPLIES == 'true'
    uses: malsabbagh/review-sensei/.github/workflows/review-sensei-run.yml@__PUBLIC_WORKFLOW_TAG__
    with:
      mode: ${{ github.event_name == 'pull_request' && 'automatic' || 'manual' }}
      review_mode: ${{ vars.REVIEWSENSEI_REVIEW_MODE || 'merge-focused' }}
      provider_mode: ${{ vars.REVIEWSENSEI_PROVIDER_MODE || 'local' }}
      model: ${{ vars.REVIEWSENSEI_MODEL || '' }}
      operation: ${{ github.event_name == 'pull_request' && 'review' || inputs.operation || (github.event_name == 'workflow_dispatch' && 'review') || (github.event_name == 'issue_comment' && (contains(github.event.comment.body, 're-scan') || contains(github.event.comment.body, 're scan') || contains(github.event.comment.body, 'rescan')) && 'review') || 'reply' }}
      repository: ${{ github.repository }}
      repository_id: ${{ github.repository_id }}
      pull_request_number: ${{ github.event_name == 'workflow_dispatch' && inputs.pull_request_number || github.event_name == 'issue_comment' && github.event.issue.number || github.event.pull_request.number }}
      base_ref: ${{ inputs.base_ref || github.event.pull_request.base.ref || github.event.repository.default_branch }}
      base_sha: ${{ inputs.base_sha || github.event.pull_request.base.sha }}
      head_ref: ${{ inputs.head_ref || github.event.pull_request.head.ref || '' }}
      head_repository: ${{ inputs.head_repository || github.event.pull_request.head.repo.full_name || github.repository }}
      head_sha: ${{ inputs.head_sha || github.event.pull_request.head.sha }}
      source_kind: ${{ inputs.source_kind || (github.event_name == 'pull_request_review_comment' && 'inline') || 'issue' }}
      source_comment_id: ${{ inputs.source_comment_id || github.event.comment.id }}
      source_updated_at: ${{ inputs.source_updated_at || github.event.comment.updated_at }}
      root_comment_id: ${{ inputs.root_comment_id || github.event.comment.in_reply_to_id || github.event.comment.id }}
      review_sensei_version: ${{ inputs.review_sensei_version || vars.REVIEWSENSEI_VERSION }}
      pull_request_title: ${{ inputs.pull_request_title || github.event.pull_request.title }}
      stages_dir: ${{ inputs.stages_dir || vars.REVIEWSENSEI_STAGES_DIR || '' }}
      categories_dir: ${{ inputs.categories_dir || vars.REVIEWSENSEI_CATEGORIES_DIR || '' }}
      enable_review: ${{ github.event_name == 'workflow_dispatch' && 'true' || (github.event_name == 'issue_comment' && (contains(github.event.comment.body, 're-scan') || contains(github.event.comment.body, 're scan') || contains(github.event.comment.body, 'rescan')) && 'true') || vars.REVIEWSENSEI_AUTO_REVIEW || 'false' }}
      enable_auto_approve: ${{ vars.REVIEWSENSEI_AUTO_APPROVE || 'true' }}
      enable_learning_proposals: ${{ vars.REVIEWSENSEI_LEARNING_PROPOSALS || 'false' }}
      enable_github_writes: ${{ vars.REVIEWSENSEI_GITHUB_WRITES }}
      enable_learning_prs: ${{ vars.REVIEWSENSEI_LEARNING_PRS }}
      enable_mention_replies: ${{ vars.REVIEWSENSEI_MENTION_REPLIES }}
      upload_artifacts: ${{ vars.REVIEWSENSEI_UPLOAD_ARTIFACTS }}
    secrets:
      OLLAMA_API_KEY: ${{ secrets.OLLAMA_API_KEY }}
      OPENROUTER_API_KEY: ${{ secrets.OPENROUTER_API_KEY }}
""".replace("__PUBLIC_WORKFLOW_TAG__", tag)


_PROVIDER_PARITY_DRAFT_SKIP = "      github.event.pull_request.draft != true &&\n"


@functools.lru_cache(maxsize=1)
def _released_runner_switch_v4_caller_bytes() -> str:
    """Return the byte-exact released setup-v4 caller before runner-switch removal."""

    from importlib.resources import files

    content = (
        files("review_sensei_github.fixtures")
        .joinpath("released-v4-resolve-trigger-runner-switch.yml")
        .read_text(encoding="utf-8")
    )
    digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
    if digest != RELEASED_RUNNER_SWITCH_V4_SHA256:
        raise GitHubSetupError(
            "released runner-switch v4 caller fixture digest mismatch"
        )
    return content


@functools.lru_cache(maxsize=1)
def _sensei_only_v5_caller_bytes() -> str:
    """Read the frozen invocation-only caller installed before the alias."""
    from importlib.resources import files

    content = (
        files("review_sensei_github.fixtures")
        .joinpath("sensei-only-v5-caller.yml")
        .read_text(encoding="utf-8")
    )
    if (
        hashlib.sha256(content.encode("utf-8")).hexdigest()
        != "7a8351b7ef5537cc4c9549ae6752a0d7c9e320fee87832966596995c6a0d44e3"
    ):
        raise GitHubSetupError("sensei-only v5 caller fixture digest mismatch")
    return content


@functools.lru_cache(maxsize=1)
def _keyword_rescan_v5_caller_bytes() -> str:
    """Read the released v5 caller before standalone rescan parsing."""
    from importlib.resources import files

    content = (
        files("review_sensei_github.fixtures")
        .joinpath("released-v5-keyword-rescan-caller.yml")
        .read_text(encoding="utf-8")
    )
    if (
        hashlib.sha256(content.encode("utf-8")).hexdigest()
        != "cea8cc8e3905d30c973a76ec42afb1e999032f63c678e8f78e208ac110e7bbaf"
    ):
        raise GitHubSetupError("keyword-rescan v5 caller fixture digest mismatch")
    return content


def _keyword_rescan_v5_workflow(public_workflow_tag: str) -> str:
    return _retag_frozen_caller(_keyword_rescan_v5_caller_bytes(), public_workflow_tag)


@functools.lru_cache(maxsize=1)
def _pre_override_reason_v5_caller_bytes() -> str:
    """Keep the managed v5 caller installed before override accepted --reason."""
    raw = (
        package_files("review_sensei_github")
        .joinpath("fixtures", "released-v5-pre-override-reason-caller.yml")
        .read_bytes()
    )
    if (
        hashlib.sha256(raw).hexdigest()
        != "1e2384242e4e43ee78d4eab5261808648ee476a5666e0c28a5bef2c20e24bac3"
    ):
        raise GitHubSetupError("pre-override-reason v5 caller fixture digest mismatch")
    return raw.decode("utf-8")


@functools.lru_cache(maxsize=1)
def _pre_batch_100_v5_caller_bytes() -> str:
    """Keep the managed v5 caller installed before batch override raised to 100."""
    raw = (
        package_files("review_sensei_github")
        .joinpath("fixtures", "released-v5-pre-batch-100-caller.yml")
        .read_bytes()
    )
    if (
        hashlib.sha256(raw).hexdigest()
        != "8e8207cc69f65fa65436c2d5e9a413488c1f0d4deb5194cc6373a63050e33321"
    ):
        raise GitHubSetupError("pre-batch-100 v5 caller fixture digest mismatch")
    return raw.decode("utf-8")


@functools.lru_cache(maxsize=1)
def _pre_recovery_v5_caller_bytes() -> str:
    """Read exact released bytes before the optional publication recovery input."""
    from importlib.resources import files

    content = (
        files("review_sensei_github.fixtures")
        .joinpath("released-v5-pre-recovery-caller.yml")
        .read_text(encoding="utf-8")
    )
    if (
        hashlib.sha256(content.encode("utf-8")).hexdigest()
        != "a1728c81138d371c66b2d2693c3f09972f2e305aa23d16aa7d09e53ca82d9b8f"
    ):
        raise GitHubSetupError("pre-recovery v5 caller fixture digest mismatch")
    return content


def _pre_recovery_v5_workflow(public_workflow_tag: str) -> str:
    return _retag_frozen_caller(_pre_recovery_v5_caller_bytes(), public_workflow_tag)


def _sensei_only_v5_workflow(public_workflow_tag: str) -> str:
    return _retag_frozen_caller(_sensei_only_v5_caller_bytes(), public_workflow_tag)


def _historical_v5_workflow(public_workflow_tag: str) -> str:
    """Return the released setup-v5 caller bytes.

    These are the bytes every existing installation carries, so they are frozen
    here rather than derived from the live template: recognition of an installed
    setup must not change when the current template changes. The tag is the only
    variable part, and only a stale valid tag may appear in the recognized set.
    """

    tag = _validate_public_workflow_tag(public_workflow_tag)
    return r"""# ReviewSensei setup version: 5
name: ReviewSensei review
run-name: "ReviewSensei ${{ github.event.pull_request && format('PR #{0}', github.event.pull_request.number) || 'manual' }}"

# The installer and this example follow the operator-managed v5 git tag. Moving
# that tag is the public setup-v5 release action. The reusable workflow installs
# the requested package from PyPI first and falls back to its executing commit
# only when the package version is not yet published.
#
# REVIEWSENSEI_GITHUB_WRITES also exposes the maintainer command surface:
# @sensei review status|pause|continue|reenroll, @sensei verify, and
# @sensei dismiss|defer|accept-risk run whenever github writes are enabled,
# regardless of REVIEWSENSEI_MENTION_REPLIES. That variable now only controls
# conversational @sensei replies. Commands are read from the pull-request
# conversation (issue comments); an inline review comment on a diff line
# always resolves as a conversational reply and still requires
# REVIEWSENSEI_MENTION_REPLIES=true.
on:
  pull_request:
    types: [opened, reopened, synchronize, ready_for_review]
  workflow_dispatch:
    inputs:
      operation:
        description: Review the selected pull request
        required: true
        default: review
        type: choice
        options: [review]
      base_ref:
        description: Repository default branch (must match the repository setting)
        required: true
      head_ref:
        description: Head branch or ref to review
        required: true
      head_repository:
        description: Optional owner/repo slug for fork review
        required: false
      pull_request_number:
        description: Pull request number to review
        required: true
      head_sha:
        description: Exact pull request head commit SHA
        required: true
      base_sha:
        description: Exact reviewed base commit SHA
        required: false
      review_sensei_version:
        description: Exact ReviewSensei package version (X.Y.Z or vX.Y.Z)
        required: true
      pull_request_title:
        description: Authoritative pull request title for review context
        required: false
      stages_dir:
        description: Trusted-base stage JSON directory (optional)
        required: false
      categories_dir:
        description: Trusted-base category JSON directory (optional)
        required: false
      source_kind:
        description: Source kind for manual dispatch (issue or inline)
        required: false
      source_comment_id:
        description: Source comment ID for manual reply
        required: false
      source_updated_at:
        description: Timestamp of source comment
        required: false
      root_comment_id:
        description: Root comment ID for manual reply thread
        required: false
  issue_comment:
    types: [created]
  pull_request_review_comment:
    types: [created]

permissions:
  contents: read
  pull-requests: write
  issues: write
  id-token: write

jobs:
  resolve-trigger:
    if: >-
      github.event_name == 'workflow_dispatch' ||
      (github.event_name == 'pull_request' &&
      vars.REVIEWSENSEI_AUTO_REVIEW == 'true' &&
      github.event.pull_request.draft != true &&
      github.event.pull_request.head.repo.full_name == github.repository) ||
      (vars.REVIEWSENSEI_GITHUB_WRITES == 'true' &&
      ((github.event_name == 'issue_comment' &&
      github.event.action == 'created' &&
      github.event.issue.pull_request &&
      contains(github.event.comment.body, '@sensei') &&
      (github.event.comment.author_association == 'OWNER' ||
      github.event.comment.author_association == 'MEMBER' ||
      github.event.comment.author_association == 'COLLABORATOR') &&
      github.event.comment.user.type != 'Bot') ||
      (github.event_name == 'pull_request_review_comment' &&
      github.event.action == 'created' &&
      contains(github.event.comment.body, '@sensei') &&
      (github.event.comment.author_association == 'OWNER' ||
      github.event.comment.author_association == 'MEMBER' ||
      github.event.comment.author_association == 'COLLABORATOR') &&
      github.event.comment.user.type != 'Bot')))
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: read
      issues: read
    outputs:
      operation: ${{ steps.resolve.outputs.operation }}
      head_sha: ${{ steps.resolve.outputs.head_sha }}
      head_ref: ${{ steps.resolve.outputs.head_ref }}
      base_ref: ${{ steps.resolve.outputs.base_ref }}
      base_sha: ${{ steps.resolve.outputs.base_sha }}
      pull_request_number: ${{ steps.resolve.outputs.pull_request_number }}
      pull_request_title: ${{ steps.resolve.outputs.pull_request_title }}
      enable_review: ${{ steps.resolve.outputs.enable_review }}
    steps:
      - name: Check out trusted trigger resolver
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
          ref: ${{ github.event.repository.default_branch }}

      - name: Resolve pull-request trigger metadata
        id: resolve
        env:
          GH_TOKEN: ${{ github.token }}
          EVENT_NAME: ${{ github.event_name }}
          REPOSITORY: ${{ github.repository }}
          PULL_REQUEST: ${{ github.event_name == 'workflow_dispatch' && inputs.pull_request_number || github.event_name == 'issue_comment' && github.event.issue.number || github.event.pull_request.number }}
          PULL_REQUEST_URL: ${{ github.event.comment.pull_request_url }}
          COMMENT_BODY: ${{ github.event.comment.body }}
          AUTO_REVIEW: ${{ vars.REVIEWSENSEI_AUTO_REVIEW || 'false' }}
          PULL_REQUEST_JSON: ${{ github.event_name == 'pull_request' && toJson(github.event.pull_request) || '' }}
        run: |
          set -euo pipefail
          PULL_REQUEST="${PULL_REQUEST:-}"
          PULL_REQUEST_URL="${PULL_REQUEST_URL:-}"
          COMMENT_BODY="${COMMENT_BODY:-}"
          if [[ -z "${PULL_REQUEST}" && "${PULL_REQUEST_URL}" =~ /pulls/([1-9][0-9]*)$ ]]; then
            PULL_REQUEST="${BASH_REMATCH[1]}"
          fi
          if [[ ! "${PULL_REQUEST}" =~ ^[1-9][0-9]*$ ]]; then
            echo "::error::pull request number is unavailable"
            exit 1
          fi
          if [[ ! "${REPOSITORY}" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]]; then
            echo "::error::repository identity is invalid"
            exit 1
          fi
          pull_json="$RUNNER_TEMP/review-sensei-pull.json"
          if [[ "$EVENT_NAME" == "pull_request" ]]; then
            if [[ -z "${PULL_REQUEST_JSON}" ]]; then
              echo "::error::pull request payload is unavailable"
              exit 1
            fi
            printf '%s' "$PULL_REQUEST_JSON" > "$pull_json"
          else
            gh api --method GET "repos/${REPOSITORY}/pulls/${PULL_REQUEST}" > "$pull_json"
          fi
          resolver="src/review_sensei/hosting/github/trigger.py"
          if [[ -f "$resolver" ]]; then
            PYTHONPATH=src python "$resolver" \
              --event "$EVENT_NAME" \
              --comment-body "$COMMENT_BODY" \
              --pull-json "$pull_json" \
              --auto-review "$AUTO_REVIEW"
            exit 0
          fi
          python - "$pull_json" "$AUTO_REVIEW" "$EVENT_NAME" "$COMMENT_BODY" <<'PY'
          import json
          import os
          import re
          import sys
          from pathlib import Path

          sha_full = re.compile(r"^[a-f0-9]{40}$")
          sha_prefix = re.compile(r"^[a-f0-9]{7,39}$")
          ref = re.compile(r"^[A-Za-z0-9._/-]+$")
          rescan = re.compile(r"\bre[\s-]?scan\b", re.IGNORECASE)
          commit_sha = re.compile(r"\bcommit\s+([a-f0-9]{7,40})\b", re.IGNORECASE)
          pull = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
          auto_review = sys.argv[2]
          event_name = sys.argv[3]
          comment_body = sys.argv[4] if len(sys.argv) > 4 else ""

          def valid_ref(value):
              return (
                  isinstance(value, str)
                  and ref.fullmatch(value) is not None
                  and ".." not in value
                  and not value.startswith("/")
                  and not value.endswith("/")
                  and "//" not in value
              )

          head = pull.get("head") if isinstance(pull.get("head"), dict) else {}
          base = pull.get("base") if isinstance(pull.get("base"), dict) else {}
          number = pull.get("number")
          head_sha = head.get("sha")
          head_ref = head.get("ref")
          base_sha = base.get("sha")
          base_ref = base.get("ref")
          title = pull.get("title") if isinstance(pull.get("title"), str) else ""
          title = " ".join(title.split())
          if (
              isinstance(number, bool)
              or not isinstance(number, int)
              or number < 1
              or not isinstance(head_sha, str)
              or sha_full.fullmatch(head_sha) is None
              or not valid_ref(head_ref)
              or not isinstance(base_sha, str)
              or sha_full.fullmatch(base_sha) is None
              or not valid_ref(base_ref)
          ):
              print("::error::pull request identity metadata is invalid", file=sys.stderr)
              raise SystemExit(1)

          def choose_head(requested):
              if not requested:
                  return head_sha
              requested = requested.casefold()
              if sha_full.fullmatch(requested):
                  if requested != head_sha:
                      print(
                          "::error::requested head sha does not match the pull request head",
                          file=sys.stderr,
                      )
                      raise SystemExit(1)
                  return requested
              if head_sha.startswith(requested):
                  return head_sha
              print(
                  "::error::requested commit does not match the pull request head",
                  file=sys.stderr,
              )
              raise SystemExit(1)

          operation = "review"
          enable_review = "true" if auto_review == "true" else "false"
          resolved_head = head_sha
          if event_name == "pull_request":
              pass
          elif event_name == "workflow_dispatch":
              enable_review = "true"
          elif event_name == "pull_request_review_comment":
              operation = "reply"
              enable_review = "false"
          elif event_name == "issue_comment":
              wants_rescan = (
                  isinstance(comment_body, str)
                  and "@sensei" in comment_body
                  and rescan.search(comment_body) is not None
              )
              if wants_rescan:
                  enable_review = "true"
                  match = commit_sha.search(comment_body)
                  token = match.group(1).casefold() if match is not None else None
                  if token is not None and not (
                      sha_full.fullmatch(token) or sha_prefix.fullmatch(token)
                  ):
                      token = None
                  resolved_head = choose_head(token)
              elif isinstance(comment_body, str) and len(comment_body.encode("utf-8")) <= 4096 and re.search(r"(?m)(?<!\S)@sensei\s+(?:review\s+(?:status|pause|continue|reenroll)|verify|(?:dismiss|defer|accept-risk)\s+[a-f0-9]{16,64}\s+--reason\s+\S.*)\s*\Z", comment_body, re.IGNORECASE):
                  operation = "command"
                  enable_review = "false"
              else:
                  operation = "reply"
                  enable_review = "false"
          else:
              print("::error::unsupported event", file=sys.stderr)
              raise SystemExit(1)
          output = os.environ.get("GITHUB_OUTPUT")
          if not output:
              print("::error::GITHUB_OUTPUT is unavailable", file=sys.stderr)
              raise SystemExit(1)
          delimiter = "RS_PULL_REQUEST_TITLE"
          while delimiter in title:
              delimiter += "_EOF"
          with open(output, "a", encoding="utf-8") as handle:
              handle.write(f"operation={operation}\n")
              handle.write(f"head_sha={resolved_head}\n")
              handle.write(f"head_ref={head_ref}\n")
              handle.write(f"base_ref={base_ref}\n")
              handle.write(f"base_sha={base_sha}\n")
              handle.write(f"pull_request_number={number}\n")
              handle.write(f"pull_request_title<<{delimiter}\n")
              handle.write(f"{title}\n{delimiter}\n")
              handle.write(f"enable_review={enable_review}\n")
          PY

  review-or-reply:
    needs: resolve-trigger
    if: >-
      github.event_name == 'workflow_dispatch' ||
      (github.event_name == 'pull_request' &&
      vars.REVIEWSENSEI_AUTO_REVIEW == 'true' &&
      github.event.pull_request.draft != true &&
      github.event.pull_request.head.repo.full_name == github.repository) ||
      (vars.REVIEWSENSEI_GITHUB_WRITES == 'true' &&
      ((github.event_name == 'issue_comment' &&
      github.event.action == 'created' &&
      github.event.issue.pull_request &&
      contains(github.event.comment.body, '@sensei') &&
      (github.event.comment.author_association == 'OWNER' ||
      github.event.comment.author_association == 'MEMBER' ||
      github.event.comment.author_association == 'COLLABORATOR') &&
      github.event.comment.user.type != 'Bot' &&
      (needs.resolve-trigger.outputs.operation == 'command' ||
      vars.REVIEWSENSEI_MENTION_REPLIES == 'true')) ||
      (vars.REVIEWSENSEI_MENTION_REPLIES == 'true' &&
      github.event_name == 'pull_request_review_comment' &&
      github.event.action == 'created' &&
      contains(github.event.comment.body, '@sensei') &&
      (github.event.comment.author_association == 'OWNER' ||
      github.event.comment.author_association == 'MEMBER' ||
      github.event.comment.author_association == 'COLLABORATOR') &&
      github.event.comment.user.type != 'Bot')))
    uses: malsabbagh/review-sensei/.github/workflows/review-sensei-run.yml@__PUBLIC_WORKFLOW_TAG__
    with:
      mode: ${{ github.event_name == 'pull_request' && 'automatic' || 'manual' }}
      review_mode: ${{ vars.REVIEWSENSEI_REVIEW_MODE || 'merge-focused' }}
      provider_mode: ${{ vars.REVIEWSENSEI_PROVIDER_MODE || 'local' }}
      model: ${{ vars.REVIEWSENSEI_MODEL || '' }}
      operation: ${{ needs.resolve-trigger.outputs.operation }}
      repository: ${{ github.repository }}
      repository_id: ${{ github.repository_id }}
      pull_request_number: ${{ needs.resolve-trigger.outputs.pull_request_number }}
      base_ref: ${{ needs.resolve-trigger.outputs.base_ref || inputs.base_ref || github.event.pull_request.base.ref || github.event.repository.default_branch }}
      base_sha: ${{ needs.resolve-trigger.outputs.base_sha || inputs.base_sha || github.event.pull_request.base.sha }}
      head_ref: ${{ needs.resolve-trigger.outputs.head_ref || inputs.head_ref || github.event.pull_request.head.ref || '' }}
      head_repository: ${{ inputs.head_repository || github.event.pull_request.head.repo.full_name || github.repository }}
      head_sha: ${{ needs.resolve-trigger.outputs.head_sha || inputs.head_sha || github.event.pull_request.head.sha }}
      source_kind: ${{ inputs.source_kind || (github.event_name == 'pull_request_review_comment' && 'inline') || 'issue' }}
      source_comment_id: ${{ inputs.source_comment_id || github.event.comment.id }}
      source_updated_at: ${{ inputs.source_updated_at || github.event.comment.updated_at }}
      root_comment_id: ${{ inputs.root_comment_id || github.event.comment.in_reply_to_id || github.event.comment.id }}
      comment_body: ${{ github.event.comment.body || '' }}
      comment_actor: ${{ github.event.comment.user.login || '' }}
      comment_actor_type: ${{ github.event.comment.user.type || 'User' }}
      comment_association: ${{ github.event.comment.author_association || '' }}
      review_sensei_version: ${{ inputs.review_sensei_version || vars.REVIEWSENSEI_VERSION }}
      pull_request_title: ${{ needs.resolve-trigger.outputs.pull_request_title || inputs.pull_request_title || github.event.pull_request.title }}
      stages_dir: ${{ inputs.stages_dir || vars.REVIEWSENSEI_STAGES_DIR || '' }}
      categories_dir: ${{ inputs.categories_dir || vars.REVIEWSENSEI_CATEGORIES_DIR || '' }}
      enable_review: ${{ needs.resolve-trigger.outputs.enable_review == 'true' && 'true' || 'false' }}
      enable_auto_approve: ${{ vars.REVIEWSENSEI_AUTO_APPROVE || 'true' }}
      enable_learning_proposals: ${{ vars.REVIEWSENSEI_LEARNING_PROPOSALS || 'false' }}
      enable_github_writes: ${{ vars.REVIEWSENSEI_GITHUB_WRITES }}
      enable_learning_prs: ${{ vars.REVIEWSENSEI_LEARNING_PRS }}
      enable_mention_replies: ${{ vars.REVIEWSENSEI_MENTION_REPLIES }}
      upload_artifacts: ${{ vars.REVIEWSENSEI_UPLOAD_ARTIFACTS }}
    secrets:
      OLLAMA_API_KEY: ${{ secrets.OLLAMA_API_KEY }}
      OPENROUTER_API_KEY: ${{ secrets.OPENROUTER_API_KEY }}
""".replace("__PUBLIC_WORKFLOW_TAG__", tag)


def _resolve_trigger_workflow(public_workflow_tag: str) -> str:
    """Return the prepared recovery caller, pending callable-channel validation.

    Default setup emission remains at exact released pre-recovery bytes. This
    prepared template is retained for explicit qualification and later activation.
    The caller is invocation-only: it resolves the event into the reusable
    workflow's declared inputs, states the read-only permissions and the
    optional OIDC scope that workflow needs, and names the three optional
    provider secrets. Backend, model, endpoint, credential, and every
    ``github.*`` policy decision are resolved by the package from
    ``.reviewsensei.yml`` on the trusted policy commit, so this file reads no
    repository variables and carries no policy expression.
    """

    tag = _validate_public_workflow_tag(public_workflow_tag)
    return r"""# ReviewSensei setup version: 5
name: ReviewSensei review
run-name: "ReviewSensei ${{ github.event_name == 'pull_request' && format('PR #{0}', github.event.pull_request.number) || github.event_name == 'pull_request_review_comment' && format('PR #{0} inline comment ({1})', github.event.pull_request.number, github.event.comment.user.type == 'Bot' && 'bot skipped' || format('@{0}', github.actor)) || github.event_name == 'issue_comment' && (github.event.issue.pull_request && format('PR #{0} comment ({1})', github.event.issue.number, github.event.comment.user.type == 'Bot' && 'bot skipped' || format('@{0}', github.actor)) || format('issue #{0} comment (skipped)', github.event.issue.number)) || inputs.pull_request_number && format('PR #{0} manual', inputs.pull_request_number) || 'manual' }}"

# Configuration lives in .reviewsensei.yml at the repository root of the
# trusted policy commit (the repository default branch) that the reusable
# workflow freezes. This caller reads no repository variables: the only two
# product overrides are REVIEWSENSEI_PROVIDER (inference.backend) and
# REVIEWSENSEI_MODEL (inference.model), and the reusable workflow maps them,
# once, from configuration.
#
# The installer and this caller follow the operator-managed v5 git tag. Moving
# that tag is the public setup-v5 release action, so the reusable workflow,
# its exact package install, and every policy decision arrive without editing
# this file.
on:
  pull_request:
    types: [opened, reopened, synchronize, ready_for_review]
  workflow_dispatch:
    inputs:
      operation:
        description: Review the selected pull request
        required: true
        default: review
        type: choice
        options: [review]
      recover_publication:
        description: Publish the original retained result without inference
        required: false
        default: false
        type: boolean
      recovery_policy_commit:
        description: Exact original trusted default-branch policy commit for recovery
        required: false
      recovery_expected_head:
        description: Exact original pull-request head for recovery
        required: false
      review_remaining:
        description: Continue exact retained partial coverage with one bounded window
        required: false
        default: false
        type: boolean
      pull_request_number:
        description: Pull request number to review
        required: true
      head_repository:
        description: Optional owner/repo slug for fork review
        required: false
      source_kind:
        description: Source kind for manual dispatch (issue or inline)
        required: false
      source_comment_id:
        description: Source comment ID for manual reply
        required: false
      source_updated_at:
        description: Timestamp of source comment
        required: false
      root_comment_id:
        description: Root comment ID for manual reply thread
        required: false
  issue_comment:
    types: [created]
  pull_request_review_comment:
    types: [created]

# Read-only plus OIDC. The reusable workflow needs no write scope from this
# repository - every publication is authorized by the broker - and it can
# never exceed what this caller grants. Whether anything is published is
# github.writes in .reviewsensei.yml, not a permission.
permissions:
  contents: read
  pull-requests: read
  issues: read
  id-token: write

jobs:
  resolve-trigger:
    # Event shape only: which events may start a run, and which commenters may
    # address @reviewsensei or @sensei. Nothing here depends on configuration.
    if: >-
      github.event_name == 'workflow_dispatch' ||
      github.event_name == 'pull_request' ||
      (github.event_name == 'issue_comment' &&
      github.event.action == 'created' &&
      github.event.issue.pull_request &&
      (contains(github.event.comment.body, '@reviewsensei') || contains(github.event.comment.body, '@sensei')) &&
      (github.event.comment.author_association == 'OWNER' ||
      github.event.comment.author_association == 'MEMBER' ||
      github.event.comment.author_association == 'COLLABORATOR') &&
      github.event.comment.user.type != 'Bot') ||
      (github.event_name == 'pull_request_review_comment' &&
      github.event.action == 'created' &&
      (contains(github.event.comment.body, '@reviewsensei') || contains(github.event.comment.body, '@sensei')) &&
      (github.event.comment.author_association == 'OWNER' ||
      github.event.comment.author_association == 'MEMBER' ||
      github.event.comment.author_association == 'COLLABORATOR') &&
      github.event.comment.user.type != 'Bot')
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: read
      issues: read
    outputs:
      operation: ${{ steps.resolve.outputs.operation }}
      head_sha: ${{ steps.resolve.outputs.head_sha }}
      head_ref: ${{ steps.resolve.outputs.head_ref }}
      base_ref: ${{ steps.resolve.outputs.base_ref }}
      base_sha: ${{ steps.resolve.outputs.base_sha }}
      pull_request_number: ${{ steps.resolve.outputs.pull_request_number }}
    steps:
      - name: Check out trusted trigger resolver
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
          ref: ${{ github.event.repository.default_branch }}

      - name: Resolve pull-request trigger metadata
        id: resolve
        env:
          GH_TOKEN: ${{ github.token }}
          EVENT_NAME: ${{ github.event_name }}
          DEFAULT_BRANCH: ${{ github.event.repository.default_branch }}
          RECOVER_PUBLICATION: ${{ inputs.recover_publication }}
          REPOSITORY: ${{ github.repository }}
          PULL_REQUEST: ${{ github.event_name == 'workflow_dispatch' && inputs.pull_request_number || github.event_name == 'issue_comment' && github.event.issue.number || github.event.pull_request.number }}
          PULL_REQUEST_URL: ${{ github.event.comment.pull_request_url }}
          COMMENT_BODY: ${{ github.event.comment.body }}
          PULL_REQUEST_JSON: ${{ github.event_name == 'pull_request' && toJson(github.event.pull_request) || '' }}
        run: |
          set -euo pipefail
          PULL_REQUEST="${PULL_REQUEST:-}"
          PULL_REQUEST_URL="${PULL_REQUEST_URL:-}"
          COMMENT_BODY="${COMMENT_BODY:-}"
          if [[ -z "${PULL_REQUEST}" && "${PULL_REQUEST_URL}" =~ /pulls/([1-9][0-9]*)$ ]]; then
            PULL_REQUEST="${BASH_REMATCH[1]}"
          fi
          if [[ ! "${PULL_REQUEST}" =~ ^[1-9][0-9]*$ ]]; then
            echo "::error::pull request number is unavailable"
            exit 1
          fi
          if [[ ! "${REPOSITORY}" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]]; then
            echo "::error::repository identity is invalid"
            exit 1
          fi
          if [[ "$EVENT_NAME" == "workflow_dispatch" && "${RECOVER_PUBLICATION:-false}" != "true" ]]; then
            # Routing only. Live PR/base/head are authenticated by review-run.
            printf 'operation=review\npull_request_number=%s\nbase_ref=%s\nhead_ref=HEAD\n' "$PULL_REQUEST" "$DEFAULT_BRANCH" >> "$GITHUB_OUTPUT"
            exit 0
          fi
          if [[ "$EVENT_NAME" == "issue_comment" ]]; then
            # Select review intent from the event only; review-run authenticates
            # the live comment, actor, requested commit and PR before inference.
            intent=$(python - <<'PYROUTE'
          import os, re
          body = os.environ.get("COMMENT_BODY", "")
          pattern = r"\A@(?:(?ai:reviewsensei)|sensei)[ \t]+(?:(?ai:re(?:[ \t]|-)?scan)|(?ai:review)[ \t]+(?ai:remaining))(?:[ \t]+(?ai:commit)[ \t]+[a-fA-F0-9]{7,40})?[ \t\r\n]*\Z"
          print("review" if len(body.encode()) <= 4096 and re.fullmatch(pattern, body) else "")
          PYROUTE
            )
            if [[ "$intent" == "review" ]]; then
              printf 'operation=review\npull_request_number=%s\nbase_ref=%s\nhead_ref=HEAD\n' "$PULL_REQUEST" "$DEFAULT_BRANCH" >> "$GITHUB_OUTPUT"
              exit 0
            fi
          fi
          pull_json="$RUNNER_TEMP/review-sensei-pull.json"
          if [[ "$EVENT_NAME" == "pull_request" ]]; then
            if [[ -z "${PULL_REQUEST_JSON}" ]]; then
              echo "::error::pull request payload is unavailable"
              exit 1
            fi
            printf '%s' "$PULL_REQUEST_JSON" > "$pull_json"
          else
            gh api --method GET "repos/${REPOSITORY}/pulls/${PULL_REQUEST}" > "$pull_json"
          fi
          resolver="src/review_sensei/hosting/github/trigger.py"
          if [[ -f "$resolver" ]]; then
            PYTHONPATH=src python "$resolver" \
              --event "$EVENT_NAME" \
              --comment-body "$COMMENT_BODY" \
              --pull-json "$pull_json"
            exit 0
          fi
          python - "$pull_json" "$EVENT_NAME" "$COMMENT_BODY" <<'PY'
          import json
          import os
          import re
          import sys
          from pathlib import Path

          sha_full = re.compile(r"^[a-f0-9]{40}$")
          sha_prefix = re.compile(r"^[a-f0-9]{7,39}$")
          ref = re.compile(r"^[A-Za-z0-9._/-]+$")
          rescan = re.compile(r"\A(?:@sensei|(?ai:@reviewsensei))[ \t]+(?i:re(?:[ \t]|-)?scan)(?:[ \t]+(?ai:commit)[ \t]+(?P<commit>[a-fA-F0-9]{7,40}))?\s*\Z")
          remaining = re.compile(r"\A(?:@sensei|(?ai:@reviewsensei))[ \t]+(?ai:review)[ \t]+(?ai:remaining)(?:[ \t]+(?ai:commit)[ \t]+(?P<commit>[a-fA-F0-9]{7,40}))?[ \t\r\n]*\Z")
          pull = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
          event_name = sys.argv[2]
          comment_body = sys.argv[3] if len(sys.argv) > 3 else ""

          def valid_ref(value):
              return (
                  isinstance(value, str)
                  and ref.fullmatch(value) is not None
                  and ".." not in value
                  and not value.startswith("/")
                  and not value.endswith("/")
                  and "//" not in value
              )

          head = pull.get("head") if isinstance(pull.get("head"), dict) else {}
          base = pull.get("base") if isinstance(pull.get("base"), dict) else {}
          number = pull.get("number")
          head_sha = head.get("sha")
          head_ref = head.get("ref")
          base_sha = base.get("sha")
          base_ref = base.get("ref")
          if (
              isinstance(number, bool)
              or not isinstance(number, int)
              or number < 1
              or not isinstance(head_sha, str)
              or sha_full.fullmatch(head_sha) is None
              or not valid_ref(head_ref)
              or not isinstance(base_sha, str)
              or sha_full.fullmatch(base_sha) is None
              or not valid_ref(base_ref)
          ):
              print("::error::pull request identity metadata is invalid", file=sys.stderr)
              raise SystemExit(1)

          def choose_head(requested):
              if not requested:
                  return head_sha
              requested = requested.casefold()
              if sha_full.fullmatch(requested):
                  if requested != head_sha:
                      print(
                          "::error::requested head sha does not match the pull request head",
                          file=sys.stderr,
                      )
                      raise SystemExit(1)
                  return requested
              if head_sha.startswith(requested):
                  return head_sha
              print(
                  "::error::requested commit does not match the pull request head",
                  file=sys.stderr,
              )
              raise SystemExit(1)

          operation = "review"
          resolved_head = head_sha
          if event_name == "pull_request" or event_name == "workflow_dispatch":
              pass
          elif event_name == "pull_request_review_comment":
              operation = "reply"
          elif event_name == "issue_comment":
              match = rescan.fullmatch(comment_body)
              if match is None:
                  match = remaining.fullmatch(comment_body)
              if match is not None:
                  if len(comment_body.encode("utf-8")) > 4096:
                      print("::error::explicit rescan comment exceeds 4096 UTF-8 bytes", file=sys.stderr)
                      raise SystemExit(1)
                  resolved_head = choose_head(match.group("commit"))
              elif isinstance(comment_body, str) and len(comment_body.encode("utf-8")) <= 16384 and re.search(r"\A@(?:(?ai:reviewsensei)|sensei)[ \t]+(?:review[ \t]+(?:status|pause|continue|reenroll)|verify|(?:dismiss|defer|accept-risk)[ \t]+[a-f0-9]{16,64}[ \t]+--reason[ \t]+\S[^\r\n]*|(?:review[ \t]+)?accept-coverage-uncertainty[ \t]+--reason[ \t]+\S[^\r\n]*|i[ \t]+reviewed[ \t]+the[ \t]+media[ \t]+files[ \t]+and[ \t]+i[ \t]+approve|override[ \t]+(?:(?:rs-)?[a-f0-9]{6,64})(?:(?:[ \t]*,[ \t]*|[ \t]+)(?:rs-)?[a-f0-9]{6,64}){0,99}(?:[ \t]+acceptable[ \t]+risk)?(?:[ \t]+--reason[ \t]+\S[^\r\n]*)?|(?:(?:rs-)?[a-f0-9]{6,64})(?:(?:[ \t]*,[ \t]*|[ \t]+)(?:rs-)?[a-f0-9]{6,64}){0,99}[ \t]+(?:is|are)[ \t]+acceptable[ \t]+risk)[ \t\r\n]*\Z", comment_body, re.IGNORECASE):
                  operation = "command"
              else:
                  operation = "reply"
          else:
              print("::error::unsupported event", file=sys.stderr)
              raise SystemExit(1)
          output = os.environ.get("GITHUB_OUTPUT")
          if not output:
              print("::error::GITHUB_OUTPUT is unavailable", file=sys.stderr)
              raise SystemExit(1)
          with open(output, "a", encoding="utf-8") as handle:
              handle.write(f"operation={operation}\n")
              handle.write(f"head_sha={resolved_head}\n")
              handle.write(f"head_ref={head_ref}\n")
              handle.write(f"base_ref={base_ref}\n")
              handle.write(f"base_sha={base_sha}\n")
              handle.write(f"pull_request_number={number}\n")
          PY

  review-or-reply:
    # A skipped dependency skips this job, so the event guard above is the
    # only guard: the reusable workflow decides eligibility, authorization,
    # and whether anything is published.
    needs: resolve-trigger
    uses: malsabbagh/review-sensei/.github/workflows/review-sensei-run.yml@__PUBLIC_WORKFLOW_TAG__
    with:
      mode: ${{ github.event_name == 'pull_request' && 'automatic' || 'manual' }}
      operation: ${{ needs.resolve-trigger.outputs.operation }}
      recover_publication: ${{ inputs.recover_publication || false }}
      recovery_policy_commit: ${{ inputs.recovery_policy_commit || '' }}
      recovery_expected_head: ${{ inputs.recovery_expected_head || '' }}
      repository: ${{ github.repository }}
      repository_id: ${{ github.repository_id }}
      pull_request_number: ${{ needs.resolve-trigger.outputs.pull_request_number || inputs.pull_request_number }}
      base_ref: ${{ needs.resolve-trigger.outputs.base_ref }}
      base_sha: ${{ needs.resolve-trigger.outputs.base_sha }}
      head_ref: ${{ needs.resolve-trigger.outputs.head_ref }}
      head_repository: ${{ inputs.head_repository || github.event.pull_request.head.repo.full_name || github.repository }}
      head_sha: ${{ needs.resolve-trigger.outputs.head_sha }}
      source_kind: ${{ inputs.source_kind || (github.event_name == 'pull_request_review_comment' && 'inline') || 'issue' }}
      source_comment_id: ${{ inputs.source_comment_id || github.event.comment.id }}
      source_updated_at: ${{ inputs.source_updated_at || github.event.comment.updated_at }}
      root_comment_id: ${{ inputs.root_comment_id || github.event.comment.in_reply_to_id || github.event.comment.id }}
      comment_body: ${{ github.event.comment.body || '' }}
      comment_actor: ${{ github.event.comment.user.login || '' }}
      comment_actor_type: ${{ github.event.comment.user.type || 'User' }}
      comment_association: ${{ github.event.comment.author_association || '' }}
    secrets:
      OLLAMA_API_KEY: ${{ secrets.OLLAMA_API_KEY }}
      OPENROUTER_API_KEY: ${{ secrets.OPENROUTER_API_KEY }}
      OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
""".replace("__PUBLIC_WORKFLOW_TAG__", tag)


_RECOVERY_DISPATCH_INPUTS = (
    "      recover_publication:\n"
    "        description: Publish the original retained result without inference\n"
    "        required: false\n"
    "        default: false\n"
    "        type: boolean\n"
    "      recovery_policy_commit:\n"
    "        description: Exact original trusted default-branch policy commit for recovery\n"
    "        required: false\n"
    "      recovery_expected_head:\n"
    "        description: Exact original pull-request head for recovery\n"
    "        required: false\n"
)

_RECOVERY_WITH_BLOCK = (
    "      recover_publication: ${{ inputs.recover_publication || false }}\n"
    "      recovery_policy_commit: ${{ inputs.recovery_policy_commit || '' }}\n"
    "      recovery_expected_head: ${{ inputs.recovery_expected_head || '' }}\n"
)


def _current_pre_recovery_v5_workflow(
    public_workflow_tag: str = DEFAULT_PUBLIC_WORKFLOW_TAG,
) -> str:
    """Return the current setup-v5 caller without recovery dispatch inputs."""

    prepared = _resolve_trigger_workflow(public_workflow_tag)
    without_inputs = prepared.replace(_RECOVERY_DISPATCH_INPUTS, "", 1)
    without_with = without_inputs.replace(_RECOVERY_WITH_BLOCK, "", 1)
    if without_inputs == prepared or without_with == without_inputs:
        raise GitHubSetupError("recovery block is missing from the prepared caller")
    return without_with


def _historical_prepared_recovery_v5_workflow(
    public_workflow_tag: str = DEFAULT_PUBLIC_WORKFLOW_TAG,
) -> str:
    """Return the historical prepared recovery caller for managed recognition."""

    base = _pre_recovery_v5_workflow(public_workflow_tag)
    return base.replace(
        "        options: [review]\n",
        f"        options: [review]\n{_RECOVERY_DISPATCH_INPUTS}",
        1,
    ).replace(
        "      operation: ${{ needs.resolve-trigger.outputs.operation }}\n",
        "      operation: ${{ needs.resolve-trigger.outputs.operation }}\n"
        + _RECOVERY_WITH_BLOCK,
        1,
    )


def _prepared_recovery_workflow(
    public_workflow_tag: str = DEFAULT_PUBLIC_WORKFLOW_TAG,
) -> str:
    """The new caller exposes only the supported single-process route."""

    return _current_pre_recovery_v5_workflow(public_workflow_tag)


def _tagged_workflow(public_workflow_tag: str = DEFAULT_PUBLIC_WORKFLOW_TAG) -> str:
    """Emit released-compatible setup-v5 bytes until runner-first activation."""

    return _current_pre_recovery_v5_workflow(public_workflow_tag)


def _merge_focused_v4_caller_bytes() -> str:
    """Return the frozen immediate pre-cutover v4 caller bytes."""

    from importlib.resources import files

    content = (
        files("review_sensei_github.fixtures")
        .joinpath("merge-focused-v4-caller.yml")
        .read_text(encoding="utf-8")
    )
    digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
    if digest != MERGE_FOCUSED_V4_CALLER_SHA256:
        raise GitHubSetupError("merge-focused v4 caller fixture digest mismatch")
    return content


def _retag_frozen_caller(content: str, public_workflow_tag: str) -> str:
    """Point a frozen caller's single run-workflow reference at the live tag.

    The reference is located in the frozen bytes instead of a parallel
    constant, so a fixture edit can never be silently mis-substituted; a
    fixture whose reference is missing or duplicated fails here instead.
    """

    tag = _validate_public_workflow_tag(public_workflow_tag)
    references = [
        match.group(0)
        for match in PUBLIC_WORKFLOW_TAG_REFERENCE_PATTERN.finditer(content)
    ]
    if len(references) != 1:
        raise GitHubSetupError(
            "frozen setup caller must reference the run workflow exactly once"
        )
    prefix, _, frozen_tag = references[0].rpartition("@")
    if frozen_tag == tag:
        return content
    return content.replace(references[0], f"{prefix}@{tag}")


def _merge_focused_v4_workflow(public_workflow_tag: str) -> str:
    """Return the immediate pre-cutover caller for managed v4 recognition."""

    return _retag_frozen_caller(_merge_focused_v4_caller_bytes(), public_workflow_tag)


def _released_runner_switch_v4_workflow(public_workflow_tag: str) -> str:
    """Return the released setup-v4 caller retained for managed migration."""

    return _retag_frozen_caller(
        _released_runner_switch_v4_caller_bytes(), public_workflow_tag
    )


def _provider_parity_workflow_before_draft_skip(public_workflow_tag: str) -> str:
    """Return the released provider-parity caller before draft PRs were skipped.

    The exact draft-skip literal must remain byte-identical to the released
    caller. A mismatch fails closed so an unrecognized file is not migrated.
    """

    current = _provider_parity_workflow(public_workflow_tag)
    previous = current.replace(_PROVIDER_PARITY_DRAFT_SKIP, "", 1)
    if previous == current:
        raise GitHubSetupError("draft skip gate is missing from the current caller")
    return previous


def _previous_provider_parity_workflow(public_workflow_tag: str) -> str:
    """Return the pre-write-permission provider-parity caller."""

    return (
        _provider_parity_workflow_before_draft_skip(public_workflow_tag)
        .replace("  pull-requests: write\n", "  pull-requests: read\n", 1)
        .replace("  issues: write\n", "  issues: read\n", 1)
    )


def _historical_provider_parity_workflow(
    public_workflow_tag: str = DEFAULT_PUBLIC_WORKFLOW_TAG,
) -> str:
    """Return the released v4 caller with the pre-fix event operation mapping."""

    tag = _validate_public_workflow_tag(public_workflow_tag)
    current = (
        "      operation: ${{ github.event_name == 'pull_request' && 'review' || "
        "inputs.operation || (github.event_name == 'workflow_dispatch' && 'review') || "
        "(github.event_name == 'issue_comment' && (contains(github.event.comment.body, 're-scan') || "
        "contains(github.event.comment.body, 're scan') || contains(github.event.comment.body, 'rescan')) && 'review') || "
        "'reply' }}\n"
    )
    historical = (
        "      operation: ${{ inputs.operation || (github.event_name == "
        "'workflow_dispatch' && 'review') || 'reply' }}\n"
    )
    return _previous_provider_parity_workflow(tag).replace(current, historical, 1)


def _config_file() -> str:
    return """\
# ReviewSensei setup version: 3
setup_version: 3
provider: ollama
provider_mode: local
base_url: http://127.0.0.1:11434/api
cloud_base_url: https://ollama.com/api
local_model: qwen3.5:4b
cloud_model: deepseek-v4.1-flash:cloud
version: 0.1.0
auto_review: false
github_writes: false
learning_prs: false
mention_replies: false
upload_artifacts: false
"""


def _released_minimal_v5_config_file() -> str:
    """Return the released setup-v5 config that named only the backend."""

    return (
        "# ReviewSensei setup version: 5\n"
        "schema: 1\n"
        "\n"
        "inference:\n"
        "  backend: local-ollama\n"
    )


def _current_config_file() -> str:
    """Render the same starter configuration as the Worker's v5 setup."""

    return (
        "# ReviewSensei setup version: 5\n"
        "# Configuration version. Leave this at 1.\n"
        "schema: 1\n"
        "\n"
        "# ReviewSensei caller HTTP attempts per authenticated Actions run.\n"
        "api_request_limit: 512\n"
        "\n"
        "# Backend and model used for review.\n"
        "inference:\n"
        "  # local-ollama, cloud-ollama, openrouter, or openai-compatible\n"
        "  backend: local-ollama\n"
        "  # Model slug for the selected backend\n"
        "  model: qwen3.5:4b\n"
        "\n"
        "# GitHub publication and conversation policy.\n"
        "github:\n"
        "  # Review eligible pull requests automatically\n"
        "  automatic_reviews: true\n"
        "  # Publish the validated result to GitHub\n"
        "  writes: false\n"
        "  # auto-approve (request changes or approve), blocking, or advisory\n"
        "  reviews: auto-approve\n"
        "  # Reply to authorized @reviewsensei (or @sensei) mentions\n"
        "  mentions: true\n"
        "  # disabled, proposals, or pull-requests\n"
        "  learning: disabled\n"
        "  # none or diagnostics\n"
        "  artifacts: none\n"
        "  # enabled uses the shared operation entry. disabled keeps the previous paths.\n"
        "  # The measured P1 profile does not fit 60 ordinary dispatches (#267).\n"
        "  operation_entry: enabled\n"
        "\n"
        "# Optional limits and endpoint overrides.\n"
        "advanced:\n"
        "  endpoint:\n"
        "    # Required to send requests to a custom API root\n"
        "    allow_custom_endpoint: false\n"
        "  context:\n"
        "    symbol_context:\n"
        "      # Follow symbols from the diff into trusted files\n"
        "      enabled: false\n"
        "      # Maximum files loaded for symbol lookup\n"
        "      max_files: 16\n"
        "      # Maximum bytes loaded for symbol lookup\n"
        "      max_bytes: 131072\n"
        "      # Maximum symbol-follow depth\n"
        "      max_depth: 1\n"
        "  egress:\n"
        "    # Permit non-loopback provider traffic\n"
        "    allow_data_egress: false\n"
        "  resources:\n"
        "    # Provider request timeout in seconds\n"
        "    timeout_seconds: 900\n"
        "    # Maximum provider calls for one review\n"
        "    max_provider_calls: 8\n"
        "    # Whole-review wall clock deadline in seconds\n"
        "    review_deadline_seconds: 600\n"
    )


def _v4_with_review_mode_config_file() -> str:
    """Return the frozen pre-cutover v4 configuration with an explicit mode."""

    from importlib.resources import files

    content = (
        files("review_sensei_github.fixtures")
        .joinpath("merge-focused-v4-config.yml")
        .read_text(encoding="utf-8")
    )
    digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
    if digest != MERGE_FOCUSED_V4_CONFIG_SHA256:
        raise GitHubSetupError("merge-focused v4 config fixture digest mismatch")
    return content


def _historical_v4_config_file() -> str:
    """Return the pre-issue-96 setup-v4 configuration bytes."""

    return _config_file().replace(
        "# ReviewSensei setup version: 3\nsetup_version: 3",
        "# ReviewSensei setup version: 4\nsetup_version: 4",
        1,
    )


def _uninstall_workflow() -> str:
    return """\
# ReviewSensei setup version: 3
name: Remove ReviewSensei setup

on:
  workflow_dispatch:

permissions:
  contents: write
  pull-requests: write

jobs:
  cleanup:
    runs-on: ubuntu-latest
    steps:
      - name: Check out the default branch
        uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6
        with:
          ref: ${{ github.event.repository.default_branch }}
          fetch-depth: 0

      - name: Create cleanup pull request
        env:
          GH_TOKEN: ${{ github.token }}
          DEFAULT_BRANCH: ${{ github.event.repository.default_branch }}
          RUN_ID: ${{ github.run_id }}
        run: |
          python - <<'PY'
          import os
          import re
          import subprocess
          import sys

          default_branch = os.environ.get("DEFAULT_BRANCH", "")
          run_id = os.environ.get("RUN_ID", "")
          if not re.fullmatch(r"[A-Za-z0-9._/-]+", default_branch):
              print("::error::repository default branch is unavailable", file=sys.stderr)
              sys.exit(1)
          if not re.fullmatch(r"[0-9]+", run_id):
              print("::error::workflow run id is unavailable", file=sys.stderr)
              sys.exit(1)
          branch = f"review-sensei/uninstall-{run_id}"
          paths = (
              ".github/workflows/review-sensei-review.yml",
              ".github/workflows/review-sensei-uninstall.yml",
              ".github/review-sensei/config.yml",
          )
          subprocess.run(["git", "switch", "--create", branch], check=True)
          for path in paths:
              subprocess.run(["git", "rm", "--force", "--ignore-unmatch", "--", path], check=True)
          if subprocess.run(["git", "diff", "--cached", "--quiet", "--", *paths]).returncode == 0:
              print("ReviewSensei setup files are already absent; no cleanup PR is needed.")
              sys.exit(0)
          subprocess.run(["git", "config", "user.name", "github-actions[bot]"], check=True)
          subprocess.run(["git", "config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com"], check=True)
          subprocess.run(["git", "commit", "-m", "Remove ReviewSensei setup"], check=True)
          subprocess.run(["git", "push", "--set-upstream", "origin", branch], check=True)
          subprocess.run([
              "gh", "pr", "create", "--base", default_branch, "--head", branch,
              "--title", "Remove ReviewSensei setup",
              "--body", "Remove generated ReviewSensei setup files; learnings and secrets remain untouched.",
          ], check=True)
          PY
"""


def _historical_v5_uninstall_workflow() -> str:
    """Return the released setup-v5 uninstall workflow bytes.

    The released uninstall removed the retired config location. The current one
    also removes the root configuration file, so the released bytes are frozen
    here for recognition rather than derived from the live template.
    """

    return _uninstall_workflow().replace(
        "# ReviewSensei setup version: 3", "# ReviewSensei setup version: 5", 1
    )


def _current_uninstall_workflow() -> str:
    """Return the current setup-v5 uninstall workflow."""

    released_paths = (
        "          paths = (\n"
        '              ".github/workflows/review-sensei-review.yml",\n'
        '              ".github/workflows/review-sensei-uninstall.yml",\n'
        '              ".github/review-sensei/config.yml",\n'
        "          )\n"
    )
    current_paths = (
        "          paths = (\n"
        '              ".github/workflows/review-sensei-review.yml",\n'
        '              ".github/workflows/review-sensei-uninstall.yml",\n'
        '              ".reviewsensei.yml",\n'
        '              ".github/review-sensei/config.yml",\n'
        "          )\n"
    )
    current = _historical_v5_uninstall_workflow().replace(
        released_paths, current_paths, 1
    )
    if current == _historical_v5_uninstall_workflow():
        raise GitHubSetupError("uninstall cleanup paths are missing from the template")
    return current


def _historical_v4_uninstall_workflow() -> str:
    """Return the released setup-v4 uninstall workflow bytes."""

    from importlib.resources import files

    content = (
        files("review_sensei_github.fixtures")
        .joinpath("historical-v4-uninstall.yml")
        .read_text(encoding="utf-8")
    )
    digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
    if digest != HISTORICAL_V4_UNINSTALL_SHA256:
        raise GitHubSetupError("historical v4 uninstall fixture digest mismatch")
    return content


def _setup_pull_request_body(imported_settings: Sequence[str] = ()) -> str:
    if imported_settings:
        generated_summary = (
            "The generated file states the setup-time backend choice plus the "
            "settings imported from your retired configuration"
        )
    else:
        generated_summary = "The generated file lists the initial review settings"
    body = (
        "This pull request adds or updates the ReviewSensei review workflow "
        "(setup version 5): a thin caller that follows the operator-managed "
        "public v5 git tag, the canonical .reviewsensei.yml configuration, and "
        "a manual uninstall-cleanup workflow. "
        "Configuration lives in .reviewsensei.yml at the repository root of the "
        "default branch. "
        + generated_summary
        + ", and the file belongs to you from here on. Setup creates no "
        "repository variables and never rewrites the file. "
        "Approval policy: the package default is github.reviews: auto-approve, "
        "so ReviewSensei submits Changes requested when required fixes remain "
        "and approves an eligible exact head when they do not. "
        "Set github.reviews: blocking to publish and enforce without "
        "ever approving, or github.reviews: advisory for findings with no "
        "ReviewSensei merge gate. "
        "The only two optional Actions overrides are REVIEWSENSEI_PROVIDER "
        "(inference.backend) and REVIEWSENSEI_MODEL (inference.model); set them "
        "under Settings → Secrets and variables → Actions → Variables only to "
        "override the file, and the reusable workflow reads them once. "
    )
    if imported_settings:
        body += (
            "This setup read the retired .github/review-sensei/config.yml once "
            "and carried these settings into .reviewsensei.yml: "
            + ", ".join(imported_settings)
            + ". Review the generated file before merging; it is not "
            "regenerated afterwards, and nothing reads the retired file once "
            "this pull request is merged. "
        )
    body += (
        "The selected backend applies to automatic/manual reviews and "
        "authorized mention conversations: local-ollama uses the labelled "
        "self-hosted runner, cloud-ollama uses GitHub-hosted Ollama Cloud, "
        "openrouter uses GitHub-hosted OpenRouter, and openai-compatible uses "
        "the endpoint and model named in the configuration. Cloud credentials "
        "are read by name only: OLLAMA_API_KEY, OPENROUTER_API_KEY, or "
        "OPENAI_API_KEY. The App never creates or reads secret values. "
        "Upgrading from an earlier setup: the old workflow's repository "
        "variables and the retired .github/review-sensei/config.yml are no "
        "longer read by the review runtime. If you want them removed, do it as "
        "a separate, explicitly authorized cleanup: delete only the "
        "ReviewSensei-managed variables the old workflow read, and leave "
        "credentials and unrelated repository settings untouched. Leaving them "
        "in place is harmless but silently ignored. "
        "The uninstall workflow creates a reviewable PR that removes these "
        "generated files, including .reviewsensei.yml and the retired config "
        "location; it does not delete learnings or secrets. No private keys, "
        "installation tokens, or webhook bodies are included in these files."
    )
    return body


class SetupPlanBuilder:
    """Build idempotent setup plans without secrets."""

    def __init__(
        self,
        *,
        branch_name: str = DEFAULT_SETUP_BRANCH,
        title: str = DEFAULT_SETUP_TITLE,
        public_workflow_tag: str = DEFAULT_PUBLIC_WORKFLOW_TAG,
        public_workflow_sha: str | None = None,
        legacy_v3: bool = False,
    ) -> None:
        if not branch_name.strip():
            raise GitHubSetupError("Setup branch name must be non-empty")
        if not re.fullmatch(r"[A-Za-z0-9._/-]+", branch_name):
            raise GitHubSetupError("Setup branch name is invalid")
        if any(segment in {".", ".."} for segment in branch_name.split("/")):
            raise GitHubSetupError("Setup branch name is invalid")
        if not title.strip():
            raise GitHubSetupError("Setup pull request title must be non-empty")
        validated_tag = _validate_public_workflow_tag(public_workflow_tag)
        if not legacy_v3 and validated_tag == "v6":
            raise GitHubSetupError(
                "use the v6 Worker or the v6 migration CLI for a v6 setup proposal"
            )
        self.public_workflow_tag = validated_tag
        self._legacy_v3 = legacy_v3
        self.public_workflow_sha: str | None
        if legacy_v3:
            self.public_workflow_sha = _validate_public_workflow_sha(
                public_workflow_sha
                if public_workflow_sha is not None
                else DEFAULT_PUBLIC_WORKFLOW_SHA
            )
        elif public_workflow_sha is not None:
            raise GitHubSetupError(
                "public_workflow_sha is not supported for setup-v4; use public_workflow_tag"
            )
        else:
            self.public_workflow_sha = None
        self.branch_name = branch_name
        self.title = title

    def build(
        self,
        repository: str,
        *,
        base_branch: str | None = None,
        base_sha: str | None = None,
        imported_configuration: LegacySetupImport | None = None,
    ) -> SetupPlan:
        if not isinstance(repository, str) or not _is_repository_slug(repository):
            raise GitHubSetupError("Setup repository must be an owner/repo slug")
        if self._legacy_v3:
            assert self.public_workflow_sha is not None
            workflow = _immutable_workflow(self.public_workflow_sha)
            uninstall = _uninstall_workflow()
            # The v3 configuration was generated at the retired location; the
            # current one is the root file.
            config_path = LEGACY_CONFIG_PATH
            config = _config_file()
        else:
            workflow = _tagged_workflow(self.public_workflow_tag)
            uninstall = _current_uninstall_workflow()
            config_path = CONFIG_PATH
            if imported_configuration is None:
                config = _current_config_file()
            else:
                config = imported_configuration.content
        files = (
            SetupFile(path=WORKFLOW_PATH, content=workflow),
            SetupFile(path=UNINSTALL_WORKFLOW_PATH, content=uninstall),
            SetupFile(path=config_path, content=config),
        )
        branch_name = self.branch_name
        if base_sha is not None:
            if self._legacy_v3:
                assert self.public_workflow_sha is not None
                branch_name = _legacy_setup_branch(base_sha, self.public_workflow_sha)
            else:
                branch_name = _setup_branch(base_sha, self.public_workflow_tag)
        return SetupPlan(
            repository=repository,
            branch_name=branch_name,
            base_branch=base_branch,
            title=self.title,
            body=_setup_pull_request_body(
                () if imported_configuration is None else imported_configuration.carried
            ),
            files=files,
        )


def _is_repository_slug(value: str) -> bool:
    parts = value.split("/")
    return len(parts) == 2 and bool(
        parts[0]
        and parts[1]
        and not re.fullmatch(r"\.+", parts[0])
        and not re.fullmatch(r"\.+", parts[1])
        and re.fullmatch(r"[A-Za-z0-9_.-]+", parts[0])
        and re.fullmatch(r"[A-Za-z0-9_.-]+", parts[1])
    )


@runtime_checkable
class GitHubSetupTransport(Protocol):
    """Transport seam for GitHub setup API calls."""

    def get_default_branch(
        self,
        *,
        repository: str,
        installation_token: str,
    ) -> str:
        """Return the repository default branch name."""

    def get_default_head_sha(
        self,
        *,
        repository: str,
        installation_token: str,
        base_branch: str,
    ) -> str:
        """Return the exact authoritative default-branch commit SHA."""

    def branch_exists(
        self,
        *,
        repository: str,
        installation_token: str,
        branch: str,
    ) -> bool:
        """Return whether the setup branch already exists."""

    def is_managed_setup_branch(
        self,
        *,
        repository: str,
        installation_token: str,
        branch: str,
        base_sha: str,
        public_workflow_tag: str,
    ) -> bool:
        """Return whether an existing branch has the App-owned setup shape."""

    def get_repository_file(
        self,
        *,
        repository: str,
        installation_token: str,
        base_branch: str,
        path: str,
    ) -> str | None:
        """Return a bounded text file from the default branch, or ``None``."""

    def create_or_update_branch(
        self,
        *,
        repository: str,
        installation_token: str,
        base_branch: str,
        base_sha: str,
        branch: str,
        files: Sequence[SetupFile],
    ) -> bool:
        """Create the content-addressed setup branch, or report a collision."""

    def list_pull_requests(
        self,
        *,
        repository: str,
        installation_token: str,
        head_branch: str,
    ) -> Sequence[dict[str, object]]:
        """Return open pull requests whose head matches the setup branch."""

    def create_pull_request(
        self,
        *,
        repository: str,
        installation_token: str,
        base_branch: str,
        head_branch: str,
        title: str,
        body: str,
    ) -> dict[str, object]:
        """Create a setup pull request."""


Opener = Callable[..., Any]


class GitHubSetupClient:
    """GitHub REST client for setup bootstrap requests."""

    def __init__(
        self,
        *,
        api_url: str = "https://api.github.com",
        opener: Opener = urlopen,
        timeout: int = 30,
    ) -> None:
        if not api_url.strip():
            raise GitHubSetupError("GitHub API URL must be non-empty")
        if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout <= 0:
            raise GitHubSetupError("GitHub setup request timeout must be positive")
        self.api_url = api_url.rstrip("/")
        self.opener = opener
        self.timeout = timeout

    def get_default_branch(
        self,
        *,
        repository: str,
        installation_token: str,
    ) -> str:
        data = self._request_json(
            "GET",
            f"/repos/{repository}",
            installation_token=installation_token,
        )
        if not isinstance(data, dict):
            raise GitHubSetupError("GitHub setup response was invalid")
        default_branch = data.get("default_branch")
        if not isinstance(default_branch, str) or not default_branch.strip():
            raise GitHubSetupError(
                "GitHub setup response did not include a default branch"
            )
        return default_branch

    def branch_exists(
        self,
        *,
        repository: str,
        installation_token: str,
        branch: str,
    ) -> bool:
        status, _ = self._open(
            "GET",
            f"/repos/{repository}/branches/{quote(branch, safe='')}",
            installation_token=installation_token,
        )
        if status == 404:
            return False
        if status < 200 or status >= 300:
            self._raise_for_status(status)
        return True

    def get_default_head_sha(
        self,
        *,
        repository: str,
        installation_token: str,
        base_branch: str,
    ) -> str:
        data = self._request_json(
            "GET",
            f"/repos/{repository}/git/ref/heads/{quote(base_branch, safe='')}",
            installation_token=installation_token,
        )
        if not isinstance(data, dict):
            raise GitHubSetupError("GitHub setup response did not include a base ref")
        base_object = data.get("object")
        if not isinstance(base_object, dict):
            raise GitHubSetupError("GitHub setup response did not include a base ref")
        base_sha = base_object.get("sha")
        if (
            not isinstance(base_sha, str)
            or PUBLIC_WORKFLOW_SHA_PATTERN.fullmatch(base_sha) is None
        ):
            raise GitHubSetupError(
                "GitHub setup response did not include a base commit"
            )
        return base_sha

    def is_managed_setup_branch(
        self,
        *,
        repository: str,
        installation_token: str,
        branch: str,
        base_sha: str,
        public_workflow_tag: str,
    ) -> bool:
        data = self._request_json(
            "GET",
            f"/repos/{repository}/branches/{quote(branch, safe='')}",
            installation_token=installation_token,
        )
        if not isinstance(data, dict):
            raise GitHubSetupError("GitHub setup branch response was invalid")
        commit = data.get("commit")
        if not isinstance(commit, dict):
            raise GitHubSetupError("GitHub setup branch response was invalid")
        metadata = commit.get("commit")
        parents = commit.get("parents")
        sha = commit.get("sha")
        author = commit.get("author")
        if (
            not isinstance(metadata, dict)
            or metadata.get("message") != SETUP_COMMIT_MESSAGE
            or not isinstance(sha, str)
            or re.fullmatch(r"[a-f0-9]{40}", sha) is None
            or not isinstance(parents, list)
            or len(parents) != 1
            or not isinstance(parents[0], dict)
            or not isinstance(author, dict)
            or author.get("login") != SETUP_APP_LOGIN
            or author.get("type") != "Bot"
        ):
            return False
        parent_sha = parents[0].get("sha")
        if not isinstance(parent_sha, str) or parent_sha != base_sha:
            return False
        comparison = self._request_json(
            "GET",
            f"/repos/{repository}/compare/{parent_sha}...{sha}",
            installation_token=installation_token,
        )
        if not isinstance(comparison, dict):
            raise GitHubSetupError("GitHub setup branch comparison was invalid")
        files = comparison.get("files")
        if not isinstance(files, list) or not files:
            return False
        generated_only = all(
            isinstance(file, dict)
            and file.get("filename") in SETUP_FILE_PATHS
            and (
                "previous_filename" not in file
                or file.get("previous_filename") in SETUP_FILE_PATHS
            )
            for file in files
        )
        if not generated_only:
            return False
        branch_files = {
            path: self.get_repository_file(
                repository=repository,
                installation_token=installation_token,
                base_branch=branch,
                path=path,
            )
            for path in SETUP_FILE_PATHS
        }
        return (
            _classify_setup_files(
                branch_files,
                public_workflow_tag=public_workflow_tag,
            )
            == "current"
        )

    def get_repository_file(
        self,
        *,
        repository: str,
        installation_token: str,
        base_branch: str,
        path: str,
    ) -> str | None:
        """Read one generated file from a branch without exposing its content."""

        encoded_path = "/".join(quote(segment, safe="") for segment in path.split("/"))
        status, raw = self._open(
            "GET",
            f"/repos/{repository}/contents/{encoded_path}?ref={quote(base_branch, safe='')}",
            installation_token=installation_token,
        )
        if status == 404:
            return None
        if status < 200 or status >= 300:
            self._raise_for_status(status)
        try:
            data = json.loads(bytes(raw).decode("utf-8", errors="strict"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise GitHubSetupError("GitHub setup file response was invalid") from exc
        if not isinstance(data, dict) or data.get("type") != "file":
            raise GitHubSetupError("GitHub setup file response was invalid")
        if data.get("encoding") != "base64" or data.get("truncated") is True:
            raise GitHubSetupError("GitHub setup file response was invalid")
        encoded = data.get("content")
        if not isinstance(encoded, str):
            raise GitHubSetupError("GitHub setup file response was invalid")
        encoded = "".join(encoded.split())
        max_encoded = ((MAX_SETUP_FILE_BYTES + 2) // 3) * 4 + 4
        if len(encoded) > max_encoded:
            raise GitHubSetupError(
                "GitHub setup file exceeded the configured size limit"
            )
        try:
            decoded = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise GitHubSetupError("GitHub setup file response was invalid") from exc
        if len(decoded) > MAX_SETUP_FILE_BYTES:
            raise GitHubSetupError(
                "GitHub setup file exceeded the configured size limit"
            )
        try:
            return decoded.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise GitHubSetupError("GitHub setup file was not valid UTF-8") from exc

    def create_or_update_branch(
        self,
        *,
        repository: str,
        installation_token: str,
        base_branch: str,
        base_sha: str,
        branch: str,
        files: Sequence[SetupFile],
    ) -> bool:
        tree_entries = [
            {
                "path": file.path,
                "mode": "100644",
                "type": "blob",
                "content": file.content,
            }
            for file in files
        ]
        tree_payload: dict[str, object] = {
            "base_tree": base_sha,
            "tree": tree_entries,
        }
        tree = self._request_json(
            "POST",
            f"/repos/{repository}/git/trees",
            installation_token=installation_token,
            body=tree_payload,
        )
        if not isinstance(tree, dict):
            raise GitHubSetupError("GitHub setup response did not include a tree")
        tree_sha = tree.get("sha")
        if not isinstance(tree_sha, str) or not tree_sha:
            raise GitHubSetupError("GitHub setup response did not include a tree")
        commit = self._request_json(
            "POST",
            f"/repos/{repository}/git/commits",
            installation_token=installation_token,
            body={
                "message": SETUP_COMMIT_MESSAGE,
                "tree": tree_sha,
                "parents": [base_sha],
            },
        )
        if not isinstance(commit, dict):
            raise GitHubSetupError("GitHub setup response did not include a commit")
        commit_sha = commit.get("sha")
        if not isinstance(commit_sha, str) or not commit_sha:
            raise GitHubSetupError("GitHub setup response did not include a commit")
        ref = f"refs/heads/{branch}"
        status, _ = self._open(
            "POST",
            f"/repos/{repository}/git/refs",
            installation_token=installation_token,
            body={"ref": ref, "sha": commit_sha},
        )
        if status == 422:
            return False
        if status < 200 or status >= 300:
            self._raise_for_status(status)
        return True

    def list_pull_requests(
        self,
        *,
        repository: str,
        installation_token: str,
        head_branch: str,
    ) -> Sequence[dict[str, object]]:
        owner = repository.split("/", 1)[0]
        query = urlencode({"head": f"{owner}:{head_branch}", "state": "open"})
        data = self._request_json(
            "GET",
            f"/repos/{repository}/pulls?{query}",
            installation_token=installation_token,
        )
        if not isinstance(data, list):
            raise GitHubSetupError(
                "GitHub setup response did not include a pull request list"
            )
        return [item for item in data if isinstance(item, dict)]

    def create_pull_request(
        self,
        *,
        repository: str,
        installation_token: str,
        base_branch: str,
        head_branch: str,
        title: str,
        body: str,
    ) -> dict[str, object]:
        data = self._request_json(
            "POST",
            f"/repos/{repository}/pulls",
            installation_token=installation_token,
            body={
                "title": title,
                "head": head_branch,
                "base": base_branch,
                "body": body,
            },
        )
        if not isinstance(data, dict):
            raise GitHubSetupError(
                "GitHub setup response did not include a pull request"
            )
        return data

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        installation_token: str,
        body: dict[str, object] | None = None,
    ) -> Any:
        status, raw = self._open(
            method,
            path,
            installation_token=installation_token,
            body=body,
        )
        if status < 200 or status >= 300:
            self._raise_for_status(status)
        if not raw:
            return None
        try:
            text = bytes(raw).decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise GitHubSetupError("GitHub setup response was not valid UTF-8") from exc
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise GitHubSetupError("GitHub setup response was invalid JSON") from exc

    def _open(
        self,
        method: str,
        path: str,
        *,
        installation_token: str,
        body: dict[str, object] | None = None,
    ) -> tuple[int, bytes]:
        url = f"{self.api_url}{path}"
        payload = None
        if body is not None:
            payload = json.dumps(body, separators=(",", ":")).encode("utf-8")
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {installation_token}",
            "User-Agent": "ReviewSensei-GitHub-App/1.0 (+https://reviewsensei.dev)",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if payload is not None:
            headers["Content-Type"] = "application/json"
        request = Request(url, data=payload, headers=headers, method=method)
        try:
            with self.opener(request, timeout=self.timeout) as response:
                raw = response.read(MAX_SETUP_RESPONSE_BYTES + 1)
                if not isinstance(raw, (bytes, bytearray)):
                    raise GitHubSetupError("GitHub setup response was invalid")
                if len(raw) > MAX_SETUP_RESPONSE_BYTES:
                    raise GitHubSetupError(
                        "GitHub setup response exceeded the configured size limit"
                    )
                status = int(getattr(response, "status", 200))
                return status, bytes(raw)
        except HTTPError as exc:
            raw = self._read_bounded_http_error_body(exc)
            return exc.code, raw.encode("utf-8")
        except (URLError, TimeoutError) as exc:
            raise GitHubSetupTransientError("GitHub setup request failed") from exc
        except OSError as exc:
            if "timed out" in str(exc).lower():
                raise GitHubSetupTransientError(
                    "GitHub setup request timed out"
                ) from exc
            raise GitHubSetupTransientError("GitHub setup request failed") from exc

    def _raise_for_status(self, status: int) -> None:
        if status == 404:
            raise GitHubSetupError("GitHub setup target was not found")
        if status in (401, 403):
            raise GitHubSetupError("GitHub setup lacks the requested permission")
        if status == 429 or status >= 500:
            raise GitHubSetupTransientError("GitHub setup request failed temporarily")
        raise GitHubSetupError("GitHub setup request was rejected")

    def _read_bounded_http_error_body(self, exc: HTTPError) -> str:
        try:
            body = exc.read(MAX_SETUP_RESPONSE_BYTES + 1)
            if isinstance(body, (bytes, bytearray)):
                return bytes(body)[:MAX_SETUP_RESPONSE_BYTES].decode(
                    "utf-8", errors="replace"
                )
        except OSError:
            pass
        return ""


@dataclass(frozen=True)
class SetupPullRequestResult:
    """Outcome for one repository setup attempt."""

    repository: str
    status: str
    pull_request_number: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.repository, str) or not _is_repository_slug(
            self.repository
        ):
            raise GitHubSetupError("Setup result repository must be an owner/repo slug")
        if not self.status:
            raise GitHubSetupError("Setup result status must be non-empty")


class SetupPullRequestService:
    """Create one setup PR per newly selected repository, idempotently."""

    def __init__(
        self,
        transport: GitHubSetupTransport,
        *,
        plan_builder: SetupPlanBuilder | None = None,
    ) -> None:
        self.transport = transport
        self.plan_builder = plan_builder or SetupPlanBuilder()
        self._guard = threading.RLock()
        self._repository_locks: dict[tuple[str, str], threading.RLock] = {}

    def _repository_lock(self, repository: str, branch: str) -> threading.RLock:
        key = (repository, branch)
        with self._guard:
            return self._repository_locks.setdefault(key, threading.RLock())

    def ensure_setup_pull_requests(
        self,
        delivery: VerifiedDelivery,
        *,
        installation_token: str,
        repositories: Iterable[str] | None = None,
        permissions: dict[str, str] | None = None,
    ) -> list[SetupPullRequestResult]:
        if delivery.suspended:
            return []
        if delivery.event == "installation":
            if delivery.action not in {"created", "new_permissions_accepted"}:
                return []
            selected = self._selected_repositories(
                delivery=delivery,
                repositories=repositories,
            )
        elif delivery.event == "installation_repositories":
            if delivery.action != "added":
                return []
            selected = self._selected_repositories(
                delivery=delivery,
                repositories=repositories,
            )
        else:
            return []
        if permissions is None:
            permissions = delivery.permissions
        if not self._has_setup_permissions(permissions):
            return [
                SetupPullRequestResult(repository=repo, status="skipped_permissions")
                for repo in selected
            ]
        results: list[SetupPullRequestResult] = []
        for repository in selected:
            if not isinstance(repository, str) or not REPOSITORY_SLUG_PATTERN.fullmatch(
                repository
            ):
                raise GitHubSetupError("Setup repository must be an owner/repo slug")
            base_branch = self.transport.get_default_branch(
                repository=repository,
                installation_token=installation_token,
            )
            base_sha = self.transport.get_default_head_sha(
                repository=repository,
                installation_token=installation_token,
                base_branch=base_branch,
            )
            plan = self.plan_builder.build(
                repository,
                base_branch=base_branch,
                base_sha=base_sha,
            )
            with self._repository_lock(repository, plan.branch_name):
                setup_state = self._inspect_repository_setup(
                    repository=repository,
                    installation_token=installation_token,
                    base_branch=base_branch,
                    public_workflow_tag=self.plan_builder.public_workflow_tag,
                )
                if setup_state == "current":
                    results.append(
                        SetupPullRequestResult(
                            repository=repository,
                            status="skipped_current",
                        )
                    )
                    continue
                if setup_state == "unknown":
                    results.append(
                        SetupPullRequestResult(
                            repository=repository,
                            status="skipped_unknown_setup",
                        )
                    )
                    continue
                imported_configuration = self._import_legacy_configuration(
                    repository=repository,
                    installation_token=installation_token,
                    base_branch=base_branch,
                )
                if imported_configuration is not None:
                    plan = self.plan_builder.build(
                        repository,
                        base_branch=base_branch,
                        base_sha=base_sha,
                        imported_configuration=imported_configuration,
                    )
                branch_exists = self.transport.branch_exists(
                    repository=repository,
                    installation_token=installation_token,
                    branch=plan.branch_name,
                )
                if branch_exists:
                    branch_checker = getattr(
                        self.transport, "is_managed_setup_branch", None
                    )
                    if not callable(branch_checker) or not branch_checker(
                        repository=repository,
                        installation_token=installation_token,
                        branch=plan.branch_name,
                        base_sha=base_sha,
                        public_workflow_tag=self.plan_builder.public_workflow_tag,
                    ):
                        results.append(
                            SetupPullRequestResult(
                                repository=repository,
                                status="skipped_branch_conflict",
                            )
                        )
                        continue
                if not branch_exists:
                    created_branch = self.transport.create_or_update_branch(
                        repository=repository,
                        installation_token=installation_token,
                        base_branch=base_branch,
                        base_sha=base_sha,
                        branch=plan.branch_name,
                        files=plan.files,
                    )
                    if not created_branch:
                        branch_checker = getattr(
                            self.transport, "is_managed_setup_branch", None
                        )
                        if not callable(branch_checker) or not branch_checker(
                            repository=repository,
                            installation_token=installation_token,
                            branch=plan.branch_name,
                            base_sha=base_sha,
                            public_workflow_tag=self.plan_builder.public_workflow_tag,
                        ):
                            results.append(
                                SetupPullRequestResult(
                                    repository=repository,
                                    status="skipped_branch_conflict",
                                )
                            )
                            continue
                existing_after_branch = self._existing_pr_number(
                    self.transport.list_pull_requests(
                        repository=repository,
                        installation_token=installation_token,
                        head_branch=plan.branch_name,
                    )
                )
                if existing_after_branch is not None:
                    results.append(
                        SetupPullRequestResult(
                            repository=repository,
                            status="skipped_pull_request_exists",
                            pull_request_number=existing_after_branch,
                        )
                    )
                    continue
                created = self.transport.create_pull_request(
                    repository=repository,
                    installation_token=installation_token,
                    base_branch=base_branch,
                    head_branch=plan.branch_name,
                    title=plan.title,
                    body=plan.body,
                )
                number = created.get("number")
                if not isinstance(number, int):
                    raise GitHubSetupError(
                        "GitHub setup response did not include a pull request number"
                    )
                results.append(
                    SetupPullRequestResult(
                        repository=repository,
                        status="created",
                        pull_request_number=number,
                    )
                )
        return results

    def _inspect_repository_setup(
        self,
        *,
        repository: str,
        installation_token: str,
        base_branch: str,
        public_workflow_tag: str,
    ) -> str:
        """Classify known generated files on the default branch.

        Older test integrations may not implement the optional reader seam;
        those transports retain the original fresh-install behavior.
        """

        reader = getattr(self.transport, "get_repository_file", None)
        if not callable(reader):
            return "absent"
        files: dict[str, str | None] = {}
        for path in SETUP_FILE_PATHS:
            content = reader(
                repository=repository,
                installation_token=installation_token,
                base_branch=base_branch,
                path=path,
            )
            if content is not None and not isinstance(content, str):
                raise GitHubSetupError("GitHub setup file response was invalid")
            files[path] = content
        return _classify_setup_files(
            files,
            public_workflow_tag=public_workflow_tag,
        )

    def _import_legacy_configuration(
        self,
        *,
        repository: str,
        installation_token: str,
        base_branch: str,
    ) -> LegacySetupImport | None:
        """Return the one-time import of a retired operator configuration.

        Released generated bytes carry no operator intent beyond the packaged
        defaults, so those are left to the current minimal file; anything else
        at the retired location is translated once into the generated
        configuration instead of being dropped. The retired file itself is
        never rewritten or deleted here.
        """

        reader = getattr(self.transport, "get_repository_file", None)
        if not callable(reader):
            return None
        content = reader(
            repository=repository,
            installation_token=installation_token,
            base_branch=base_branch,
            path=LEGACY_CONFIG_PATH,
        )
        if content is not None and not isinstance(content, str):
            raise GitHubSetupError("GitHub setup file response was invalid")
        if content is None or _is_managed_legacy_configuration(content):
            return None
        return import_legacy_setup_configuration(content)

    @staticmethod
    def _existing_pr_number(existing_prs: Sequence[dict[str, object]]) -> int | None:
        existing = next(
            (pr for pr in existing_prs if isinstance(pr.get("number"), int)),
            None,
        )
        if existing is None:
            return None
        pr_number = existing["number"]
        if not isinstance(pr_number, int):
            raise GitHubSetupError(
                "GitHub setup response did not include a pull request number"
            )
        return pr_number

    @staticmethod
    def _selected_repositories(
        *,
        delivery: VerifiedDelivery,
        repositories: Iterable[str] | None,
    ) -> list[str]:
        selected = (
            list(repositories)
            if repositories is not None
            else list(delivery.repositories)
        )
        if delivery.repository and delivery.repository not in selected:
            selected.insert(0, delivery.repository)
        for repository in selected:
            if not isinstance(repository, str) or not _is_repository_slug(repository):
                raise GitHubSetupError("Setup repository must be an owner/repo slug")
        return selected

    @staticmethod
    def _has_setup_permissions(permissions: dict[str, str]) -> bool:
        if not isinstance(permissions, dict):
            return False
        normalized = {
            str(key).strip().lower().replace("-", "_"): str(value).strip().lower()
            for key, value in permissions.items()
        }
        return all(
            permission in normalized and normalized[permission] == "write"
            for permission in REQUIRED_SETUP_PERMISSIONS
        )


CALLER_CONTRACT_VERSION = "5.2"
LOCAL_TRIGGER_OVERRIDE_PATH = "src/review_sensei/hosting/github/trigger.py"

_CANONICAL_RUNS_ON_LINE = "    runs-on: ubuntu-latest"
_CANONICAL_CHECKOUT_LINE = (
    "        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1"
)
_STANDARD_WORKFLOW_BINDINGS = frozenset(
    {
        "_".join(("OLLAMA", "API", "KEY")),
        "_".join(("OPENROUTER", "API", "KEY")),
        "_".join(("OPENAI", "API", "KEY")),
    }
)


@dataclass(frozen=True)
class CallerDriftReport:
    """Structured inspection result for an installed caller workflow."""

    setup_version: int | None
    contract_version: str
    is_current: bool
    stale_sections: tuple[str, ...]
    recovery_inputs_enabled: bool
    customizations: dict[str, object]
    target_contract_version: str = CALLER_CONTRACT_VERSION

    def to_dict(self) -> dict[str, object]:
        return {
            "setup_version": self.setup_version,
            "contract_version": self.contract_version,
            "target_contract_version": self.target_contract_version,
            "is_current": self.is_current,
            "stale_sections": list(self.stale_sections),
            "recovery_inputs_enabled": self.recovery_inputs_enabled,
            "customizations": dict(self.customizations),
        }


@dataclass(frozen=True)
class TriggerOverrideDriftReport:
    """Structured inspection result for an optional local trigger.py override."""

    is_current: bool
    missing_capabilities: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "path": LOCAL_TRIGGER_OVERRIDE_PATH,
            "is_current": self.is_current,
            "missing_capabilities": list(self.missing_capabilities),
        }


def _caller_job_setting_bounds(
    lines: Sequence[str], *, setting: str, allow_inline: bool = False
) -> tuple[int, int] | None:
    suffix = r".*" if allow_inline else r"(?:#.*)?"
    starts = []
    for index, line in enumerate(lines):
        if not line.startswith(f"    {setting}:"):
            continue
        if not re.fullmatch(rf"    {re.escape(setting)}:[ \t]*{suffix}", line):
            raise GitHubSetupError(
                f"unsupported {setting} declaration; refusing lossy migration"
            )
        starts.append(index)
    if len(starts) > 1:
        raise GitHubSetupError(
            f"caller workflow defines multiple {setting} blocks; refusing ambiguous migration"
        )
    if not starts:
        return None
    start = starts[0] + 1
    end = start
    while end < len(lines):
        line = lines[end]
        if (
            line.strip()
            and not line.lstrip().startswith("#")
            and len(line) - len(line.lstrip(" ")) <= 4
        ):
            break
        end += 1
    return start, end


def _extract_caller_customizations(content: str) -> dict[str, object]:
    customizations: dict[str, object] = {}
    lines = content.splitlines()
    runs_on_bounds = _caller_job_setting_bounds(
        lines, setting="runs-on", allow_inline=True
    )
    if runs_on_bounds is not None:
        start, end = runs_on_bounds
        runs_on_full = "\n".join(lines[start - 1 : end])
        inline_value = lines[start - 1].split(":", 1)[1].strip()
        if inline_value.startswith("#"):
            inline_value = ""
        block_lines = lines[start:end]
        block_has_value = any(
            line.strip() and not line.lstrip().startswith("#") for line in block_lines
        )
        if not inline_value and not block_has_value:
            raise GitHubSetupError("caller workflow has an empty runs-on definition")
        if inline_value and block_has_value:
            raise GitHubSetupError(
                "caller workflow mixes inline and block runs-on values"
            )
        if block_has_value:
            for raw_line in block_lines:
                stripped = raw_line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                indent = len(raw_line) - len(raw_line.lstrip(" "))
                if indent == 6:
                    if not (
                        stripped.startswith("- ")
                        or stripped == "-"
                        or stripped.startswith("group:")
                        or stripped.startswith("labels:")
                    ):
                        raise GitHubSetupError(
                            f"unsupported runs-on block customization: {stripped}"
                        )
                elif indent > 6:
                    if not (stripped.startswith("- ") or stripped == "-"):
                        raise GitHubSetupError(
                            f"unsupported nested runs-on customization: {stripped}"
                        )
                else:
                    raise GitHubSetupError(
                        f"unsupported runs-on block indentation: {stripped}"
                    )
            customizations["runs_on"] = "\n".join(block_lines)
            customizations["runs_on_block"] = runs_on_full
        elif runs_on_full != _CANONICAL_RUNS_ON_LINE:
            if inline_value.startswith("{") and not inline_value.startswith("${{"):
                raise GitHubSetupError(
                    f"unsupported inline runs-on customization: {inline_value}"
                )
            customizations["runs_on"] = inline_value
            customizations["runs_on_block"] = runs_on_full
    checkout_match = re.search(
        r"(?m)^        uses:[ \t]*actions/checkout@[^\r\n]+$", content
    )
    if checkout_match is not None:
        checkout_line = checkout_match.group(0)
        if checkout_line != _CANONICAL_CHECKOUT_LINE:
            customizations["checkout_uses"] = checkout_line.split("uses:", 1)[1].strip()
    # This migration supports one explicit, plain job-level input mapping.
    # Refuse alternate key spellings/merges rather than missing a hidden with
    # mapping and silently replacing an operator's runner selection.
    if any(re.match(r"    (?:[\"'?!&]|<<:|with[ \t]+:)", line) for line in lines):
        raise GitHubSetupError(
            "unsupported caller with declaration; refusing migration"
        )
    input_bounds = _caller_job_setting_bounds(lines, setting="with")
    if input_bounds is not None:
        start, end = input_bounds
        seen: set[str] = set()
        for line in lines[start:end]:
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            entry = re.fullmatch(r"      ([A-Za-z0-9_]+):(?:[ \t]+(.*))?", line)
            if entry is None:
                raise GitHubSetupError(
                    "unsupported caller with mapping entry; refusing lossy migration"
                )
            key, raw_value = entry.groups()
            if key in seen:
                raise GitHubSetupError(f"ambiguous {key} input; refusing migration")
            seen.add(key)
            if key != "hosted_runner":
                continue
            value = (raw_value or "").strip()
            if not value or value.startswith(("#", ">", "|", "&", "*", "!", "[", "{")):
                raise GitHubSetupError(
                    "unsupported hosted_runner input; refusing lossy migration"
                )
            if (
                value.startswith("'")
                and re.fullmatch(r"'(?:[^']|'')*'[ \t]*(?:#.*)?", value) is None
            ) or (
                value.startswith('"')
                and re.fullmatch(r'"(?:[^"\\]|\\.)*"[ \t]*(?:#.*)?', value) is None
            ):
                raise GitHubSetupError(
                    "unsupported hosted_runner quoted value; refusing lossy migration"
                )
            customizations["hosted_runner_line"] = line
    mapping_bounds = _caller_job_setting_bounds(lines, setting="secrets")
    if mapping_bounds is not None:
        custom_job_lines: list[str] = []
        keep_value = False
        start, end = mapping_bounds
        for raw_line in lines[start:end]:
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                custom_job_lines.append(raw_line)
                continue
            entry = re.fullmatch(r"      ([A-Za-z0-9_]+):(?:[ \t].*)?", raw_line)
            if entry is not None:
                keep_value = entry.group(1) not in _STANDARD_WORKFLOW_BINDINGS
            elif not raw_line.startswith("        "):
                raise GitHubSetupError(
                    "unsupported secrets mapping customization; refusing lossy migration"
                )
            if keep_value:
                custom_job_lines.append(raw_line)
        if any(line.strip() for line in custom_job_lines):
            customizations["custom_job_lines"] = tuple(custom_job_lines)
    return customizations


_V6_CALLER_REF = f"{PUBLIC_REPOSITORY}/.github/workflows/review-sensei-v6.yml@"
_V6_CALLER_USES_RE = re.compile(
    rf"^[ \t]*(?:-[ \t]*)?uses:[ \t]*{re.escape(_V6_CALLER_REF)}",
    re.MULTILINE,
)
_V6_RECEIPT_HEADER = re.compile(
    r"\A# ReviewSensei v6 installation ID: [1-9][0-9]*\n"
    r"# ReviewSensei v6 repository ID: [1-9][0-9]*\n"
    r"# ReviewSensei v6 enrollment receipt: [A-Za-z0-9_-]{43}\n"
)


def _v6_caller() -> str:
    # Offline setup runs in third-party checkouts where review-sensei-v6.yml is absent;
    # workflow_sha256 against the signed v6 tag is verified by the Worker and migrate CLI,
    # while tests.test_v6_setup_contract verifies both digests against the repo source.
    fixtures = package_files("review_sensei_github").joinpath("fixtures")
    contract = json.loads(fixtures.joinpath("v6-setup-contract.json").read_bytes())
    if not isinstance(contract, dict):
        raise GitHubSetupError("v6_setup_caller_contract_mismatch")
    workflow_path = contract.get("workflow_path")
    workflow_sha256 = contract.get("workflow_sha256")
    caller_sha256 = contract.get("caller_sha256")
    if (
        not isinstance(workflow_path, str)
        or not workflow_path
        or workflow_path.startswith("/")
        or ".." in workflow_path.split("/")
        or not workflow_path.endswith((".yml", ".yaml"))
        or not isinstance(workflow_sha256, str)
        or not re.fullmatch(r"[0-9a-f]{64}", workflow_sha256)
        or not isinstance(caller_sha256, str)
        or not re.fullmatch(r"[0-9a-f]{64}", caller_sha256)
    ):
        raise GitHubSetupError("v6_setup_caller_contract_mismatch")
    caller = fixtures.joinpath("v6-caller.yml").read_bytes()
    if hashlib.sha256(caller).hexdigest() != caller_sha256:
        raise GitHubSetupError("v6_setup_caller_contract_mismatch")
    caller_text = caller.decode("utf-8")
    if f"    uses: {PUBLIC_REPOSITORY}/{workflow_path}@v6\n" not in caller_text:
        raise GitHubSetupError("v6_setup_caller_contract_mismatch")
    return caller_text


def _v6_channel_caller(tag: str) -> str:
    caller = _v6_caller()
    if tag == "v6-stable":
        return caller.replace(
            f"{_V6_CALLER_REF}v6\n", f"{_V6_CALLER_REF}v6-stable\n", 1
        )
    return caller


def _v6_runner_selection_requires_manual_migration(content: str) -> bool:
    # The released v4 switch applied only to the caller's trigger resolver.
    # V6's hosted_runner applies to both planning and credential-bearing review.
    refs = list(PUBLIC_WORKFLOW_TAG_REFERENCE_PATTERN.finditer(content))
    if len(refs) != 1:
        return False
    try:
        return content == _released_runner_switch_v4_workflow(refs[0].group("tag"))
    except GitHubSetupError:
        return False


def _is_managed_v6_predecessor(content: str) -> bool:
    return (
        _looks_like_managed_v5_setup(WORKFLOW_PATH, content)
        or _looks_like_managed_v4_setup(WORKFLOW_PATH, content)
        or _looks_like_managed_v3_setup(WORKFLOW_PATH, content)
        or _looks_like_legacy_setup(WORKFLOW_PATH, content)
    )


def inspect_installed_caller_drift(
    content: str,
    *,
    public_workflow_tag: str = DEFAULT_PUBLIC_WORKFLOW_TAG,
) -> CallerDriftReport:
    """Inspect an installed caller workflow for stale sections and customizations."""

    _validate_public_workflow_tag(public_workflow_tag)
    setup_version = _setup_marker_version(content)
    caller = _V6_RECEIPT_HEADER.sub("", content, count=1)
    if caller == _v6_caller() or (
        caller == content and caller == _v6_channel_caller("v6-stable")
    ):
        return CallerDriftReport(
            setup_version=setup_version,
            contract_version="v6",
            target_contract_version="v6",
            is_current=True,
            stale_sections=(),
            recovery_inputs_enabled=False,
            customizations={},
        )
    if (
        _V6_CALLER_USES_RE.search(content) is not None
        or _V6_RECEIPT_HEADER.match(content) is not None
    ):
        return CallerDriftReport(
            setup_version=setup_version,
            contract_version="unknown",
            target_contract_version="v6",
            is_current=False,
            stale_sections=("v6_caller",),
            recovery_inputs_enabled=False,
            customizations={},
        )
    if public_workflow_tag in (
        "v6",
        "v6-stable",
    ) and _v6_runner_selection_requires_manual_migration(content):
        return CallerDriftReport(
            setup_version=setup_version,
            contract_version="legacy",
            target_contract_version="v6",
            is_current=False,
            stale_sections=("hosted_runner_scope",),
            recovery_inputs_enabled=False,
            customizations={},
        )
    stale: list[str] = []

    if (
        "github.event_name == 'pull_request_review_comment'" not in content
        or "bot skipped" not in content
    ):
        stale.append("run_name")

    issue_guard_ok = (
        "github.event_name == 'issue_comment'" in content
        and "contains(github.event.comment.body, '@reviewsensei')" in content
        and "contains(github.event.comment.body, '@sensei')" in content
    )
    if not issue_guard_ok:
        stale.append("issue_comment_guard_alias")

    inline_guard_ok = (
        "github.event_name == 'pull_request_review_comment'" in content
        and content.count("contains(github.event.comment.body, '@reviewsensei')") >= 2
        and content.count("contains(github.event.comment.body, '@sensei')") >= 2
    )
    if not inline_guard_ok:
        stale.append("inline_comment_guard_alias")

    if content.count("github.event.comment.user.type != 'Bot'") < 2:
        stale.append("bot_loop_guard")

    if (
        content.count("github.event.comment.author_association == 'OWNER'") < 2
        or content.count("github.event.comment.author_association == 'MEMBER'") < 2
        or content.count("github.event.comment.author_association == 'COLLABORATOR'")
        < 2
    ):
        stale.append("actor_association_guard")

    if (
        r'rescan = re.compile(r"\A(?:@sensei|(?ai:@reviewsensei))[ \t]+' not in content
        or "match = rescan.fullmatch(comment_body)" not in content
    ):
        stale.append("standalone_rescan_parser")

    if (
        "remaining.fullmatch(comment_body)" not in content
        or "review_remaining:" not in content
    ):
        stale.append("remaining_coverage_routing")

    if (
        r're.search(r"\A@(?:(?ai:reviewsensei)|sensei)[ \t]+' not in content
        or "accept-coverage-uncertainty" not in content
        or "override[ \\t]+" not in content
    ):
        stale.append("standalone_command_prefilter")

    recovery_inputs_enabled = (
        "recover_publication:" in content
        and "recovery_policy_commit:" in content
        and "recovery_expected_head:" in content
    )
    customizations = _extract_caller_customizations(content)
    if setup_version is None or setup_version < SETUP_VERSION:
        contract_version = "legacy"
    elif not stale:
        contract_version = CALLER_CONTRACT_VERSION
    elif "issue_comment_guard_alias" in stale or "inline_comment_guard_alias" in stale:
        contract_version = "5.0"
    else:
        contract_version = "5.1"

    if public_workflow_tag in ("v6", "v6-stable") and _is_managed_v6_predecessor(
        content
    ):
        return CallerDriftReport(
            setup_version=setup_version,
            contract_version=contract_version,
            target_contract_version="v6",
            is_current=False,
            stale_sections=tuple(stale) if stale else ("v6_caller",),
            recovery_inputs_enabled=recovery_inputs_enabled,
            customizations=customizations,
        )

    return CallerDriftReport(
        setup_version=setup_version,
        contract_version=contract_version,
        is_current=(
            setup_version == SETUP_VERSION
            and not stale
            and public_workflow_tag not in ("v6", "v6-stable")
        ),
        stale_sections=tuple(stale),
        recovery_inputs_enabled=recovery_inputs_enabled,
        customizations=customizations,
    )


def migrate_caller_preserving_customizations(
    content: str,
    *,
    public_workflow_tag: str = DEFAULT_PUBLIC_WORKFLOW_TAG,
    include_recovery_inputs: bool | None = None,
) -> tuple[str, str]:
    """Migrate an installed caller while preserving runner, checkout, and secret pins."""

    drift = inspect_installed_caller_drift(
        content, public_workflow_tag=public_workflow_tag
    )
    if (
        public_workflow_tag in ("v6", "v6-stable")
        or drift.target_contract_version == "v6"
    ):
        if drift.target_contract_version == "v6" and drift.is_current:
            return content, ""
        if "hosted_runner_scope" in drift.stale_sections:
            raise GitHubSetupError(
                "v6_setup_runner_selection_requires_manual_migration: review "
                "which runner is trusted for v6 hosted jobs and set with.hosted_runner"
            )
        if public_workflow_tag not in (
            "v6",
            "v6-stable",
        ) or not _is_managed_v6_predecessor(content):
            raise GitHubSetupError(
                "unrecognized caller; v6 migration requires an exact managed workflow"
            )
        target = _v6_channel_caller(public_workflow_tag)
        return target, _caller_diff(content, target)
    if _caller_job_setting_bounds(content.splitlines(), setting="with") is None:
        raise GitHubSetupError(
            "caller has no supported with mapping; refusing migration"
        )
    use_recovery = (
        drift.recovery_inputs_enabled
        if include_recovery_inputs is None
        else include_recovery_inputs
    )
    target = (
        _prepared_recovery_workflow(public_workflow_tag)
        if use_recovery
        else _tagged_workflow(public_workflow_tag)
    )
    runs_on_block = drift.customizations.get("runs_on_block")
    runs_on = drift.customizations.get("runs_on")
    if isinstance(runs_on_block, str) and runs_on_block:
        target = target.replace(
            _CANONICAL_RUNS_ON_LINE,
            runs_on_block,
            1,
        )
    elif isinstance(runs_on, str) and runs_on:
        replacement = (
            f"    runs-on:\n{runs_on}"
            if "\n" in runs_on or runs_on.startswith(" ")
            else f"    runs-on: {runs_on}"
        )
        target = target.replace(
            _CANONICAL_RUNS_ON_LINE,
            replacement,
            1,
        )
    checkout_uses = drift.customizations.get("checkout_uses")
    if isinstance(checkout_uses, str) and checkout_uses:
        target = target.replace(
            _CANONICAL_CHECKOUT_LINE,
            f"        uses: {checkout_uses}",
            1,
        )
    hosted_runner_line = drift.customizations.get("hosted_runner_line")
    if isinstance(hosted_runner_line, str) and hosted_runner_line:
        target = re.sub(
            r"(?m)^    with:$",
            lambda match: match.group(0) + "\n" + hosted_runner_line,
            target,
            count=1,
        )
    custom_job_lines = drift.customizations.get("custom_job_lines")
    if isinstance(custom_job_lines, tuple) and custom_job_lines:
        target_lines = target.splitlines()
        target_bounds = _caller_job_setting_bounds(target_lines, setting="secrets")
        if target_bounds is None:
            raise GitHubSetupError("current caller has no secrets mapping")
        target_lines[target_bounds[1] : target_bounds[1]] = [
            str(line) for line in custom_job_lines
        ]
        target = "\n".join(target_lines) + "\n"

    return target, _caller_diff(content, target)


def _caller_diff(content: str, target: str) -> str:
    import difflib

    return "".join(
        difflib.unified_diff(
            content.splitlines(keepends=True),
            target.splitlines(keepends=True),
            fromfile=f"a/{WORKFLOW_PATH}",
            tofile=f"b/{WORKFLOW_PATH}",
        )
    )


def inspect_local_trigger_override(content: str) -> TriggerOverrideDriftReport:
    """Inspect an optional local trigger.py override that takes precedence over caller fallback."""

    missing: list[str] = []
    if "(?ai:@reviewsensei)" not in content or "@sensei" not in content:
        missing.append("dual_handle_alias")
    if (
        r"\A(?:@sensei|(?ai:@reviewsensei))[ \t]+" not in content
        or "_RESCAN_COMMAND.fullmatch(body.strip())" in content
    ):
        missing.append("standalone_anchored_rescan")
    if (
        r"\A@(?:(?ai:reviewsensei)|sensei)[ \t]+" not in content
        and r"\A(?:@sensei|(?ai:@reviewsensei))(?=[ \t]+)" not in content
    ) or "(?m)(?<!\\S)" in content:
        missing.append("standalone_anchored_command_prefilter")
    if "accept-coverage-uncertainty" not in content:
        missing.append("accept_coverage_uncertainty_routing")
    override_branch_ok = (
        re.search(
            r"override\[ \\t\]\+\(\?:\(\?:rs-\)\?\[a-f0-9\]\{6,64\}\)"
            r"\(\?:\(\?:\[ \\t\]\*,\[ \\t\]\*\|\[\s\\t\]\+\|\[ \\t\]\+\)\(\?:rs-\)\?\[a-f0-9\]\{6,64\}\)\{0,99\}",
            content,
        )
        is not None
        or r"override[ \t]+(?:(?:rs-)?[a-f0-9]{6,64})(?:(?:[ \t]*,[ \t]*|[ \t]+)(?:rs-)?[a-f0-9]{6,64}){0,99}"
        in content
    )
    acceptable_risk_branch_ok = (
        r"(?:(?:rs-)?[a-f0-9]{6,64})(?:(?:[ \t]*,[ \t]*|[ \t]+)(?:rs-)?[a-f0-9]{6,64}){0,99}[ \t]+(?:is|are)[ \t]+acceptable[ \t]+risk"
        in content
    )
    if not (override_branch_ok and acceptable_risk_branch_ok) or "{0,9}" in content:
        missing.append("batch_override_routing")
    limit_defined = (
        re.search(
            r"^_MAINTAINER_COMMAND_BODY_LIMIT\s*=\s*16384\b",
            content,
            re.MULTILINE,
        )
        is not None
    )
    guard_uses_limit = (
        re.search(
            r"def _is_maintainer_command\b.*?len\(body\.encode\(\"utf-8\"\)\)\s*>\s*_MAINTAINER_COMMAND_BODY_LIMIT\b",
            content,
            re.DOTALL,
        )
        is not None
    )
    resolve_uses_limit = (
        re.search(
            r"def resolve_issue_comment\b.*?len\(body\.encode\(\"utf-8\"\)\)\s*<=\s*_MAINTAINER_COMMAND_BODY_LIMIT\b.*?_is_maintainer_command\(body\)",
            content,
            re.DOTALL,
        )
        is not None
    )
    if not (limit_defined and guard_uses_limit and resolve_uses_limit):
        missing.append("maintainer_command_body_limit_16384")
    return TriggerOverrideDriftReport(
        is_current=not missing,
        missing_capabilities=tuple(missing),
    )
