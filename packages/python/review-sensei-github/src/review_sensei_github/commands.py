"""Explicit compatibility exports for normally imported hosted commands."""

from .command_bodies import (
    _collaborator_permission as lookup_collaborator_permission,
)
from .command_bodies import (
    _host_plan_parser as host_plan_parser,
)
from .command_bodies import (
    hosted_package_version as hosted_package_version,
)
from .command_bodies import (
    report_broker_failure as report_broker_failure,
)
from .command_bodies import (
    resolve_hosted_openrouter_parser as resolve_hosted_openrouter_parser,
)
from .command_bodies import (
    run_host_plan as run_host_plan,
)

__all__ = [
    "hosted_package_version",
    "report_broker_failure",
    "run_host_plan",
    "resolve_hosted_openrouter_parser",
    "host_plan_parser",
    "lookup_collaborator_permission",
]


from review_sensei.source_registry import seal_module as _seal_original_source  # noqa: E402

_seal_original_source()
