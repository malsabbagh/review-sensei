"""CLI projection of an existing private native dispatch checkpoint."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from ..core_snapshot import read_snapshot_file, read_snapshot_grant
from ..errors import ReviewInputError
from ..transport_intent import DispatchGrant, DispatchJournal
from ..workspace_checkpoint.local_session import prepare_native_evidence_binding
from ..workspace_checkpoint.timeline import inspect_native_dispatch


def inspect_transport(args: argparse.Namespace) -> int:
    try:
        roots = {}
        for value in args.repo:
            key, _, directory = value.partition("=")
            if not key or not directory or key in roots:
                raise ValueError("invalid repository binding")
            roots[key] = Path(directory)
        grant = DispatchGrant(**read_snapshot_grant(args.dispatch_grant))
        evidence = prepare_native_evidence_binding(
            snapshot=read_snapshot_file(args.snapshot),
            snapshot_grant=read_snapshot_grant(args.snapshot_grant),
            roots=roots,
            selection=read_snapshot_file(args.selection),
            selection_digest=args.selection_digest,
            approved_policy=args.approved_policy,
            request_digest=grant.packet_digest,
        )
        result = inspect_native_dispatch(DispatchJournal(args.journal), grant, evidence)
    except (OSError, ValueError, TypeError, RecursionError, ReviewInputError):
        result = dict(
            schema="review-sensei.private-dispatch-status/1",
            state="unverified",
            next_action="hold",
            authority="inspect_only",
        )
    print(json.dumps(result, sort_keys=True))
    return 2 if result["next_action"] == "hold" else 0
