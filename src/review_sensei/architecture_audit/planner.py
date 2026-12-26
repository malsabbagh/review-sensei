"""Partition contiguous UTF-8 byte ranges. Context never contributes coverage."""

from __future__ import annotations

from collections import Counter, defaultdict
from pathlib import Path

from ..primary_diff_planner import build_group_keys
from ..stages import load_review_categories_from_dir
from .contract import Record, canonical, digest, require
from .inventory import Inventory


def lens() -> tuple[str, ...]:
    catalog = load_review_categories_from_dir(
        Path(__file__).parents[1] / "default_categories"
    )
    return catalog.resolve(["architecture"])[0].focus


def frame(module: str, parts: list[Record], context: Record) -> bytes:
    return canonical(dict(module=module, primary=parts, context=context))


def partitions(inv: Inventory, paths: list[str], budget: int, context: Record):
    keys = build_group_keys(paths)
    groups = defaultdict(list)
    for path in sorted(paths, key=lambda p: (keys[p], p)):
        groups[inv.files[path].module].append(path)
    for module, items in sorted(groups.items()):
        batch: list[Record] = []
        for path in items:
            text = inv.files[path].text
            offset = start = 0
            line = 1
            while True:
                # Fit the whole remaining file first, then bisect by Unicode
                # scalar. Bound the trial even when the source is very large.
                left, right = -1, min(budget, len(text) - offset)
                while left < right:
                    count = (
                        right
                        if left == -1 and right == min(budget, len(text) - offset)
                        else (left + right + 1) // 2
                    )
                    chunk = text[offset : offset + count]
                    part: Record = dict(
                        path=path,
                        start=start,
                        end=start + len(chunk.encode()),
                        line=line,
                        text=chunk,
                    )
                    if len(frame(module, [*batch, part], context)) <= budget:
                        left = count
                        best = part
                    else:
                        right = count - 1
                if left <= 0 and (left < 0 or text):
                    if batch:
                        yield module, batch
                        batch = []
                        continue
                    raise ValueError("primary frame exceeds context")
                batch.append(best)
                offset += left
                start = best["end"]
                line += best["text"].count("\n")
                if offset == len(text):
                    break
                yield module, batch
                batch = []
        if batch:
            yield module, batch


def plan(q: Record, inv: Inventory, budget: int) -> Record:
    require(256 <= budget <= 262144, "invalid byte ceiling")
    batches = []
    paths = [p for p, s in inv.files.items() if not s.reason]
    for module, parts in partitions(inv, paths, budget, {}):
        batches.append(
            dict(
                module=module,
                bytes=len(frame(module, parts, {})),
                primary=[
                    {k: v for k, v in part.items() if k != "text"} for part in parts
                ],
            )
        )
    return dict(
        schema="architecture-plan/v1",
        request_digest=digest(q),
        inventory_digest=inv.identity,
        provider_calls=0,
        totals=dict(Counter(s.status for s in inv.files.values())),
        files=[s.describe() for s in inv.files.values()],
        gaps=inv.gaps,
        documents=[
            dict(
                sha256=r["document"]["sha256"],
                path=r["document"]["path"],
                admitted=bool(inv.documents[digest(r["document"])]),
            )
            for r in inv.rules.values()
        ],
        batches=batches,
        obligations=[
            dict(
                rule_id=rid,
                scope=p,
                kind="boundary"
                if inv.rules[rid]["kind"] in ("contract", "no_cycles")
                else "module",
            )
            for rid, p in inv.obligations
        ],
    )
