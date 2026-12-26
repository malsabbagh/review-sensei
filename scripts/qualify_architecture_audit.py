"""Black-box installed audit qualification. Only synthetic policies are approved."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import runpy
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "tests/fixtures/architecture/v1"
FIXTURE = runpy.run_path(str(VECTORS / "repositories.py"))
git = FIXTURE["run"]


def digest(obj):
    return hashlib.sha256(
        json.dumps(
            obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode()
    ).hexdigest()


def load(name):
    return json.loads((VECTORS / (name + ".json")).read_bytes())


def verify(condition, label):
    if not condition:
        raise ValueError("qualification failed: " + label)


def qualify(executable: Path, output: Path, source: str):
    verify(
        re.fullmatch("[a-f0-9]{40}", source)
        and git(ROOT, "rev-parse", source + "^{commit}") == source,
        "exact source commit",
    )
    output.mkdir(parents=True)
    env = {
        k: v
        for k, v in os.environ.items()
        if k in {"PATH", "SYSTEMROOT", "HOME", "TMPDIR", "TEMP", "TMP", "LANG"}
    }
    env["PYTHONNOUSERSITE"] = "1"

    def invoke(*args):
        return subprocess.check_output(
            [str(executable), *args], env=env, cwd=output, timeout=180
        )

    version = invoke("--version").decode().strip()
    manifest = dict(
        version=version,
        tool_sha256=hashlib.sha256(executable.read_bytes()).hexdigest(),
        cases={},
    )

    def audit(name, q, roots, extra=(), planning=False):
        verify(name not in manifest["cases"], "duplicate qualification case")
        path = output / (name + ".request.json")
        path.write_text(
            json.dumps(q, sort_keys=True, indent=2) + "\n", encoding="utf-8"
        )
        args = ["architecture-audit", "--request", str(path)]
        if q["baseline"]:
            args += ["--approved-baseline", q["baseline_digest"]]
        for repo, root in roots.items():
            args.extend(["--repo", f"{repo}={root}"])
        receipt = output / (name + ".execution.json")
        args += ["--plan"] if planning else ["--receipt", str(receipt)]
        raw = invoke(*args, *extra)
        result = json.loads(raw)
        (output / (name + ".json")).write_bytes(raw)
        if not planning:
            verify(result["request_digest"] == digest(q), name)
            verify(
                result["report_digest"]
                == digest({k: v for k, v in result.items() if k != "report_digest"}),
                name,
            )
            runtime = json.loads(receipt.read_bytes())
            verify(
                runtime["provider_calls"] == 0
                and runtime["report_digest"] == result["report_digest"],
                name,
            )
            manifest["cases"][name] = dict(
                sha256=hashlib.sha256(raw).hexdigest(),
                request_digest=digest(q),
                report_digest=result["report_digest"],
                conclusion=result["conclusion"],
                execution=result["execution"],
                coverage=len(result["coverage"]),
            )
            print(name, result["conclusion"], len(result["findings"]), flush=True)
        return result

    with tempfile.TemporaryDirectory() as temp:
        tmp = Path(temp)
        demo = tmp / "demo"
        FIXTURE["build"](demo)
        roots = {"app": demo / "app"}
        for case in (
            "clean",
            "drift",
            "absent",
            "partial",
            "before",
            "expiry",
            "renamed",
            "boundary",
        ):
            bindings = {**roots, "peer": demo / "peer"} if case == "boundary" else roots
            r = audit(case, load(case + ".request"), bindings)
            verify(r == load(case + ".report"), case)
        cache = ["--cache", str(tmp / "cache")]
        q = load("before.request")
        q["mode"] = "incremental"
        audit("seed", q, roots, cache)
        q["evaluated_at"] = load("expiry.request")["evaluated_at"]
        warm = audit("restart", q, roots, cache)
        verify(
            json.loads((output / "restart.execution.json").read_bytes())["work"][0][
                "reused"
            ],
            "reuse",
        )
        verify(
            warm == audit("sweep", q, roots, [*cache, "--full"])
            and warm["conclusion"] == "drift",
            "expiry parity",
        )
        changes = {
            f"{a}/entry.py": f"import {b}.entry\n".encode()
            for a, b in zip("abc", "bca")
        }
        changes.update({f"{x}/__init__.py": b"" for x in "abc"})
        changes.update({"unknown.rs": b"", "vendor/skipped.py": b""})
        q["snapshot"] = [FIXTURE["commit"](roots["app"], changes, "cycle")]
        q["baseline"]["exceptions"] = []
        q["baseline"]["modules"] = [
            dict(repo_id="app", module_id="other", paths=["unknown.rs"])
        ]
        q["baseline"]["rules"][0].update(
            kind="no_cycles", target="", scope=["[abc]/entry.py"], expected="No cycles"
        )
        q["baseline_digest"] = digest(q["baseline"])
        plan = audit("plan", q, roots, ["--max-bytes", "512"], True)
        verify(
            len(plan["batches"]) >= 3
            and plan["totals"]["excluded"]
            and plan["totals"]["unknown"],
            "plan",
        )
        cycle = audit("cycle", q, roots, ["--max-bytes", "512"])
        verify(
            cycle["conclusion"] == "drift"
            and len(cycle["findings"][0]["evidence"]) == 3,
            "cycle",
        )
        # A private scratch object database references the real checkout read-only.
        # Only this temporary index and object store receive the planted child.
        repo = tmp / "app"
        repo.mkdir()
        git(repo, "init", "-q", "--object-format=sha1")
        objects = Path(
            git(ROOT, "rev-parse", "--path-format=absolute", "--git-path", "objects")
        )
        (repo / ".git/objects/info/alternates").write_text(objects.as_posix() + "\n")
        git(repo, "read-tree", source)
        policy = "docs/architecture/rules/core-boundaries-and-contracts.md"

        def read_source(path):
            return subprocess.check_output(
                ["git", "-C", str(repo), "show", source + ":" + path]
            )

        q = load("clean.request")
        scope = [
            f"src/review_sensei/{name}.py"
            for name in (
                "models",
                "diff",
                "service",
                "stages",
                "coverage",
                "planning",
                "baseline",
            )
        ]
        q["baseline"]["rules"][0].update(
            scope=scope,
            target="openai",
            expected="Core must not import the concrete OpenAI SDK.",
            document=dict(
                repo_id="app",
                commit=source,
                path=policy,
                sha256=hashlib.sha256(read_source(policy)).hexdigest(),
            ),
        )
        q["baseline_digest"] = digest(q["baseline"])
        q["snapshot"] = [
            dict(repo_id="app", commit=source, tree=git(repo, "write-tree"))
        ]
        clean = audit("first-party", q, {"app": repo})
        verify(
            clean["conclusion"] == "aligned" and len(clean["coverage"]) == len(scope),
            "clean core",
        )
        file = repo / scope[0]
        file.parent.mkdir(parents=True)
        data = read_source(scope[0]) + b"\nimport openai\n"
        file.write_bytes(data)
        git(repo, "add", "--", scope[0])
        tree = git(repo, "write-tree")
        child = git(
            repo, "commit-tree", tree, "-p", source, "-m", "synthetic forbidden import"
        )
        q["snapshot"] = [dict(repo_id="app", commit=child, tree=tree)]
        planted = audit("planted", q, {"app": repo})
        verify(
            planted["conclusion"] == "drift" and len(planted["findings"]) == 1,
            "planted SDK",
        )
        anchor = planted["findings"][0]["evidence"][0]
        verify(
            anchor["path"] == scope[0]
            and anchor["line"] == data.count(b"\n")
            and anchor["blob"] == git(repo, "rev-parse", child + ":" + scope[0]),
            "planted anchor",
        )
    (output / "qualification.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--executable", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--source", required=True)
    args = parser.parse_args()
    qualify(args.executable.resolve(), args.output.resolve(), args.source)
