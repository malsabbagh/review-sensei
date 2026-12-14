"""Run the checkout's synthetic PR fixtures against both installed wheels."""

from __future__ import annotations

import importlib.metadata
import importlib.util
import os
import runpy
import sys
import sysconfig
import unittest
from importlib import import_module
from pathlib import Path
from unittest.mock import patch


def main() -> None:
    if not sys.flags.isolated:
        raise SystemExit("Use the wheel venv's python -I to isolate the qualification.")
    if os.name != "posix":
        raise SystemExit("This qualification runs the POSIX wheel console script.")
    if sys.prefix == sys.base_prefix:
        raise SystemExit("Run qualification with the candidate wheel venv's Python.")

    site_packages = Path(sysconfig.get_path("purelib")).resolve()
    script = Path(sysconfig.get_path("scripts")) / "review-sensei-github"
    for name in ("review_sensei", "review_sensei_github"):
        dist = importlib.metadata.distribution(name)
        recorded = {dist.locate_file(item).resolve() for item in dist.files or ()}
        package = Path(import_module(name).__file__).resolve()
        if package not in recorded or not package.is_relative_to(site_packages):
            raise SystemExit(f"{name} must come from a wheel installed in this venv")
        if name == "review_sensei_github" and script.resolve() not in recorded:
            raise SystemExit("The installed GitHub wheel must own the console script")

    # Load only the fixture package from this checkout. Its parent, cwd and the
    # two product src directories need never be import roots for qualification.
    fixtures = Path(__file__).resolve().parents[1] / "tests"
    spec = importlib.util.spec_from_file_location("tests", fixtures / "__init__.py")
    if spec is None or spec.loader is None:
        raise SystemExit(f"Missing checkout test harness at {fixtures}")
    harness = importlib.util.module_from_spec(spec)
    sys.modules["tests"] = harness
    spec.loader.exec_module(harness)
    wave2b = import_module("tests.github.test_v6_wave2b_integration")
    cases = import_module("tests.github.test_v6_prior_disposition_delivery")
    for fixture in (
        wave2b,
        cases,
        import_module("tests.github.test_v6_one_writer_runner"),
    ):
        if not Path(fixture.__file__).resolve().is_relative_to(fixtures):
            raise SystemExit(
                f"{fixture.__name__} must come from the checkout test harness"
            )

    def console(argv):
        with patch.object(sys, "argv", [str(script), *argv]):
            try:
                runpy.run_path(str(script), run_name="__main__")
            except SystemExit as exc:
                return exc.code
        return 0

    with patch.object(wave2b, "github_cli", console):
        unittest.main(
            module=cases,
            defaultTest=(
                "OllamaFindingEquivalenceTests",
                "SystemOneFindingEquivalenceTests",
                "CloudOllamaFindingEquivalenceTests",
                "OpenAIFindingEquivalenceTests",
            ),
        )


if __name__ == "__main__":
    main()
