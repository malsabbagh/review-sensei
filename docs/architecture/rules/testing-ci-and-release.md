# Testing, CI, and Release Boundaries

- **Deterministic CI gates (ADR 0009):** CI enforces `ruff check`, `ruff format --check`, `mypy`, `python -m compileall -q src`, branch coverage (`fail_under = 75`), Draft 2020-12 schema validation, and immutable 40-hex Action SHA pins under `.github/workflows/`.
- **Offline fixture evaluation (ADR 0012):** Unit tests and CI evaluation MUST stay offline using `FixtureProvider` or local loopback/in-memory transports (`tests/test_v6_*`); live model endpoints and paid provider calls are strictly CLI-gated and never run automatically in tests.
- **Distribution-safe & packaged verification (`tests/dist_safe/`, `tests/downstream/`):** Build wheel and sdist with exact SHA-256 digests and verify unpacked sdist/installed-wheel behavior outside the checkout. Packaged defaults (`src/review_sensei/default_categories/*.json`) MUST remain valid and safe for third-party repositories that do not contain ReviewSensei's internal `docs/architecture/rules/` files.
- **Release & npm launcher boundaries (ADR 0010, ADR 0031):**
  - `pyproject.toml` is the single canonical package metadata source; `setup.py` stays a metadata-free compatibility shim.
  - `packages/npm/cli/bin/review-sensei.js` selects one exact platform binary/package, validates its fixed in-package payload, and forwards `argv` to `review_sensei.cli:main`.
  - Releases are strictly version-forward: never move tags, overwrite tarballs, or mutate published release assets.
- **Test scope & schema integrity:** Test changes MUST assert exact expected behavior (provenance digests, frame ceilings, fail-closed exceptions) without relaxing limits, mocking away boundary checks, or skipping assertions.
