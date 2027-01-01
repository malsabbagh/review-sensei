#!/usr/bin/env bash
# Build on the oldest supported glibc and smoke-test in a clean consumer image.
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: $0 linux-arm64-gnu|linux-x64-gnu" >&2
  exit 2
fi

target=$1
case "$target" in
  linux-arm64-gnu) platform=linux/arm64 ;;
  linux-x64-gnu) platform=linux/amd64 ;;
  *) echo "unsupported Linux standalone target: $target" >&2; exit 2 ;;
esac

root=$(git rev-parse --show-toplevel)
# Docker publishes these official images to ECR Public as well as Docker Hub.
# Preserve the exact multi-platform digests and the Debian 12 ABI baseline.
build_image=public.ecr.aws/docker/library/python:3.11-bookworm@sha256:b99029c95d3d37fb1e4e76d287f7984373dca77c665885986e31b2c95260c13c
consumer_image=public.ecr.aws/docker/library/debian:12-slim@sha256:3783cc01769c7b2b1b83a5c5ad96c815348e28ed7da68e2e3687004faa906251

# Admit both images before spending time on a build. Each approved origin gets
# one attempt; the fallback is the official upstream with the identical digest.
# Smoke tests use only the admitted references and never pull implicitly.
pull_pinned_image() {
  local image=$1 fallback candidate
  if [[ ! "$image" =~ ^public\.ecr\.aws/docker/library/(python|debian)(:[A-Za-z0-9._-]+)?@sha256:[a-f0-9]{64}$ ]]; then
    echo "Unapproved or unpinned image reference: $image" >&2
    return 1
  fi
  fallback="docker.io/library/${image#public.ecr.aws/docker/library/}"
  for candidate in "$image" "$fallback"; do
    # Keep Docker diagnostics visible, but reserve stdout for the admitted ref.
    if docker pull --platform "$platform" "$candidate" >&2; then
      printf '%s\n' "$candidate"
      return 0
    fi
    if [[ "$candidate" == "$image" ]]; then
      echo "Trying approved upstream with the same digest: $fallback" >&2
    fi
  done
  echo "Pinned image admission failed after 2 approved origins: $image" >&2
  return 1
}

build_image=$(pull_pinned_image "$build_image")
consumer_image=$(pull_pinned_image "$consumer_image")

docker run --rm --pull never --platform "$platform" \
  --user "$(id -u):$(id -g)" \
  --volume "$root:/workspace" --workdir /workspace \
  --env "TARGET=$target" --env HOME=/tmp --env PYTHONPATH=/workspace/src \
  "$build_image" bash -euo pipefail -c '
    test "$(getconf GNU_LIBC_VERSION)" = "glibc 2.36"
    python -m venv /tmp/review-sensei-release-venv
    python_bin=/tmp/review-sensei-release-venv/bin/python
    "$python_bin" -m pip install --disable-pip-version-check .
    "$python_bin" -m pip install --disable-pip-version-check -r packaging/standalone/requirements.txt
    "$python_bin" scripts/build_standalone.py \
      --target "$TARGET" --output "dist/standalone/$TARGET"
    "$python_bin" scripts/standalone_smoke.py \
      --executable "dist/standalone/$TARGET/review-sensei/review-sensei" \
      --repository /workspace \
      --diff evaluation/v1/diffs/off-by-one.patch \
      --fixture-response evaluation/v1/responses/off-by-one.json \
      --base-ref "$(git rev-parse HEAD^)" \
      --head-ref "$(git rev-parse HEAD)"
  '

# No Python, Node, model credential, or network is available to this consumer.
docker run --rm --pull never --platform "$platform" --network none \
  --user "$(id -u):$(id -g)" \
  --volume "$root:/workspace:ro" --workdir /workspace \
  --env "TARGET=$target" --env HOME=/tmp \
  "$consumer_image" sh -eu -c '
    test "$(getconf GNU_LIBC_VERSION)" = "glibc 2.36"
    executable=/workspace/dist/standalone/$TARGET/review-sensei/review-sensei
    # The checkout carries its own .reviewsensei.yml policy, which must not
    # leak into the clean-consumer contract: run each review from an empty
    # directory with no configuration above it.
    scratch=$(mktemp -d /var/tmp/review-sensei-consumer-XXXXXX)
    cd "$scratch"
    "$executable" --version
    "$executable" plan \
      --diff /workspace/evaluation/v1/diffs/off-by-one.patch \
      --provider local-ollama --model smoke-local --json >/dev/null
    # The local review contract must hold with no host identity, no Python,
    # and no network: one required fix exits 1, and the same completed run
    # under the operational contract exits 0.
    set +e
    "$executable" --provider fixture \
      --fixture-response /workspace/tests/fixtures/standalone-smoke/blocking-review.json \
      --diff /workspace/tests/fixtures/standalone-smoke/blocking-review.patch \
      --no-learning-proposals --format markdown >/tmp/review.md
    review_status=$?
    "$executable" --provider fixture \
      --fixture-response /workspace/tests/fixtures/standalone-smoke/blocking-review.json \
      --diff /workspace/tests/fixtures/standalone-smoke/blocking-review.patch \
      --no-learning-proposals --exit-semantics operational >/dev/null
    operational_status=$?
    # One explicit persistent-local session must also start with no ledger or
    # artifact path supplied, storing its state under the platform default.
    "$executable" --provider fixture \
      --fixture-response /workspace/tests/fixtures/standalone-smoke/blocking-review.json \
      --diff /workspace/tests/fixtures/standalone-smoke/blocking-review.patch \
      --no-learning-proposals --local-session >/dev/null
    session_status=$?
    set -e
    test "$review_status" -eq 1 || { echo "local review exit $review_status" >&2; exit 1; }
    test "$operational_status" -eq 0 || { echo "operational exit $operational_status" >&2; exit 1; }
    test "$session_status" -eq 1 || { echo "local session exit $session_status" >&2; exit 1; }
    test -s /tmp/review.md
    find "$HOME" -name "*.json" -type f | grep -q . || \
      { echo "local session state was not stored" >&2; exit 1; }
  '
