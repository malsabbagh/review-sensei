#!/usr/bin/env bash
# Called only with a source tree resolved from the trusted reusable workflow.
set -euo pipefail

if [[ "$#" != 4 ]]; then
  echo "Stable runner requires a source commit, checkout, runtime venv, and staging path" >&2
  exit 2
fi
source_commit="$1"
checkout="$2"
runtime="$3"
staging="$4"

# Keep verifier dependencies out of the runtime environment. Binary-only also
# precludes dependency source builds in the stable channel.
verifier_dir="${staging}-verifier"
python -I -m venv "$verifier_dir"
verifier="$verifier_dir/bin/python"
"$verifier" -I -m pip --isolated install --disable-pip-version-check \
  --only-binary=:all: --index-url https://pypi.org/simple \
  -r "$checkout/requirements/major-tag-validation.txt"
"$verifier" -E -s "$checkout/scripts/install_v6_stable_wheels.py" \
  --source "$source_commit" --checkout "$checkout" --output "$staging"

mapfile -t verified_wheels < "$staging/verified-wheel-urls.txt"
if [[ "${#verified_wheels[@]}" != 2 ]]; then
  echo "Stable runner requires exactly two verified wheel URLs" >&2
  exit 1
fi
python -I -m venv "$runtime"
"$runtime/bin/python" -I -m pip --isolated install --disable-pip-version-check \
  --only-binary=:all: --index-url https://pypi.org/simple \
  "${verified_wheels[@]}"
"$runtime/bin/python" -I -m pip check
