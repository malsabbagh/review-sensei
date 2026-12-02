# Installed v6: historical finding, approval and check replay

**2026-12-02 UTC.** Across three independent installations, only a verified
fix closed its original thread, an omitted blocker stayed open, a new
regression prevented approval, and the eligible head received an actual
GitHub-format `APPROVE` review in the simulated host. Replaying that same
head preserved the approval but created a second check. This is a local
acceptance result, not a live App sign-off for [#557](https://github.com/malsabbagh/review-sensei/issues/557)
or [#146](https://github.com/malsabbagh/review-sensei/issues/146).

## What ran

Each row below ran **11 jobs**: seven events on one disposable PR and two
two-event negative cases on separate PRs. Each event used a fresh planner
and a separate installed runner process, a real Git diff at an exact head,
and deterministic GitHub, coordinator and provider transports. Provider
counts below are calls to those fixtures; no live requests or credentials.

| Installation | Product and workflow source | SHA-256: core wheel / hosted wheel |
| --- | --- | --- |
| PyPI 0.9.1 / 0.3.36, previously downloaded registry wheels | `e959963efeeb1893235e4169455d24a5e1c86af6` | `be0f7ab49ccd680f95d9de07866fa6f7a2c8610796491f995244d79cde991b04` / `662f0d81124d9de53725bfca7c8783a1f6bbab1ff26d6fe63d8e5db1e483ff2b` |
| Locally built, signed `v6` at readback | `24cafe565fc90997309e8686579191b11ff64223` | `0ca99227c7369bdd8bda442fde358cf1ec21eb9752014b80ee603b27874321db` / `76641ebe0d96e0f8761bdec53e21ddc0be23366fa2f9680d03c3476ea3a078f9` |
| Locally built, `origin/main` at readback | `1c82b7b32ef52d97c6016d6e188cfd1feebda2cd` | `d516be9275bc443b7379e2bccd27e6c220b687f6f54ab9c7aa66a1b9f2e50100` / `03a6b7bd049d9539a3c4bde335e00389074bd3012e0e7de4ff506f61ffafd79e` |

The signed tag object `1160f0f8ba03206bebf78285fd0eddb2e106483c` verified
locally using the signer recorded in [the original #592 qualification](v6-0.9.1-pr-replay.md#source-and-released-artifacts).
Both local builds have the registry version numbers but are **not** the
registry artifacts. Each runner checked its import origin, selected archive
SHA-256, and installed bytes. For the two local builds it also compared the
entire runtime package directory against the selected Git commit. The
workflow run step came from that same commit. The old registry lane retains
its original content pins.

## What happened on the same seven jobs

All three baselines produced the same effects. All IDs below are fixture IDs,
not links to real GitHub objects.

| Event / consumer head | Review / verifier / decision calls | Native effects |
| --- | --- | --- |
| A and B found / `a877d8e` | 1 / 0 / 1 | Two blocking threads, failing check 110, no approval |
| Replay A+B | 0 / 0 / 0 | No new review or thread; **duplicate failing check 111** |
| A fixed, B omitted / `90f4973` | 1 / 1 / 0 | Only A (thread 107) resolved. B (108) remained open; failing check 120 |
| Replay A fix | 0 / 0 / 0 | No other writes; **duplicate failing check 121** |
| B fixed, independent regression D / `f35f26a` | 1 / 1 / 2 | B resolved; D got a new thread; failing check 131; no approval |
| D fixed, optional suggestion only / `344c549` | 1 / 1 / 2 | D resolved; a separate APPROVE (143) bound to this head; successful check 141 |
| Replay eligible head | 0 / 0 / 0 | The same approval (143), no new ledger records; **duplicate successful check 145** |

The matched movement case took one review, one verifier and three decision
calls: a reworded, moved save matched the original thread; a similarly worded
delete got its own. A separate stale-head verifier response took one review
and one verifier call; no old thread was resolved and no approval was sent.
Both negative cases passed. The convergence suite finished all seven events
and exited nonzero on exactly the three duplicate checks, not on finding
resolution or approval.

## Repeat a candidate, not a different build with the same version

Run from the checkout containing the qualification tests and the Git objects
for the candidate. If the candidate changes the simulated GitHub transport,
use that candidate's fixture alongside these qualification tests.
Use Python 3.11 with the desired build dependencies available. The following
uses a pre-populated wheelhouse; it will not install from a public index.

```sh
set -eu
: "${CANDIDATE_SHA:?supply the exact 40-character Git commit}"
: "${WHEELHOUSE:?supply an absolute path to build and runtime dependencies}"
work=$(cd "$(mktemp -d)" && pwd -P)
mkdir "$work/src" "$work/wheels"
git archive "$CANDIDATE_SHA" | tar -xf - -C "$work/src"
export PIP_NO_INDEX=1 PIP_FIND_LINKS="$WHEELHOUSE" PIP_NO_CACHE_DIR=1
SOURCE_DATE_EPOCH=$(git show -s --format=%ct "$CANDIDATE_SHA")
export SOURCE_DATE_EPOCH
python3.11 -m venv "$work/venv"
py="$work/venv/bin/python"
"$py" -m pip wheel --no-deps -w "$work/wheels" \
  "$work/src" "$work/src/packages/python/review-sensei-github"
"$py" -m pip install "$work/wheels"/*.whl
"$py" -m pip check
core=$(shasum -a 256 "$work"/wheels/review_sensei-*.whl | cut -d' ' -f1)
hosted=$(shasum -a 256 "$work"/wheels/review_sensei_github-*.whl | cut -d' ' -f1)
"$py" -m tests.qualify_v6_installed_candidate --source "$CANDIDATE_SHA" \
  --core-sha256 "$core" --hosted-sha256 "$hosted" --check-contract ledger
```

Use `--check-contract release-0.9.1` for the two listed source baselines,
which did not persist check receipts. `ledger` requires exactly one
App-attributed reservation and one completion receipt linked to the exact
native check ID per head. **Both** modes require zero additional writes,
no extra provider calls and unchanged check/review IDs on same-head replay.
The [frozen registry invocation](v6-0.9.1-pr-replay.md#reproduce-locally)
remains unchanged.

## What still needs live evidence

A maintainer-authorized disposable repository and PR, the installed App,
Actions OIDC, the deployed coordinator and an explicitly budgeted provider
are prerequisites. In that repo:

1. Introduce two independent defects; capture the failing check, review,
   inline thread IDs and commit.
2. Fix only one, leave the other unverified, then introduce a different
   blocker. Verify thread status on GitHub after each push; neither head
   should receive approval.
3. Fix the last blocker with a nonblocking suggestion left. Read back an
   App-authored `APPROVED` review whose `commit_id` equals this head.
4. Re-deliver the same head as a new run. Compare the exact native check
   ID, approval ID, threads, ledger records and provider call count, not just
   the green conclusion. A replacement green check is a failed replay.

These runs changed no live consumer PR, credential, allowance, package, tag
or deployment. Hosted attribution, installation/upgrade and recovery
through a real Worker interruption are not proven by these fixtures.
