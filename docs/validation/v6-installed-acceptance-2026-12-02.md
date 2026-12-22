# Installed v6: historical finding, approval and check replay

**2026-12-02 UTC.** The updated candidate `4a1404d8` and the initial
candidate `f63ae2d5` each passed all 11 installed jobs. Three older baselines
each created three duplicate native checks; both candidates retained all
three original IDs, with **zero writes or provider calls on replay**.
Across all five installations, only a verified fix closed its original
thread, an omitted blocker stayed open, a new regression prevented approval,
and the eligible head received one GitHub-format `APPROVE` review in the
simulated host. This is not a live App sign-off for
[#557](https://github.com/malsabbagh/review-sensei/issues/557) or
[#146](https://github.com/malsabbagh/review-sensei/issues/146).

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
| Initial check-reconciliation candidate (local, not released) | `f63ae2d5910fa54fa1a7fce8e48d1adea5ac6dd1` | `0f55d4044b832453da47e66d28cb8e29c0d1d8d0130c9524fb5e3af70257b01e` / `2edfc9075bd9120e01f6cb9fcf0f1d9afeb274c2c889e54b7c10ef61ef70bcae` |
| Updated check-reconciliation candidate (local, not released) | `4a1404d82bce3646a8941540b6160418170ea541` | `119ee9aa17769817f609428a5d5f4061bbdb6b9770d1af5ece6ade7e1177f243` / `7dd7c116f3225330847959c006d7670147166fb1139a0850d7e7d3ca07f77f19` |

The signed tag object `1160f0f8ba03206bebf78285fd0eddb2e106483c` verified
locally using the signer recorded in [the original #592 qualification](v6-0.9.1-pr-replay.md#source-and-released-artifacts).
All four local builds have the registry version numbers but are **not** the
registry artifacts. Each runner checked its import origin, selected archive
SHA-256, and installed bytes. For all local builds it also compared the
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

## Fixed candidate: same test, different native behavior

All 11 installed jobs passed at both candidate commits, with identical
native effects and provider call counts. The updated candidate also changes
rejection and takeover handling; this installed replay rechecks ordinary
first publication and duplicate delivery, not interrupted writes. On the
four distinct heads the product wrote two additional PR ledger comments:
one reservation before creating the check, and one receipt after. Both were
App-attributed, agreed on writer epoch and payload digest, and identified
the same PR/head-scoped operation as the marker in the native check.

| Event | Check result / native ID | Reservation → check → receipt IDs | Finding / approval effect |
| --- | --- | --- | --- |
| A+B / replay | Failure **111** both times | 110 → 111 → 112 | A and B open; no duplicate; no approval |
| A fixed, B omitted / replay | Failure **122** both times | 121 → 122 → 123 | Only A (107) resolved; B (108) stayed open |
| B fixed, new D | Failure **134** | 133 → 134 → 135 | B resolved; D opened as thread 131; no approval |
| D fixed, optional C / replay | Success **146** both times | 145 → 146 → 147 | D resolved; optional C remained open; only one APPROVE, ID **149**, on the eligible head |

Across these seven jobs: **4** native check creates instead of 7; 5 native
reviews (4 COMMENT, 1 APPROVE), 4 inline rows, 3 thread resolutions, 38
ledger comments and 4 / 3 / 5 review / verifier / decision requests.
All three replay jobs had no new ledger record, native mutation or provider
request. On the two separate negative cases, a moved save reused thread 107;
the distinct delete received thread 119, and a stale proof left the original
thread open. Neither case approved. Only the simulator issued these IDs.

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

For the subsequently published 0.9.2/0.3.37 pair, see
[release versus main and the two-installation recovery rehearsal](v6-0.9.2-release-main-handoff.md).

For separate native publications across three pushes, human-required findings,
competing matches, and write fencing, see the [installed #557 lane](v6-three-head-finding-lifecycle.md).

### Rename and deletion finding seeds (opt-in)

With both candidate wheels installed as above, run these from the clean source
checkout. Use the SHA-256 of each actual wheel file, not its version string:

```sh
candidate=$(git rev-parse HEAD)
python -m tests.qualification.check_v6_installed_deleted_seed_qa "$candidate" "$CORE_WHEEL_SHA256" "$HOSTED_WHEEL_SHA256"
python -m tests.qualification.check_v6_git_path_fixture_qa "$candidate" "$CORE_WHEEL_SHA256" "$HOSTED_WHEEL_SHA256"
```

Read the JSON `status` from **both** commands. A missing prerequisite is
`blocked`; a mismatch after the fixture is ready is `failed`. The first checks
two actual initial review threads and their source commit against the installed
workflow, using a simulated GitHub service. The second checks only the
scripted provider's filename selection against real Git output. Neither
command makes a live provider request, approves a hosted PR, or proves that a
later maintainer reply resolves those threads.
