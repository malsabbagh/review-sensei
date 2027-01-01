# PR autofix offline controls

[Issue #816](https://github.com/malsabbagh/review-sensei/issues/816) uses two
findings from [PR #811](https://github.com/malsabbagh/review-sensei/pull/811)
to check whether a verifier can distinguish a real defect from behavior that
already meets the requirement. The PR stays closed. This replay has no live
subject, provider calls, GitHub writes, review dispositions or publication.

## Replay the frozen pair

Use a trusted checkout of this verifier. The [fixture](../../tests/fixtures/autofix-pilot/v1.json)
binds review `6468388472`, both full finding instances, the original and corrected
commits and trees, expected observations, scope, environment and the independent
[probe](../../tests/qualification/autofix_pilot_oracle.py). The two comments share
a concern ID. It cannot distinguish them.

Prepare Git with the history of `refs/pull/811/head` and CPython 3.12 with
`jsonschema==4.26.0` and `certifi==2026.11.20` already installed. A shallow
checkout of the merge commit alone may lack the two source commits. Obtain
the objects in a separate preparation step if necessary. From the repository
root run the following offline, with `python` pointing at that environment.

```sh
set -eu
export GIT_NO_LAZY_FETCH=1 GIT_ALLOW_PROTOCOL=''
git --no-replace-objects cat-file -e '64962f9c50ad0c3fffb510ac79d9616dea2ee756^{commit}'
git --no-replace-objects cat-file -e 'efd3d6dc49d6a03a2f5b955f461b992ee2e51a06^{commit}'
out=$(mktemp -d)
runner=tests/qualification/qualify_autofix_pilot.py
python -IB "$runner" > "$out/report.json"
python -IB "$runner" --verify "$out/report.json" > "$out/replay.json"
cmp "$out/report.json" "$out/replay.json"
python -IB -m json.tool "$out/report.json"
```

The [runner](../../tests/qualification/qualify_autofix_pilot.py) checks the
fixture and probe bytes first. It extracts only `src/review_sensei` from each
local commit and verifies a SHA-256 inventory before materializing the files.
The inventory is a sorted, compact JSON object mapping each repository-relative
path to the SHA-256 of its bytes. Each subject has its own temporary directory.
Each case runs in a fresh isolated Python process with a minimal environment,
no inherited credentials and an audit hook guarding accidental network or
subprocess use. This setup is for the pinned historical sources only.
Untrusted PR code needs a separate sandbox.

Exit 0 requires the entire expected matrix and the expected scope hold.
`--verify` reruns the matrix before comparing every saved byte, including the
final LF. The expected report SHA-256 is
`98615b7060f56f6109857add598fb9b581b236e46b9fc01eb7fb39d17f9210fc`.
A missing commit, environment mismatch, modified input, unexpected result or
swapped receipt exits 2 and emits a hold reason on stderr. Never use this
local checksum as a signature or authority to write.

## Expected observations

| Subject | [RS-AE245B](https://github.com/malsabbagh/review-sensei/pull/811#discussion_r5023866129) | [RS-D4B29F](https://github.com/malsabbagh/review-sensei/pull/811#discussion_r5023866119) |
| --- | --- | --- |
| Original `64962f9` | Derived source lines absent | Disabled route rejected |
| Correction `efd3d6d` | Selector lines preserved | Disabled route rejected |
| Deliberately hard-coded answer | Shifted selectors wrong, inconclusive | Disabled route rejected |

The probe calls `parse_configuration_text` with the shared default and nested
Decision profile. Both derived model and remote credential-name locations
must follow the selector from lines 3 and 4 to lines 6 and 7 as indentation
and padding change. They stay undeclared. Explicit fields keep their own lines.
A local profile gives the model a location and leaves the credential absent.
Only complete absence of the expected derived locations reproduces the defect.
Partial success, unrelated failures and unexpected diagnostics cannot prove a fix.

The control disputes the finding because an explicit Decision route already
raises the precise enablement error both when enablement is omitted and when
it is false. The report carries no patch. No finding or review state changes.

Scope is assessed independently. The allowed path is
`src/review_sensei/role_routing.py`. The correction also touches
`src/review_sensei/configuration.py` and `tests/core/test_role_routing_config.py`.
It **remains held** even though the behavioral check passes.

## Before the first live trial

No current finding or failing live baseline has been selected. Keep the
historical replay separate from that decision.

1. Obtain authorization for a current PR and verified finding whose expected
   repair fits the agreed paths. Bind the repository, PR, exact base and head,
   tree, review, full finding instance, evidence, actor and effective policy.
   Hold any extra path for a separate scope decision.
2. Freeze an independent behavioral check and regressions outside the writable
   candidate. Record their digests and environment, expected observations and
   a receipt reproducing the specific defect on that exact head **before**
   dispatch. Stop if the baseline passes, fails for another reason or is ambiguous.
3. Give the implementer only approved inputs from the original head. Exclude
   the hidden checks, reference tree, answer patch and verifier receipts.
   Keep one keyed preview operation with no publication or review-state effects.
4. Verify the tested candidate independently against the same checks and
   regression controls. Recheck scope and current authority. Keep any missing,
   changed or mismatched evidence on hold. Record live results separately.
