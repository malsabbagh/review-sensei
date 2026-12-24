# Hosted autofix commands in v6

[ReviewSensei #820](https://github.com/malsabbagh/review-sensei/issues/820)
reserves autofix requests at the existing v6 planner. In this source version
the command handlers are **off by default**. The planner does not install Code,
select a provider or register a publisher. A signed channel and installed
package pair must actually contain this guard before anyone tries these
commands in a live repository. An older version can interpret them as chat.

## Command surface

| Standalone top-level PR comment | Requested operation |
| --- | --- |
| `@reviewsensei autofix propose RS-12ABCD` | Prepare a private preview |
| `@reviewsensei autofix apply <proposal-digest>` | Request publication of that retained proposal under separate authority |
| `@reviewsensei autofix RS-12ABCD` | Request the separately enrolled one-command operation |

The finding label uses uppercase `RS-` and 6 to 64 hexadecimal digits. A
short label must identify exactly one current finding. The proposal digest
uses all 64 lowercase hexadecimal digits without brackets. Use the single
ASCII spaces shown above. Quotes, edits, replies to inline review comments,
extra lines, multiple findings, command aliases, `--push` and other options
cannot invoke a handler. The guard also reserves malformed command attempts
before discussion, review, reassessment or reactions.

A newly created issue comment must be on a PR, with an unedited timestamp,
matching human author, sender and Actions actor, a permitted repository
association, and the trusted default-branch caller. A matching event permits
only an independent admission check. The control plane must read the live
comment, user permission, PR head, policy, finding and relevant evidence
again. For `issue_comment`, `GITHUB_SHA` identifies the default branch.
It cannot authorize a repair or identify the PR source.

For a hosted enrollment, only the trusted comment handler can start a
proposal. The local `autofix propose` command returns `invalid_command`
for that enrollment. Use `autofix doctor` to check the route and
`autofix inspect` to read an existing private proposal.

## Check the caller before enrollment

1. Verify the qualified reusable workflow source and installed runner pair.
   Verify the exact default-branch checkout independently. A caller comparison
   alone cannot establish either fact.
2. Use the existing `.github/workflows/review-sensei-review.yml` from the
   [v6 caller template](../.agents/skills/migrate-reviewsensei-v6/resources/review-sensei-review-v6.yml).
   It already forwards new top-level human PR mentions. Check the installed
   adapter's `v6_autofix_ingress.caller_compatible` against that checkout,
   the numeric repository ID and the qualified reusable workflow ref. The
   check recognizes the shipped v6 and v6-stable variants, including the
   existing hosted-runner selection and repository-bound enrollment header.
   Missing, customized, symlinked or mismatched workflows fail closed.
   A caller missing `issue_comment.created` may never reach the planner and
   must be checked offline. Review any customization before restoring the
   compatible caller. Do not add a second listener or grant a new permission.
3. Enroll only with a qualified, pinned controller and an authenticated,
   repository-bound private inspection path. Before dispatch the controller
   must check the approved role routes and the pinned finding scope. Fork
   preview remains unsupported until separate isolation and egress
   qualification. A fork write is prohibited. Never run PR code on the
   privileged planner or pass credentials to a model or PR process.

Trusted integration tests inject `autofix_handler` into `plan_workflow`.
`autofix_apply_handler` and `autofix_direct_handler` are independent.
The event, CLI arguments, PR contents and environment cannot supply a
handler. The ordinary planning step already receives a workflow read token.
The disabled and malformed routes do not read it. They return `enabled=false`,
empty provider credential and runner selections, and `artifacts=none`. Direct
`v6-run` and `v6-pilot-run` invocation refuses reserved input. On Actions
comment events the explicit event path must match `GITHUB_EVENT_PATH`.
Both direct CLI aliases also require a readable event file for comment
events outside Actions. Missing or unreadable comments stop the pilot before
token access. The planner limits the whole event to 1 MiB and each current
or previous comment body to 65,536 characters. A reserved command needs an
open Actions output file before its handler can run.

## Results and recovery

The job summary reports a fixed outcome and available test evidence. A ready
preview includes the original PR head, proposal digest and failing-before,
passing-after result. An authorized requester must use the enrolled private
controller to inspect the exact retained bytes for that digest. The planner
does not upload patches or write a PR comment, reaction, review, check,
disposition, approval or branch update. A preview never proves CI or native
approval.

An uncertain handler outcome is held. Keep the signed intent even when a
reply is lost. If authorization stops before both the signed admission and
its matching receipt are retained, the operation stays held. Investigate
the original controller. Never delete an intent to retry. Recovery reads
the original proposal or runs verification in read-only mode. An intent
alone cannot authorize a private export.
Reconcile the original controller's receipt and operation. Preserve retained
state and any unrelated review. To disable an enrollment, remove the corresponding
handler and turn off the trusted policy while keeping the namespace guard.
Do not roll back to a chat-capable older runner with autofix commands still
advertised.

## Offline validation

Run `python -m pytest tests/github/test_v6_autofix_ingress.py`. With both
candidate wheels installed in a clean environment, run from outside the
checkout using the following command.

```sh
python -I -m unittest discover -s "$CHECKOUT/tests/github" -p test_v6_autofix_ingress.py
```

These fixtures exercise the planner and pilot entrypoints with synthetic
events. They do not qualify live enrollment, controller authentication,
provider execution, publication or a hosted replay.

### Installed controller and shared workflow

Use the [installed preview prerequisites](autofix-preview.md#reproduce-the-synthetic-check)
and a Code build containing `autofix-host`. From outside the trusted checkout,
run the helper with the pinned wheels and matching fixtures.

```sh
"$REVIEW_ENV/bin/python" -IB "$CHECKOUT/tests/qualification/qualify_autofix_hosted.py" \
  --review-wheel "$REVIEW_WHEEL" --github-wheel "$GITHUB_WHEEL" \
  --code-cli "$CODE_ENV/bin/code-sensei" --code-wheel "$CODE_WHEEL" \
  --code-fixtures "$CODE_SOURCE/tests/fixtures/autofix"
```

The helper creates a synthetic registration and a signed `host.json` in
the private enrollment. It invokes `review_sensei_github.autofix_hosted`
with both `--fixture` and `--enrollment` in fresh processes. Each receives a
synthetic Actions context including `GITHUB_EVENT_PATH`, `GITHUB_OUTPUT`,
the actor and the trusted caller. The fixture reads one event and cannot
start ordinary review. The default workflow leaves this module disabled.
The first verified command binds `source.json`. A different event cannot
claim the original result.
Use the same private `autofix inspect` command with the digest and original
head. The controller revalidates the source and current authority before
export. A revoked registration holds the operation.

For the ordinary workflow, run from outside the trusted checkout with the
pinned local wheels still present.

```sh
"$REVIEW_ENV/bin/python" -IB "$CHECKOUT/tests/qualification/qualify_autofix_ingress.py" \
  --core-wheel-sha256 "$CORE_SHA256" --github-wheel-sha256 "$GITHUB_SHA256"
```

This checks the actual reusable planning shell with simulated provisioning
and a loopback-only fixture for ordinary review and discussion. Reserved
commands receive no token and select no downstream job. No hosted CI job
or live credential is part of this test.
