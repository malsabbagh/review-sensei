# Private CodeSensei host transport

[ReviewSensei #820](https://github.com/malsabbagh/review-sensei/issues/820)
uses the [CodeSensei #123](https://github.com/malsabbagh/code-sensei/issues/123)
controller through the installed `code-sensei autofix-host` CLI. This
transport accepts only the credential-free synthetic controller. It cannot
enroll a live provider, register or revoke a controller, publish a change or
authorize a fork.

The trusted Review service supplies the pinned installation, separate
private controller and service directories, and the enrolled controller ID.
The service key stays in its private directory. Each command checks the
installed executable and wheel contents. Review verifies the signed extension
against the exact controller, phase, operation key, full request and result
digest. Every response must declare synthetic qualification, live execution
disabled, no acceptance and no reusable workspace.

After current GitHub admission, the first baseline records its intent before
asking the controller to authorize that exact comment request. Review
authenticates the private admission and retains its digest in the same
locked subject record as the request. Further jobs reuse those records.
Recorded baseline and verification calls use `--read-only`. Recorded proposal
calls become `read`. Missing or changed evidence holds the operation.
Preserve the original Review record, controller, service and Code State
when reconciling an interruption.

Only the trusted service may request a patch export. The transport reads
the signed verification receipt with `--read-only`, checks that it passed,
matches the exported bytes to both signed patch hashes and refuses
replacement. The shared preview logic independently validates the evidence
and seals the private proposal. None of these steps grants publication, CI
or native approval. The [v6 ingress guide](autofix-hosted-ingress.md)
describes the command boundary.

Run `python -m pytest tests/github/test_autofix_host_runtime.py` for the
deterministic signature, replay, isolation and export tests. Live qualification
and a hosted replay remain separate gates.
