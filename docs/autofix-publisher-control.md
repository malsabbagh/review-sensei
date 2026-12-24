# Check publisher readiness before dispatch

The [explicit apply handoff](autofix-publication.md) has a separate
operator-controlled readiness check. It is disabled by default. An
independent Code publisher must register the exact authorization, current
grant and separately checked file contents. ReviewSensei performs only
local reads at this step. It cannot provision Code's grant or turn a
preview into a branch update.

## Private inventory

Use the existing Review enrollment directory outside the source repository,
Code provider State, provider home and installed runtime. Retain
`enrollment.json` and `seal.key`. The operator adds a private `publisher`
directory with a private `ready` subdirectory. Use owner-only directories
and regular, owner-only files without symlinks or hard links. Keep all
material outside comments, artifacts, the repository and model contexts.

The publisher directory contains `control.json`, `authorization.key` and
`receipt.key`. These two role keys are distinct raw byte strings of 32 to
64 bytes. They must also differ from the original 32-byte preview key.
Keep the PAT, grant-signing key, evidence key, grant and checked postimages
exclusively under their appropriate independent owners. No credential,
grant, original file contents or operator path appears in an acknowledgement.

The control document has the following closed set of fields.

| Fields | Operator choice |
| --- | --- |
| `schema`, `enabled` | Use `sensei.autofix-publisher-control/1` and an explicit boolean. Only true allows a fresh check. |
| `enrollment_sha256` | Digest of the complete canonical Review enrollment. It pins the subject, approved policy, original Code settings and installed package digests. |
| `route`, `qualification` | Select `local` for a trusted bare receiver or `hosted` for the independent hosted publisher. A synthetic enrollment requires `synthetic`. An independently qualified operator installation uses `live`. |
| `executable`, `executable_sha256` | Absolute installed Code launcher and SHA-256 of its exact bytes. The publisher installation must match the Code wheel pinned by the Review inventory. |
| `state_dir` | Existing absolute directory for the distinct publisher State. The readiness check validates directory isolation without opening its contents. |
| `proposal_key_sha256`, `authorization_key_sha256`, `receipt_key_sha256` | SHA-256 of each role's raw key bytes. |
| `publisher_id`, `committer_id` | Independently enrolled positive numeric account IDs. Historical receipt reads keep the original actor and committer. |
| `signature_required`, `dco_required`, `coauthor_id` | Independent policy booleans and either null or a separately verified co-author account ID. For a new send, the co-author must differ from both publisher and committer. No identity or certification is inferred. |
| `expires_at`, `max_preflight_age_seconds` | Positive Unix expiry and maximum age in seconds of the publisher's verified observations. |

The operator must protect the entire runtime, interpreter and dependencies.
For a new operation, Review also rechecks its enabled preview enrollment,
policy, oracle, provider authorization expiry and installed builds. This
inspection starts no provider or publisher process.

## Independent acknowledgement

The Review owner retains the exact signed authorization first. The separate
publisher operator verifies it, stages a fresh signed grant and independently
verified postimages, then places one private acknowledgement under
`publisher/ready`. The filename is the lowercase SHA-256 of the entire
canonical authorization including its MAC, followed by `.json`.
Use sorted compact JSON encoded in UTF-8 without ASCII escapes. Never supply
a receipt, grant or an acknowledgement from a PR-controlled process.

The envelope contains only `body` and `mac_sha256`. Its body contains the
following exact values.

| Fields | Binding |
| --- | --- |
| `schema` | `sensei.autofix-publisher-ready/1` |
| `authorization_sha256`, `proposal_digest`, `operation_key` | Entire signed authorization digest, authenticated preview digest and proposal-based publication operation. |
| `control_sha256` | Digest of the canonical Review publisher control document. |
| `grant_sha256`, `postimages_sha256` | Separate digests of the complete signed grant and signed postimages envelopes actually staged by the independent publisher. |
| `checked_at`, `expires_at` | The grant's current observation time and expiry in Unix seconds. Never exceed the authorization expiry. |

Derive the acknowledgement key by applying HMAC-SHA256 with the shared
receipt role key to the UTF-8 domain
`codesensei:autofix-publisher-ready-key:v1`, a zero byte and the 32 decoded
authorization digest bytes. Use the resulting 32 raw bytes as the HMAC-SHA256
key for the UTF-8 domain `codesensei:autofix-publisher-ready:v1`, a zero byte
and the canonical body. Store the MAC in lowercase hexadecimal.

The marker records the trusted publisher operator's assertion of readiness.
It grants no branch authority. Code still validates its own current grant,
policy, target and exact file contents before any send. Delegated publication
also requires its separate role, original human event and policy.

## Holds and recovery

An absent, changed or stale marker leaves the dispatch unreserved. Retain
the exact authorization and ask the publisher operator to reconcile the
registration. Never submit another proposal to replace a missing response.
After a send might have occurred, use only the original readback operation.

Readiness for an explicit confirmation requires authorization under the
explicit role key and the exact confirmation source. A publisher acknowledgement
alone cannot authorize a delegated request or substitute another role.

An explicitly disabled control reports `autofix_publisher_control_disabled`
on admission. A failed control check reports `autofix_publisher_control_unavailable`
without identifying a file or key. Check the inventory and installation with
the independent owner. Neither result permits a new write. For an operation
already sent, reconcile with the original reader.

To stop new work, disable the publisher control and revoke the independent
publisher grant. Preserve the original `enrollment.json`, launcher and Code
wheel, role keys, private State and receipts. A read-only load always disables
new effects. It permits reconciliation after expiry or withdrawal of the
active proposal policy. Losing a required reader pin or key leaves a hold
for independent operator recovery.

Synthetic setup and acknowledgement examples are in
[the focused control tests](../tests/github/test_autofix_publisher_control.py).
They supply no live authority.
