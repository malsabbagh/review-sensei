# Validation evidence

Receipts in this directory are immutable observations of the named version and
wheel digests, not a rolling claim about the latest package. A newer release
does not invalidate an older failure receipt. Do not replace historical hashes
or reinterpret local candidate bytes as published wheels with the same version.

- [Autofix comparison protocol](autofix-comparison.md) covers the offline
  three-arm scorer, synthetic controls and the pending held-out trial.
- [PR autofix offline controls](autofix-pilot.md) replay the historical
  defect, no-fix control and scope hold before a separate live trial.
- [Review 0.9.5 for Code and Manager](review-0.9.5.md) includes the published
  typed CLI, the matching hosted wheel and the offline comparison.
- [Review 0.9.4 for Code and Manager](review-0.9.4.md): signed PyPI wheel lock,
  offline installed matrix and comparison with core 0.8.8 and 0.9.0.
- [Installed v6 source and channel comparison](v6-installed-acceptance-2026-12-02.md): immutable wheel identities,
  original thread and approval IDs, repeated-check results, and the live canary still needed.
- [Installed changed-head carried intent](v6-installed-changed-head.md): current
  source-bound qualification and same-event replay with fixture transports.
- [Signed v6 0.9.1 PR replay](v6-0.9.1-pr-replay.md) records exact-head
  finding verification, native verdicts and duplicate checks on replay in
  the published and signed-source Python wheels.
- [Remaining lifecycle acceptance and issue map](remaining-lifecycle.md): current
  supported paths, exact test seams, candidate/published identity separation
  and unresolved installation/production qualification.
- [Approval lifecycle matrix and original CI measurements](approval-lifecycle.md):
  initial PR309 work based on the PR308 merge. Its 0.7.1/0.2.1 local candidate
  builds and PyPI observations are historical (the raw `0.7.1`, `0.8.0`, and
  `0.8.1` JSON receipt snapshots were purged in repository cleanup).
- [PR309 review dispositions](pr309-review-dispositions.md): findings at head
  `b04230946ce3b2f13707ed0cc74780701ac869c1`, code/test responses and limits.

Run `scripts/qualify_published_cli.py` with exact engine/adapter versions and a new
output directory to create a fresh receipt. Default scope includes all six
suites. Each report lists selected/excluded suites; a subset does not establish
full qualification. Large raw reports stay in local or Actions artifacts, not in
this directory. PR309's current description links the latest candidate CI and
actual hosted review separately from these published-wheel snapshots.

- [Installed reassessment evidence](v6-installed-reassessment-edges.md): opt-in, source- and wheel-bound rename/deletion checks, missing and non-text inputs, and exact-input replay.
