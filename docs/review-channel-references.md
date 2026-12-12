# Review Sensei workflow channels

| Caller or reference | Channel |
| --- | --- |
| New production App setup, once stable is activated | `review-sensei-v6.yml@v6-stable` |
| A managed pre-V6 caller upgrade after stable activation | `review-sensei-v6.yml@v6-stable` |
| Manual production setup or the hosted migration skill | `review-sensei-v6.yml@v6-stable` |
| This repository's source-review workflow | `review-sensei-v6.yml@v6`, to exercise the source channel |
| Existing installed bare V6 workflows | Remain on `@v6` unless the owner explicitly migrates |
| Stable canary before promotion | Exact immutable signed package release tag |
| Stable canary after promotion | `@v6-stable` |

Stable installs only the authenticated wheel pair published from its exact
workflow commit. It does not build from source or use a newer registry version
as a fallback. A missing, unsigned or mismatched release is not eligible.

Bare V6 is the source-built channel. Its protected main CI qualification does
not depend on PyPI publication. The checked-in bare-V6 caller fixtures, their
hashes, the source qualification scripts, the signed-ref admission checks,
and historical release evidence remain bare-V6 references by design. Do not
bulk-replace those references: it would change which channel is being verified
or silently migrate an existing installation.

See [published-only stable promotion](releasing.md#published-only-v6-stable-channel)
for the canary and activation requirements.
