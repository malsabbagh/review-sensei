# Dedicated Release Marshal signing

The Marshal can sign the qualified prepared commit with a dedicated release
GPG key. Mo approves core and hosted Python publication in their respective
`pypi` and `pypi-github` environments. The independent npm publisher requests
its own `npm` approval after Python succeeds. The GPG signature binds the tag
to the source, and Trusted Publishing attests the resulting packages.

## User-run setup

Run the reviewed script yourself on macOS/Linux. It targets only
`malsabbagh/review-sensei`, registers the public key on the authenticated
`malsabbagh` account, and stores the two private values only in its existing
main-only `release-docs-main` environment. No new App/account or personal SSH
key is required. The App's existing private key is a different credential and
is not read or uploaded by this script.

Prerequisites: GnuPG 2.1+, Python 3.11+, GitHub CLI, existing repository-owner
authentication, a verified GitHub email, reviewed source, and the existing
main-only environment plus Mo as sole required reviewer on both npm/PyPI.
GnuPG is not currently installed on the connected Mac; install it yourself
with `brew install gnupg` if needed. Grant the local setup CLI only the needed
user scopes with `gh auth refresh --hostname github.com --scopes write:gpg_key,user:email`
if they are missing. Existing owner repository authority is needed for
environment secret/repository variable uploads. No runtime App permission is
added. Review the requested OAuth scopes before confirming the CLI prompt.

From the reviewed checkout, one command performs setup:

```bash
python3 scripts/setup_release_signing.py --backup-dir "$HOME/.reviewsensei-release-signing"
```

It chooses the account's verified primary email; use `--email VERIFIED_EMAIL`
to select a different already-verified address. The address will be public in
signed tags and a repository variable. Reuse that explicit email on retries if
the account's primary email changes.

The script generates a **new** RSA-4096 signing-only GPG primary key, one-year
expiry and random passphrase inside a dedicated `0700` backup/keyring. It uses
exclusive `0600` files, never reads personal SSH keys or the default GPG home,
and uploads secret files through captured `gh secret set` stdin. Private
bytes never appear in arguments, stdout/stderr, chat, Git, artifacts or logs.
The only output is public fingerprint/email/destination/backup path and status.
Do not run with shell tracing, pipe key files to the terminal, paste them into
chat or place this backup in a checkout. Keep the complete backup on encrypted
storage or in a password manager, including `gnupg/openpgp-revocs.d/` for
revocation. The encrypted export and its passphrase are both retained locally;
private filesystem permissions do not replace encrypted storage.

| Destination | Name | Contents |
| --- | --- | --- |
| `release-docs-main` environment secret | `RELEASE_SIGNING_PRIVATE_KEY` | Passphrase-protected armored dedicated GPG private export |
| Same environment secret | `RELEASE_SIGNING_PASSPHRASE` | Generated passphrase |
| Repository variable | `RELEASE_SIGNING_FINGERPRINT` | Full public uppercase GPG fingerprint |
| Repository variable | `RELEASE_SIGNING_EMAIL` | Already-verified account email used by the tagger |
| GitHub account GPG keys | ReviewSensei Release Marshal | Public key only |

Rerun the same command after an interrupted registration/upload: it reuses
the exact completed backup and does not create another key. Existing different
variables/secrets or an incomplete key-generation directory stop setup for
local inspection. Keep the backup; do not delete it to force a retry or silently
replace a configured key. Rotation is a separate reviewed owner operation.

## Public verification and release

After setup, this read-only command checks public identity, registered verified
email, secret **names** and approval/branch policies. It reads no private key
file or secret value and can be run by the assistant with existing owner access:

```bash
python3 scripts/setup_release_signing.py --verify-only
```

Local release builds and full-suite qualification are not required when the
selected immutable source already passes the required remote CI. Follow the
[remote-authoritative release rule](releasing.md#remote-qualification-is-authoritative):
Marshal and the tag-triggered workflows perform the required build, publication
and installed-consumer checks. Preserve every remote gate and protected approval;
do not add a redundant local full-suite prerequisite.

This is metadata verification, not proof of a live signed tag. Complete
[App readiness and the existing readers-first release qualification](releasing.md#prepare-main-before-signing-and-building),
then explicitly request automation in an owner/main dispatch:

```bash
gh workflow run prepare-release.yml --repo malsabbagh/review-sensei --ref main \
  -f version=0.6.17 -f release_date=2026-10-08 -f sign_tag=true
```

Use the intended release version/date, not these example values blindly.
`sign_tag=false` (default) retains a manual handoff with no signing-secret use.
The signing job refreshes the receipt, main SHA, Python/platform CI, unused
selected Python versions, narrow App identity, public-key registration and
PyPI reviewer gates. The receipt covers every prepared file. The npm publisher
independently checks native CI and its reviewer gate. The signer selects the
dedicated fingerprint, locally verifies the signature, pushes a new annotated
tag without force and requires GitHub's
verified object/source readback. The existing App token pushes one signed core
tag, triggering independent
`release.yml` (Python) and `publish-npm.yml` (npm) runs at that exact tag/source;
both enforce the same core version. No workflow-dispatch permission is added;
personal owner credentials are not stored in Actions.

Paired signing verifies the full immutable `vX.Y.Z` and `github-vX.Y.Z` names
independently at remote readback. Both require annotated, GitHub-verified
signatures and their exact created object/source; the docs selector remains
engine-tag-only. The 0.8.10 Marshal exposed an engine-only parser call after both
pushes had succeeded. Existing tags from such a failure must be reconciled and
their original publisher runs recovered, never signed or pushed again.

Command failures report fixed operation names and exit codes, never raw command
arguments or stdout/stderr. Cleanup attempts agent shutdown, local tag removal
and temporary keyring removal independently. If signing already failed, cleanup
warnings preserve that original error. If signing succeeded but cleanup fails,
the run fails rather than reporting success. Inspect the emitted public tag
object/source SHA before recovery; cleanup never deletes a remote tag.

Inspect exact source/tag SHA, GPG fingerprint and Release builds before
approving publication. Inspect the prepared GitHub Release draft and its
reviewed changelog notes/assets before PyPI approval. For npm approval, inspect
the matching published Python release and exact attested npm bundle. Wait for
the original Python run's terminal success, including its result recorder,
before approving npm. A read-only readiness job waits up to 90 minutes for that
original Python run, including owner recovery in a later attempt, before npm
publication can request approval. Native builds continue concurrently. The
publisher repeats the existing full source, bundle, provenance and Python
publication checks after approval. Timeout or invalid identity holds the
original bundle without draft-read or Contents write authority. The release becomes public
after protected PyPI publication; successful Python and npm runs for the same
signed source are both required for released docs/Pages. Inspect the independent
channel result artifacts. Normal releases follow the
[account-independent npm authentication policy](releasing.md#standard-npm-release-authentication);
no local npm login or registration lookup is required. Apply the separate
[publisher identity migration hold](releasing.md#owner-migration-hold-before-activation)
when changing or retiring a publisher identity. If a tag exists, never rerun
signing or move/delete it: recover each channel in its original run with its
original artifacts.
An npm approval/readback cannot block a Python finalizer retry once the Python
run is terminal. Signing failures or a missing approval gate hold publication. If
rules reject the App's tag write, inspect them separately; no broad tag bypass
is introduced. `v5`, Worker, provider qualification and consumer migration
remain separate operator actions.

See [ADR 0068](adr/archive/0068-dedicated-release-key-and-publication-approval.md) for
identity choice, credential lifetime, race limits and recovery.
