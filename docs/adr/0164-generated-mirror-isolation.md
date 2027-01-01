# ADR 0164 — Isolate deterministic generated-mirror verification

Status: Proposed

Date: 2026-12-24

Decision owner: ReviewSensei maintainers

Tracks [finding #852](https://github.com/malsabbagh/review-sensei/issues/852)
under [epic #851](https://github.com/malsabbagh/review-sensei/issues/851).

## Context

A generated-mirror attestation can defer review of matching generated files.
The generator's complete executable environment must be trusted before that
attestation can be issued for pull-request data.

## Decision

The CLI reads mirror rules from the tracked configuration at the resolved base
commit. The hosted planner transfers its resolved policy commit to the review
job, which reads the mirror rules from that commit. A policy tree matching the
PR head tree is ineligible. A read-only mount contains the tracked policy tree,
including the
declared entrypoint and its repository dependencies. The pinned runtime starts
the entrypoint from that mount with the snapshot's declared canonical inputs
in a disposable working directory. The reviewer compares fresh output against
the exact base, head and synthetic merge blobs. The review policy digest binds
the isolation runtime so earlier evidence remains subject to its original
policy.

## Scope

The verifier uses a local Docker Engine 24 or later backed by Linux on amd64
or arm64. The review runs under a non-root account with access to the local
daemon, including through Docker Desktop on macOS. The container has a
read-only root, an isolated network, Docker's built-in seccomp profile,
dropped capabilities, disposable temporary storage and bounded process count
and memory. A second seccomp filter denies socket creation before starting
the generator. The client uses an empty credential environment and configuration.

## Consequences

Install the runtime image on the configured review runner before reviews.
From the installed ReviewSensei environment, resolve its exact image with
`python -c 'from review_sensei.mirror_sandbox import MIRROR_SANDBOX_IMAGE; print(MIRROR_SANDBOX_IMAGE)'`
and preload that reference or the same digest from Docker Hub in the local
engine. On Linux the daemon must be reachable at `/var/run/docker.sock`.
ReviewSensei uses the cached image during review. The checkout must contain
the snapshot objects and history needed to compute the synthetic merge. The
standard hosted depth-one checkout can hold an attestation when it lacks
those Git objects.

Use a declared executable in the policy tree or a declared script with the
pinned Python 3.11 runtime. For portability, invoke Python as `python3`.
Generators read declared canonical data and write outputs relative to their
working directory. Keep executable dependencies in the tracked policy tree
or the pinned runtime. Resolve explicit dependency paths from the script's
location in `/generator`. Treat files in the working directory as data.
If the checkout, generator, runtime or output check fails, the review falls
back to ordinary file coverage.

## Alternatives considered

A minimal host environment still exposes the host filesystem and networking.
An entrypoint-only allowlist leaves dependency selection to the runtime.
The separate read-only policy and scratch mounts keep the tracked dependency
view independent of the candidate snapshot.

## Validation

The generated-mirror suite checks policy provenance, changed dependencies,
missing isolation, exact output comparison, the three snapshots, and CLI
coverage. The required Linux native candidate job runs the sandbox regression
offline against the same pinned image already admitted by its native build.

## Rollout and rollback

Preload the pinned runtime on runners that enable the optional feature.
Disable the generated-mirror rules for ordinary file review if a runner needs
to roll back its configuration.

## Follow-up

Qualify additional runtime platforms and generator dependencies against the
same boundary before adding support.
