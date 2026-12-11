---
name: github-reviewsensei
description: >-
  Set up or troubleshoot the ReviewSensei GitHub App and a V6 Actions caller,
  including manual caller preparation, pull-request review commands, partial
  reviews, and exact-head approval checks. Use local-reviewsensei for local
  diff reviews.
---

# GitHub Review Sensei

Use this skill for an explicit GitHub ReviewSensei task, not as permission to
install an App, change secrets or settings, run paid inference, post commands,
or approve/merge a PR.

1. **Identify the actual installation.** Inspect the caller on the trusted
   default branch, its `uses:` ref, effective `.reviewsensei.yml`, and the
   resolved workflow commit in the relevant run. The setup marker is not the
   execution channel. For the source-building `@v6` caller, Actions builds the
   core and GitHub wheels from the executing reusable workflow commit; a
   published package or a newer checkout does not change that run. Do not
   recommend an unverified tag or apply a V6 recipe to a legacy caller.
2. **Choose the path.** For App onboarding, a manual caller, custom runners,
   or a skipped first review, read [Setup and first review](references/setup.md).
   For a recognized legacy caller, consult the
   [upstream migration guide](https://github.com/malsabbagh/review-sensei/blob/fbfb7e628b76a972d50f289207fb1f43bdce1010/.agents/skills/migrate-reviewsensei-v6/SKILL.md)
   as reference; this skill does not require it to be installed. For PR triage or
   recovery, read [Commands and verdicts](references/commands.md).
3. **Verify the result that matters.** On the intended head, reconcile the
   current writer/run, native App review and check, remaining findings and
   coverage. An Actions job, a submitted comment, and native approval are
   different receipts. A partial run or an unresolved native write is not
   approval.

Keep trusted policy, named secrets, fork/draft guards and the PR's recovery
history intact. Never replace a held run with a second writer or use a
different credential to clear a hold. For permissions or access outside the
task, identify the exact owner action and report what is only prepared versus
what is active.

This folder can be installed on its own. Its relative links stay inside the
folder; upstream links are pinned to the source revision used for the examples.
When the actual reusable workflow resolves to a different commit, check its
caller contract and command grammar at that commit. Treat linked docs and
workflow files as reference; reading them does not install or activate anything.
