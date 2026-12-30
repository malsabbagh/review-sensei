# Changelog

## Unreleased

**Before upgrading**, configure the provider and model explicitly for each live route. ReviewSensei no longer falls back to Ollama or an example model. Check the effective settings with `review-sensei config show --explain` and `review-sensei config validate`. See the [routing guide](https://github.com/malsabbagh/review-sensei/blob/dc0fb6efa06b9ccb6ea197859ebf1511c073439b/docs/explicit-llm-routing.md).

- Review stages can set generation limits, timeouts, calls and retries independently. Ordinary OpenAI-compatible, Gemini API and OpenRouter routes default to 32,768 output tokens. Ollama leaves the ordinary output field unset. V6 records provider usage by stage and identifies incomplete totals.
- ReviewSensei now sanitizes model-bound content locally before dispatch. Optional [delivery checks](https://github.com/malsabbagh/review-sensei/issues/864) can withhold a reused verdict when CI or contract evidence changes, without repeating the review. The [architecture audit](https://github.com/malsabbagh/review-sensei/blob/dc0fb6efa06b9ccb6ea197859ebf1511c073439b/docs/architecture-audit.md) checks pinned Git snapshots and supports incremental replay.
- Opt-in [hosted workspaces](https://github.com/malsabbagh/review-sensei/issues/867) reconstruct PR history, preserve legacy instance IDs and keep past dispositions separate from current approval. After lease release, they recheck the native review and check status and flag conflicting readbacks. Recovery preserves earlier dispositions, completed batches, command replies and check history across interrupted reviews and rescans.
- The v6 Actions job can finish successfully after reporting changes requested or an open human-decision thread. Keep the **ReviewSensei** App check as the merge gate. Operational and verification failures still fail the job.
- Standalone users can opt into Ollama CLI review, supported native Decision routes, pinned DeepSeek categorical decisions and POSIX Codex or Muse CLI review. Gemini CLI remains unavailable pending qualification. These options have separate provider and execution requirements. See the [native CLI limitations](https://github.com/malsabbagh/review-sensei/blob/dc0fb6efa06b9ccb6ea197859ebf1511c073439b/docs/native-cli-review.md).
- The App setup changes target published `@v6-stable` installs. The Worker deployment and hosted Autofix activation require separate operator decisions. This package release does not deploy either.

## 0.9.11 - 2026-12-24

Changes since [v0.9.10](https://github.com/malsabbagh/review-sensei/releases/tag/v0.9.10), from [cfd72f99d78e22a3176b4b7b002b4cf8fb29381d](https://github.com/malsabbagh/review-sensei/commit/cfd72f99d78e22a3176b4b7b002b4cf8fb29381d) through [9fc6d29a646e44bb74f3c683a78e9859d281b394](https://github.com/malsabbagh/review-sensei/commit/9fc6d29a646e44bb74f3c683a78e9859d281b394).

Previous annotated tag object: `6fe44e7db041aa571514f6553d0c1b61f72e14c5`.

- docs: record released v0.9.10 ([f5ff132051a4d6684badea95e69133ac9c7f44cc](https://github.com/malsabbagh/review-sensei/commit/f5ff132051a4d6684badea95e69133ac9c7f44cc)).
- Recover token-cleared ownerless v6 continuity holds \(\#863\) ([9fc6d29a646e44bb74f3c683a78e9859d281b394](https://github.com/malsabbagh/review-sensei/commit/9fc6d29a646e44bb74f3c683a78e9859d281b394)).

## review-sensei-github 0.3.46 - 2026-12-24

- Pin `review-sensei==0.9.11`.

## 0.9.10 - 2026-12-24

Changes since [v0.9.9](https://github.com/malsabbagh/review-sensei/releases/tag/v0.9.9), from [939f67c8992dc2f012da64af8a330cfca27f3211](https://github.com/malsabbagh/review-sensei/commit/939f67c8992dc2f012da64af8a330cfca27f3211) through [f8b868704070b0ca55383e9d6a385861323726e4](https://github.com/malsabbagh/review-sensei/commit/f8b868704070b0ca55383e9d6a385861323726e4).

Previous annotated tag object: `f54b8ac8414852b0e639c28395c915bccc7e91c4`.

- Verify the original canary approval when GitHub retargets a review \(\#849\) ([22ebf0acd9bb9f3468b8fcd4b65e6998502f9013](https://github.com/malsabbagh/review-sensei/commit/22ebf0acd9bb9f3468b8fcd4b65e6998502f9013)).
- docs: default user-facing guides to @v6-stable and clarify @v6 dev channel \(\#850\) ([1e824e51c2581ba5431a7f66cf77c6ecd2cae28b](https://github.com/malsabbagh/review-sensei/commit/1e824e51c2581ba5431a7f66cf77c6ecd2cae28b)).
- docs: record released v0.9.9 ([304c26f7fa2a474d7babe5f17259465cdb89336b](https://github.com/malsabbagh/review-sensei/commit/304c26f7fa2a474d7babe5f17259465cdb89336b)).
- Isolate generated-mirror verification \(\#853\) ([3e05c3377ce16b76e2673e2852942d2055e248a2](https://github.com/malsabbagh/review-sensei/commit/3e05c3377ce16b76e2673e2852942d2055e248a2)).
- docs\(site\): refresh provider matrix and retained evidence for v0.9.9 \(\#126\) \(\#854\) ([f4dd6ee4965375c12419acc311141ee70f9c000b](https://github.com/malsabbagh/review-sensei/commit/f4dd6ee4965375c12419acc311141ee70f9c000b)).
- Align reassessment diff anchors with fresh review Compare reconciliation \(\#855\) ([af65cde7c76b3e5787301b78069d90970164de9b](https://github.com/malsabbagh/review-sensei/commit/af65cde7c76b3e5787301b78069d90970164de9b)).
- fix\(site\): address WCAG contrast, heading order, focus styles, and noscript CLI fallback \(\#856\) ([5e8104002d12a3938c53ec5e286db49d06d8185d](https://github.com/malsabbagh/review-sensei/commit/5e8104002d12a3938c53ec5e286db49d06d8185d)).
- Recover historical zero-call mention holds after ownerless runs \(\#860\) ([63ed82e3292a85fc75cadf222e813f09619fed79](https://github.com/malsabbagh/review-sensei/commit/63ed82e3292a85fc75cadf222e813f09619fed79)).
- feat\(shadow\): add read-only pre-decision snapshot capture tool \(\#861\) ([0a89c791a0a2df666f2191eafb19ce3d5bf7bd5a](https://github.com/malsabbagh/review-sensei/commit/0a89c791a0a2df666f2191eafb19ce3d5bf7bd5a)).
- fix\(v6\): exact-instance prior-thread resolution on complete reviews \(\#862\) ([f8b868704070b0ca55383e9d6a385861323726e4](https://github.com/malsabbagh/review-sensei/commit/f8b868704070b0ca55383e9d6a385861323726e4)).

## review-sensei-github 0.3.45 - 2026-12-24

- Pin `review-sensei==0.9.10`.

## 0.9.9 - 2026-12-24

Changes since [v0.9.8](https://github.com/malsabbagh/review-sensei/releases/tag/v0.9.8), from [c54f131d691653de8f9049fdb1bc327ab362a9fb](https://github.com/malsabbagh/review-sensei/commit/c54f131d691653de8f9049fdb1bc327ab362a9fb) through [31b33c2971959630b13fed2833c87ac73acb1891](https://github.com/malsabbagh/review-sensei/commit/31b33c2971959630b13fed2833c87ac73acb1891).

Previous annotated tag object: `9a138651359fd94d6c924fca0f9783cde458502e`.

- Wait for stable canary PR metadata to match the leased push \(\#848\) ([31b33c2971959630b13fed2833c87ac73acb1891](https://github.com/malsabbagh/review-sensei/commit/31b33c2971959630b13fed2833c87ac73acb1891)).

## review-sensei-github 0.3.44 - 2026-12-24

- Pin `review-sensei==0.9.9`.

## 0.9.8 - 2026-12-24

- The GitHub runner now reads later pages of pull request reviews when GitHub uses a numeric repository ID in the next link. This lets the runner confirm an existing approval after a lost response without submitting it again.

## review-sensei-github 0.3.43 - 2026-12-24

- Pin `review-sensei==0.9.8`.

## 0.9.7 - 2026-12-23

- Keep `local-reviewsensei` review-only by default, keep `github-reviewsensei` triage read-only, add self-contained skill docs/fixtures and `docs/skills.md`, and update `AGENTS.md` to refer to Code Sensei (#785, #786).
- Paginate `migrate-reviewsensei-v6` owner discovery across all visible pages, fail closed on incomplete or conflicting discovery, require a strictly validated `--from-preview` for every `--apply` path (binding `repo_id`, default branch, caller hash, and replacement hash), reconcile human and JSON summaries, and make the skill folder self-contained with safe POSIX `/bin/sh` install/update/remove snippets (Refs #787).

## review-sensei-github 0.3.42 - 2026-12-23

- Pin `review-sensei==0.9.7`.

## 0.9.6 - 2026-12-21

Changes since [v0.9.5](https://github.com/malsabbagh/review-sensei/releases/tag/v0.9.5), from [22f452ee1e934cd95a8ac61278a4f54dbf48da32](https://github.com/malsabbagh/review-sensei/commit/22f452ee1e934cd95a8ac61278a4f54dbf48da32) through [00fdb06dc865eb4928814a91821d77d48c45fd3f](https://github.com/malsabbagh/review-sensei/commit/00fdb06dc865eb4928814a91821d77d48c45fd3f).

Previous annotated tag object: `63d9478a68b6b66f8d604f5c9228ac16c860eb64`.

- docs: record released v0.9.5 ([dde0940f4cabce8ac634c826876e84f6f45ebaa1](https://github.com/malsabbagh/review-sensei/commit/dde0940f4cabce8ac634c826876e84f6f45ebaa1)).
- Qualify published ReviewSensei 0.9.5 and its typed CLI for Code and Manager \(\#768\) ([12054803528f7e9853c3a06096bffa485bcec90a](https://github.com/malsabbagh/review-sensei/commit/12054803528f7e9853c3a06096bffa485bcec90a)).
- Read the separate verdict and original coverage of a typed Review fixture \(\#769\) ([6ffa2ac10902d2f0a2b1b2204fc1a0b3ecae2b7d](https://github.com/malsabbagh/review-sensei/commit/6ffa2ac10902d2f0a2b1b2204fc1a0b3ecae2b7d)).
- Check installed Review inventory and missing helper without Manager \(\#770\) ([3b9c75b95c2dc69969b13090d837c5bd3591d9a3](https://github.com/malsabbagh/review-sensei/commit/3b9c75b95c2dc69969b13090d837c5bd3591d9a3)).
- Add closed sensei.review.request/1.0 and sensei.review/1.0 envelopes \(\#681\) \(\#772\) ([599ea813f7cd0e813e2b4e40125f08bfc44f7c13](https://github.com/malsabbagh/review-sensei/commit/599ea813f7cd0e813e2b4e40125f08bfc44f7c13)).
- chore\(deps-dev\): bump vite from 8.3.5 to 8.4.4 in /deploy/cloudflare \(\#766\) ([1424e8057de5774df51eb2dda0208b321b9e05c3](https://github.com/malsabbagh/review-sensei/commit/1424e8057de5774df51eb2dda0208b321b9e05c3)).
- Let bare v6 follow green main when Python versions change \(\#771\) ([478e3e5ba12144bef35ccefc9eb0519182e6d2f0](https://github.com/malsabbagh/review-sensei/commit/478e3e5ba12144bef35ccefc9eb0519182e6d2f0)).
- Extend correspondence checker for \#772 envelopes and split typed CLI \(\#733\) \(\#773\) ([2bc7239bef3fa5afedfb739827a35fda8127ab7a](https://github.com/malsabbagh/review-sensei/commit/2bc7239bef3fa5afedfb739827a35fda8127ab7a)).
- Recover authenticated interrupted review publication without repeating inference \(\#774\) ([8b3fc3c8884f906adac9f8f63946f83b949ed2df](https://github.com/malsabbagh/review-sensei/commit/8b3fc3c8884f906adac9f8f63946f83b949ed2df)).
- Extend review-correspondence/2 to accept mode=live \(\#682\) \(\#775\) ([33910cc7f89343ee42fded3c74496d59e56150ad](https://github.com/malsabbagh/review-sensei/commit/33910cc7f89343ee42fded3c74496d59e56150ad)).
- Unblock unrecoverable and pre-witness multipart result\_persistence holds \(\#776\) ([4edd9006f046161fd7561d922cf898691d98db1b](https://github.com/malsabbagh/review-sensei/commit/4edd9006f046161fd7561d922cf898691d98db1b)).
- Add portable candidate v2 correspondence and InferenceTransport evaluation \(\#683\) \(\#777\) ([00fdb06dc865eb4928814a91821d77d48c45fd3f](https://github.com/malsabbagh/review-sensei/commit/00fdb06dc865eb4928814a91821d77d48c45fd3f)).

## review-sensei-github 0.3.41 - 2026-12-21

- Pin `review-sensei==0.9.6`.

## 0.9.5 - 2026-12-17

- Add an opt-in, one-stage local CLI evidence record for independent
  capture of typed candidates, original coverage and verifier decisions.
  Ordinary reviews and GitHub publication are unchanged.

## review-sensei-github 0.3.40 - 2026-12-17

- Pin `review-sensei==0.9.5`.

## 0.9.4 - 2026-12-13

Changes since [v0.9.3](https://github.com/malsabbagh/review-sensei/releases/tag/v0.9.3), from [31f22eecd09326513d15643bb411ffcfa05b66da](https://github.com/malsabbagh/review-sensei/commit/31f22eecd09326513d15643bb411ffcfa05b66da) through [2ca4b4870008e35c60261fda4d14c124d26d67be](https://github.com/malsabbagh/review-sensei/commit/2ca4b4870008e35c60261fda4d14c124d26d67be).

Previous annotated tag object: `e639ede4e55e1a762cdd0a8dadea587ae8b7b59b`.

- docs: record released v0.9.3 ([fd8ca00f7b7ea68db0c783578a3d895d73c64d34](https://github.com/malsabbagh/review-sensei/commit/fd8ca00f7b7ea68db0c783578a3d895d73c64d34)).
- Qualify cold recovery after a validated batch loses its acknowledgment \(\#660\) ([6e3765e89a05a8a576e1768d34c2e1b42aa3fda5](https://github.com/malsabbagh/review-sensei/commit/6e3765e89a05a8a576e1768d34c2e1b42aa3fda5)).
- Reject late approvals for earlier broken heads in the lifecycle canary \(\#661\) ([d22dd78c100f90364ca806e3ac52631825baab81](https://github.com/malsabbagh/review-sensei/commit/d22dd78c100f90364ca806e3ac52631825baab81)).
- Tune this repository's Review Sensei deadline and call timeout \(\#663\) ([7d068ba749248138df4cfb5fa69bf066fd140e97](https://github.com/malsabbagh/review-sensei/commit/7d068ba749248138df4cfb5fa69bf066fd140e97)).
- Verify V6 inline replies when GitHub omits App attribution \(\#665\) ([a67865d0fa515ffa97a28db118026938df4ca7d7](https://github.com/malsabbagh/review-sensei/commit/a67865d0fa515ffa97a28db118026938df4ca7d7)).
- fix\(v6\): accept queued non-completed active workflow run status \(\#666\) ([e36f453a71792a78bde68e438eea7dfd6be26ac0](https://github.com/malsabbagh/review-sensei/commit/e36f453a71792a78bde68e438eea7dfd6be26ac0)).
- Allow a fresh read-only v6 review behind a publication hold \(\#664\) ([a23b37e203ca6c6b79815a344cd88d1c57b99b02](https://github.com/malsabbagh/review-sensei/commit/a23b37e203ca6c6b79815a344cd88d1c57b99b02)).
- Review by Exception v2: qualify verdicts with bounded evidence \(\#662\) ([bc003788e6887174d53645c3d5fc25bfba585707](https://github.com/malsabbagh/review-sensei/commit/bc003788e6887174d53645c3d5fc25bfba585707)).
- fix\(v6\): recover verified lost-write holds, ownerless holds, and full rescans \(\#667\) ([0d3776ec987dd1edf4aeba0037d27e59c0ebc60d](https://github.com/malsabbagh/review-sensei/commit/0d3776ec987dd1edf4aeba0037d27e59c0ebc60d)).
- fix\(v6\): clear inherited owner anchor after ownerless reconciliation \(\#668\) ([468b005e5e5f675b1596214db4f43e03177b34e5](https://github.com/malsabbagh/review-sensei/commit/468b005e5e5f675b1596214db4f43e03177b34e5)).
- docs\(site\): align README with v6 and refresh 0.9.3 / v6 support cutoff \(\#126\) \(\#669\) ([2b70cd520166d5a43d20036fa6a40b4fc0c98e41](https://github.com/malsabbagh/review-sensei/commit/2b70cd520166d5a43d20036fa6a40b4fc0c98e41)).
- test\(v6\): prevent v6 caller, workflow, and Worker contract drift \(\#672\) ([f00731c1b8b92925a996b2ad94a8570f96d7cb33](https://github.com/malsabbagh/review-sensei/commit/f00731c1b8b92925a996b2ad94a8570f96d7cb33)).
- test\(v6\): qualify reassessment evidence edge cases \(Refs \#244\) \(\#673\) ([6599197760162dcd1248e3de245ea81eae3d66af](https://github.com/malsabbagh/review-sensei/commit/6599197760162dcd1248e3de245ea81eae3d66af)).
- test\(v6\): qualify targeted and fair reassessment continuation \(\#242\) \(\#674\) ([c236bf01d97bd436cf917591b854df1044499f04](https://github.com/malsabbagh/review-sensei/commit/c236bf01d97bd436cf917591b854df1044499f04)).
- feat\(v6\): replace monolithic mandatory-rules pinning with lens-targeted architecture rules \(\#675\) ([69facfb7e98ef69ae6f1e4e49f22ae600def0632](https://github.com/malsabbagh/review-sensei/commit/69facfb7e98ef69ae6f1e4e49f22ae600def0632)).
- feat\(budget\): raise default review deadline to 600s \(900s ceiling\) and emit in setup \(\#684\) ([1ef4faefccff08bd171fc009a9e37070d53c8762](https://github.com/malsabbagh/review-sensei/commit/1ef4faefccff08bd171fc009a9e37070d53c8762)).
- test\(v6\): add installed-package provider and policy matrix \(Refs \#117\) \(\#676\) ([9d4d5720d795218573769b6b85c244a2c9937f00](https://github.com/malsabbagh/review-sensei/commit/9d4d5720d795218573769b6b85c244a2c9937f00)).
- test\(v6\): qualify crash recovery, concurrent authority races, and throttle resume \(\#678\) ([3fae603284bb8820c8c84da39d43db7b21469bab](https://github.com/malsabbagh/review-sensei/commit/3fae603284bb8820c8c84da39d43db7b21469bab)).
- test\(v6\): qualify 100/250 multipart baselines and lossless prose parts \(\#677\) ([3f81ae47f0ddac5c8d7266e9a4b5a91fd65bb006](https://github.com/malsabbagh/review-sensei/commit/3f81ae47f0ddac5c8d7266e9a4b5a91fd65bb006)).
- chore\(deps\): bump coverage from 7.17.5 to 7.18.0 \(\#685\) ([5babe4730267f02f66218de22873a6a065b3cbbf](https://github.com/malsabbagh/review-sensei/commit/5babe4730267f02f66218de22873a6a065b3cbbf)).
- chore\(deps\): bump actions/setup-node from 7.1.0 to 7.2.0 \(\#686\) ([cb8ff6accd4cf154624e269fd3f82795a8807001](https://github.com/malsabbagh/review-sensei/commit/cb8ff6accd4cf154624e269fd3f82795a8807001)).
- chore\(deps\): bump cryptography from 50.0.2 to 51.0.1 \(\#687\) ([02c98711ecc46ca44932f46ad57b33b5169cf119](https://github.com/malsabbagh/review-sensei/commit/02c98711ecc46ca44932f46ad57b33b5169cf119)).
- fix\(v6\): scrub secrets in batch output prose and recover orphaned dispatches \(\#689\) ([d1c62a63008455bd985f13ce15d2f6294b538619](https://github.com/malsabbagh/review-sensei/commit/d1c62a63008455bd985f13ce15d2f6294b538619)).
- fix\(v6\): accept inherited drain anchors and recover attested continuity holds \(\#688\) ([5e4d43950afc3a0df0857166f0c8a953889ff820](https://github.com/malsabbagh/review-sensei/commit/5e4d43950afc3a0df0857166f0c8a953889ff820)).
- fix\(v6\): preserve rename pairing at &gt;=300 files and bound multi-batch merge \(\#690\) ([058d14b0bd15906efa0bb77f1a7a932f7335c86c](https://github.com/malsabbagh/review-sensei/commit/058d14b0bd15906efa0bb77f1a7a932f7335c86c)).
- Derive Decision defaults from the shared review budget \(\#693\) ([d5797a6987817b3a08bd3ad0daa56cd79e7e6eb2](https://github.com/malsabbagh/review-sensei/commit/d5797a6987817b3a08bd3ad0daa56cd79e7e6eb2)).
- Enable targeted evidence from sibling V6 review batches \(\#691\) ([4e3be5cd8c76ed8fefab2ebf071ce777de502c01](https://github.com/malsabbagh/review-sensei/commit/4e3be5cd8c76ed8fefab2ebf071ce777de502c01)).
- fix\(v6\): allow assigned batch paths as targeted scope references \(\#694\) ([0ed3e4d9f993c2e09efdf7d971b10e15acbe4c5b](https://github.com/malsabbagh/review-sensei/commit/0ed3e4d9f993c2e09efdf7d971b10e15acbe4c5b)).
- fix\(v6\): split oversized targeted bridge sibling diffs by hunk \(\#695\) ([1c8dbb9eb684e0fc54ee93bc94c600010b126cad](https://github.com/malsabbagh/review-sensei/commit/1c8dbb9eb684e0fc54ee93bc94c600010b126cad)).
- fix\(v6\): clarify targeted scope rules and prefer assigned hunks for split references \(\#696\) ([e44522ce0874c34b043cb56c10f04233233c9a5e](https://github.com/malsabbagh/review-sensei/commit/e44522ce0874c34b043cb56c10f04233233c9a5e)).
- fix\(v6\): classify bridge out-of-scope findings and allow file-level anchors on assigned split references \(\#697\) ([edf6c408e1676cb7985b023d37111f343591de45](https://github.com/malsabbagh/review-sensei/commit/edf6c408e1676cb7985b023d37111f343591de45)).
- fix\(v6\): normalize empty targeted head\_ranges and classify scope denial reasons \(\#698\) ([5ae55cea4ac6e894f6e371aa097bcbddd728a6fb](https://github.com/malsabbagh/review-sensei/commit/5ae55cea4ac6e894f6e371aa097bcbddd728a6fb)).
- Fix oversized targeted sibling hunks without dropping evidence \(\#702\) ([01fac709f7a7cbcb0d1f509626dc71d8772c4629](https://github.com/malsabbagh/review-sensei/commit/01fac709f7a7cbcb0d1f509626dc71d8772c4629)).
- Document when V6 verify can start fresh inference \(\#705\) ([fbfb7e628b76a972d50f289207fb1f43bdce1010](https://github.com/malsabbagh/review-sensei/commit/fbfb7e628b76a972d50f289207fb1f43bdce1010)).
- Verify and install an exact published Python wheel pair \(\#710\) ([4d8d9a4d83c0ba0afc06673186f6587afb76dad7](https://github.com/malsabbagh/review-sensei/commit/4d8d9a4d83c0ba0afc06673186f6587afb76dad7)).
- Keep head-local risk acceptance from retiring prior body findings \(\#712\) ([64a855ad4593b5d267e9767f1adff3ab73a70dea](https://github.com/malsabbagh/review-sensei/commit/64a855ad4593b5d267e9767f1adff3ab73a70dea)).
- Expose exact wire encoding for review and decision adapters \(\#709\) ([dd3e26208ba101a91a4ca4fd89e2aa0e3db72bbe](https://github.com/malsabbagh/review-sensei/commit/dd3e26208ba101a91a4ca4fd89e2aa0e3db72bbe)).
- Pack primary review and follow-up evidence by exact wire size \(\#711\) ([6ae37496cf724373b4780c09220e7436f5f022bf](https://github.com/malsabbagh/review-sensei/commit/6ae37496cf724373b4780c09220e7436f5f022bf)).
- Fix V6 deferred Decision verification deadline \(\#701\) ([0b9971b16e677dcc2c4b1e7445776133e9a13fda](https://github.com/malsabbagh/review-sensei/commit/0b9971b16e677dcc2c4b1e7445776133e9a13fda)).
- Record why legacy Decision reviews remain partial \(\#703\) ([05cc77ac1f9dd76cae26d79d87bb503e62b6091c](https://github.com/malsabbagh/review-sensei/commit/05cc77ac1f9dd76cae26d79d87bb503e62b6091c)).
- fix\(core\): recover from mixed evidence-scope and JSON failures \(\#699\) ([762b698f703a07e097b5494e1d504d0a9a0791c2](https://github.com/malsabbagh/review-sensei/commit/762b698f703a07e097b5494e1d504d0a9a0791c2)).
- fix\(core\): fit indivisible final evidence by compacting generated JSON \(\#721\) ([45aa92fbdfd12d5ac632028496c82b4055f5bffc](https://github.com/malsabbagh/review-sensei/commit/45aa92fbdfd12d5ac632028496c82b4055f5bffc)).
- Consolidate the Review Sensei v6 review queue \(\#722\) ([f134ff1d6120873b6c6f27c5bb815ddfa2407003](https://github.com/malsabbagh/review-sensei/commit/f134ff1d6120873b6c6f27c5bb815ddfa2407003)).
- Separate stable Release Marshal promotion from source v6 CI \(\#724\) ([e8ba70de7c6680956e950f74332d743c2a61e3be](https://github.com/malsabbagh/review-sensei/commit/e8ba70de7c6680956e950f74332d743c2a61e3be)).
- Meter hosted LLM calls separately from Decision API calls \(\#725\) ([06b0f98fdda92631c533b816252372f615b165ca](https://github.com/malsabbagh/review-sensei/commit/06b0f98fdda92631c533b816252372f615b165ca)).
- Remove the 48 KiB unqualified prompt ceiling; default prompt limits to 256 KiB \(\#726\) ([45e3cadd755e3d79deb3442d2d526888469e9ad9](https://github.com/malsabbagh/review-sensei/commit/45e3cadd755e3d79deb3442d2d526888469e9ad9)).
- Pack primary diffs up to the 256 KiB prompt window \(\#727\) ([ce0b684f5e3e24bca313f44117fa8c4776b4e9fc](https://github.com/malsabbagh/review-sensei/commit/ce0b684f5e3e24bca313f44117fa8c4776b4e9fc)).
- Allow an optional reserve of up to 32 hosted primary review calls \(\#728\) ([a1abd8e494219242f7691e2e4d63cc0819e45db3](https://github.com/malsabbagh/review-sensei/commit/a1abd8e494219242f7691e2e4d63cc0819e45db3)).
- fix\(v6\): raise repo Decision input cap, support manual dispatch rescan, and tighten scope prompt \(\#730\) ([a3fb1df70f81168bafb9d2f576e91c6dcd6a2dfb](https://github.com/malsabbagh/review-sensei/commit/a3fb1df70f81168bafb9d2f576e91c6dcd6a2dfb)).
- Verify native review verdicts before completing the v6 Actions job \(\#692\) ([2ca4b4870008e35c60261fda4d14c124d26d67be](https://github.com/malsabbagh/review-sensei/commit/2ca4b4870008e35c60261fda4d14c124d26d67be)).

## review-sensei-github 0.3.39 - 2026-12-13

- Pin `review-sensei==0.9.4`.

## 0.9.3 - 2026-12-06

Changes since [v0.9.2](https://github.com/malsabbagh/review-sensei/releases/tag/v0.9.2), from [783f4ff2ec936f92efcb40891fcb98d8b19706c7](https://github.com/malsabbagh/review-sensei/commit/783f4ff2ec936f92efcb40891fcb98d8b19706c7) through [e63a2e86c876f4855413862ebaef402bdf4e8d62](https://github.com/malsabbagh/review-sensei/commit/e63a2e86c876f4855413862ebaef402bdf4e8d62).

Previous annotated tag object: `d34081574c8c13f593fa2853642bbdfdea41e8f1`.

- docs: record released v0.9.2 ([9c7508e1592e4483cf4ba9802675ffe0e72f05dd](https://github.com/malsabbagh/review-sensei/commit/9c7508e1592e4483cf4ba9802675ffe0e72f05dd)).
- Qualify v6 recovery after accepted GitHub writes \(\#245\) \(\#599\) ([a044bea61c183e1004e1e6478c89c05c4e169661](https://github.com/malsabbagh/review-sensei/commit/a044bea61c183e1004e1e6478c89c05c4e169661)).
- Fence automatic v6 thread resolution against the live PR head \(\#598\) ([85df4189869b162c359b3da53110ff3da5de20fd](https://github.com/malsabbagh/review-sensei/commit/85df4189869b162c359b3da53110ff3da5de20fd)).
- Qualify multi-file throttle recovery and report unverified spend honestly \(\#601\) ([136788e8787f832b4505e5668b3ab7d91bbbb0d1](https://github.com/malsabbagh/review-sensei/commit/136788e8787f832b4505e5668b3ab7d91bbbb0d1)).
- Clarify standard v6 onboarding and preserve copied npm commands \(\#602\) ([0d167d0142a965b1cad600436b9adca9ee105beb](https://github.com/malsabbagh/review-sensei/commit/0d167d0142a965b1cad600436b9adca9ee105beb)).
- Qualify released v6 and rehearse installed writer handoff \(\#600\) ([6a9c4ad1250a34af8ca3a58675b8988841d127a7](https://github.com/malsabbagh/review-sensei/commit/6a9c4ad1250a34af8ca3a58675b8988841d127a7)).
- Add opt-in Ollama Cloud and OpenAI native decision APIs \(\#603\) ([9f6ce6507aa718cb447ba25ae069d1737c135e27](https://github.com/malsabbagh/review-sensei/commit/9f6ce6507aa718cb447ba25ae069d1737c135e27)).
- Add opt-in Gemini review and native decisions \(\#604\) ([d8740da7a64901c644ca18ec46095bdc523cecd1](https://github.com/malsabbagh/review-sensei/commit/d8740da7a64901c644ca18ec46095bdc523cecd1)).
- test\(providers\): qualify mixed review and decision credentials in core CLI \(\#605\) ([53225d7089e7dc983b0b91cda93603559005530f](https://github.com/malsabbagh/review-sensei/commit/53225d7089e7dc983b0b91cda93603559005530f)).
- Check every published competitor before linking a v6 finding \(\#606\) ([fc3a604aa333a159dfc206793cc9b87d1b3ebcb1](https://github.com/malsabbagh/review-sensei/commit/fc3a604aa333a159dfc206793cc9b87d1b3ebcb1)).
- Qualify same-head assessment and verify contention \(\#245\) \(\#607\) ([f12a97a7d3506d091fd6fce046f6e746d33ad136](https://github.com/malsabbagh/review-sensei/commit/f12a97a7d3506d091fd6fce046f6e746d33ad136)).
- Let public site content reflow across narrow viewports \(\#611\) ([6f351ea84a56d40bebf2eceaee23c4ede99de8eb](https://github.com/malsabbagh/review-sensei/commit/6f351ea84a56d40bebf2eceaee23c4ede99de8eb)).
- Verify V6 large-file hunks against exact Git blob lines \(\#610\) ([051186342024314be1937771042c64f41a175df5](https://github.com/malsabbagh/review-sensei/commit/051186342024314be1937771042c64f41a175df5)).
- Keep complete setup instructions accessible before JavaScript \(\#609\) ([c43dca724df346f7b2c33d832430f5a7885ae3fb](https://github.com/malsabbagh/review-sensei/commit/c43dca724df346f7b2c33d832430f5a7885ae3fb)).
- Withhold v6 reassessment when the current finding inventory is incomplete \(\#608\) ([7dc70fe4ad25b1811b6b6d27484bb53d4eb46a78](https://github.com/malsabbagh/review-sensei/commit/7dc70fe4ad25b1811b6b6d27484bb53d4eb46a78)).
- Enable Ollama Cloud Clef decisions for this repository \(\#612\) ([91cc17ba6112237bd6e9833644a3c22372c3b11a](https://github.com/malsabbagh/review-sensei/commit/91cc17ba6112237bd6e9833644a3c22372c3b11a)).
- Bind complete selected feedback to a v6 mention \(\#613\) ([2ee2bf01009a485cb53056a477ba624210e39cbb](https://github.com/malsabbagh/review-sensei/commit/2ee2bf01009a485cb53056a477ba624210e39cbb)).
- test\(decisions\): freeze a Clef finding-equivalence benchmark \(\#614\) ([ef59837feb401300c269f55f242a09c390d3f438](https://github.com/malsabbagh/review-sensei/commit/ef59837feb401300c269f55f242a09c390d3f438)).
- Fix v6 decision-only partial batches and same-head rescan recovery \(\#619\) ([02e66a7cf57aa0b54bcc43b6053b48ca699b705e](https://github.com/malsabbagh/review-sensei/commit/02e66a7cf57aa0b54bcc43b6053b48ca699b705e)).
- Protect explicit runner choice during managed v6 migration \(\#617\) ([42b72d9e427a128b62577ee70b92ecc20eaae27e](https://github.com/malsabbagh/review-sensei/commit/42b72d9e427a128b62577ee70b92ecc20eaae27e)).
- Point long GitHub throttle recovery to its original Actions job \(\#616\) ([53867fa7720e87a26daa7c5c6bcda6b48088c443](https://github.com/malsabbagh/review-sensei/commit/53867fa7720e87a26daa7c5c6bcda6b48088c443)).
- Fix v6 prior analysis hold recovery for verify and command sub-operations \(\#620\) ([cc977e0912bf895d2824544c101c18eea090368a](https://github.com/malsabbagh/review-sensei/commit/cc977e0912bf895d2824544c101c18eea090368a)).
- Allow exact-head reassessment of one pending v6 finding \(\#242\) \(\#618\) ([d4b8fd21ea3744b1fa3860c6eb22f2b0a82501b2](https://github.com/malsabbagh/review-sensei/commit/d4b8fd21ea3744b1fa3860c6eb22f2b0a82501b2)).
- Require complete current Git evidence for V6 reassessment \(\#615\) ([49929474f5abf28eefcc3a079ba160c49051e8b3](https://github.com/malsabbagh/review-sensei/commit/49929474f5abf28eefcc3a079ba160c49051e8b3)).
- Verify complete bounded V6 review publication and recovery \(\#241\) \(\#621\) ([8d9c7869c5d1f5e8c48bf01b824a1fe8046a1bea](https://github.com/malsabbagh/review-sensei/commit/8d9c7869c5d1f5e8c48bf01b824a1fe8046a1bea)).
- Explain unprocessed decision candidates without retaining provider payloads \(\#622\) ([9fb3994452837642a8709076f090745138d2652b](https://github.com/malsabbagh/review-sensei/commit/9fb3994452837642a8709076f090745138d2652b)).
- Continue untargeted V6 reassessment past unassessable findings \(\#623\) ([c176a6c202317cab3da1a4625754deaac639e846](https://github.com/malsabbagh/review-sensei/commit/c176a6c202317cab3da1a4625754deaac639e846)).
- Reassess cross-file V6 findings with a bounded joint verdict \(\#624\) ([161cbf3b0df37ecf51369ffd1bab26a63d3e0d7c](https://github.com/malsabbagh/review-sensei/commit/161cbf3b0df37ecf51369ffd1bab26a63d3e0d7c)).
- Accept bounded rounding in native Clef decisions \(\#628\) ([8d0b2d1215bb066910f15fe1415420e5e2a1e3b1](https://github.com/malsabbagh/review-sensei/commit/8d0b2d1215bb066910f15fe1415420e5e2a1e3b1)).
- Make the CLI onboarding link reachable and secondary text readable \(\#629\) ([6a37cca123862f5bc0198bf0d93ec8e31389a4dc](https://github.com/malsabbagh/review-sensei/commit/6a37cca123862f5bc0198bf0d93ec8e31389a4dc)).
- Qualify finding recovery across separate PR commits and review threads \(\#625\) ([413e4d5f702893c8bb32b0a1c099379a93fc1c03](https://github.com/malsabbagh/review-sensei/commit/413e4d5f702893c8bb32b0a1c099379a93fc1c03)).
- Preserve paid reassessment accounting across V6 restarts \(\#626\) ([b2ce9dd3a401e64a8f28a4fdcdb6ba9aaa8d1dfb](https://github.com/malsabbagh/review-sensei/commit/b2ce9dd3a401e64a8f28a4fdcdb6ba9aaa8d1dfb)).
- Verify original large finding baselines when a new commit arrives \(\#627\) ([99d4047a17b89323e30eb72de1c339660e1f50c1](https://github.com/malsabbagh/review-sensei/commit/99d4047a17b89323e30eb72de1c339660e1f50c1)).
- Qualify v6 cold restart before a native PR write \(\#631\) ([e9945c5aadc0fe7ffa728bb6d405e21399e23f43](https://github.com/malsabbagh/review-sensei/commit/e9945c5aadc0fe7ffa728bb6d405e21399e23f43)).
- Qualify installed v6 provider routing for reviews and mentions \(\#632\) ([915213ed2292a18398605bc7e12c6301081d7732](https://github.com/malsabbagh/review-sensei/commit/915213ed2292a18398605bc7e12c6301081d7732)).
- Separate provider evidence by role and release surface \(\#633\) ([e1fab183da9819244cde817a1d5e28656dca2a16](https://github.com/malsabbagh/review-sensei/commit/e1fab183da9819244cde817a1d5e28656dca2a16)).
- Grade blind Clef judgments separately from completion and blocker clearance \(\#634\) ([2a525b9a7541a201c9a741e4fd93d04a5166cc4d](https://github.com/malsabbagh/review-sensei/commit/2a525b9a7541a201c9a741e4fd93d04a5166cc4d)).
- Resume validated V6 cross-file reassessment parts from the PR \(\#635\) ([913e64df8f48ddddf1afb4cc2136a2d65bd03d42](https://github.com/malsabbagh/review-sensei/commit/913e64df8f48ddddf1afb4cc2136a2d65bd03d42)).
- Verify website support claims against retained release evidence \(\#636\) ([8864f20368e60cb13a9bfb31be8cb4b40335ec1d](https://github.com/malsabbagh/review-sensei/commit/8864f20368e60cb13a9bfb31be8cb4b40335ec1d)).
- Explain and verify safe operator reruns after interrupted reassessment \(\#638\) ([ab2c1be205ad3d2c0211b23f3aa6d8da73d38ce6](https://github.com/malsabbagh/review-sensei/commit/ab2c1be205ad3d2c0211b23f3aa6d8da73d38ce6)).
- Prepare hosted A/B/C proof for original finding resolution \(\#639\) ([61954c10e4c2e7666fbe8266f36b23871f85b22e](https://github.com/malsabbagh/review-sensei/commit/61954c10e4c2e7666fbe8266f36b23871f85b22e)).
- Guide first-review troubleshooting without losing PR evidence \(\#637\) ([9560bc5187aa8819b97c39ab037a0910488fbdd5](https://github.com/malsabbagh/review-sensei/commit/9560bc5187aa8819b97c39ab037a0910488fbdd5)).
- Pack V6 aggregate decisions by exact request size \(\#640\) ([eecfb17661a62dbda307b8f1c150c92216680672](https://github.com/malsabbagh/review-sensei/commit/eecfb17661a62dbda307b8f1c150c92216680672)).
- Preserve verified finding cost and blockers across interrupted delivery \(\#641\) ([cc2b476a033281a89dd89064699cd12d687dc84e](https://github.com/malsabbagh/review-sensei/commit/cc2b476a033281a89dd89064699cd12d687dc84e)).
- fix\(v6\): preserve findings across split publication boundaries \(\#642\) ([f9c6e5361459aecb7d61c574e86d7a24dcf2a6c6](https://github.com/malsabbagh/review-sensei/commit/f9c6e5361459aecb7d61c574e86d7a24dcf2a6c6)).
- Fit V6 decision follow-up evidence within existing budgets \(\#643\) ([e5bd34e64016469ad9342532733047028bfcd456](https://github.com/malsabbagh/review-sensei/commit/e5bd34e64016469ad9342532733047028bfcd456)).
- fix\(v6\): clear overridden carried-forward and superseded same-head threads \(\#644\) ([18d9ba1f56e8155bb9b463dd637a34d60688649e](https://github.com/malsabbagh/review-sensei/commit/18d9ba1f56e8155bb9b463dd637a34d60688649e)).
- fix\(v6\): explain ambiguous batch dispatch holds \(\#646\) ([9f04aece6a39e1d5108c41581f605bed6a44a6a3](https://github.com/malsabbagh/review-sensei/commit/9f04aece6a39e1d5108c41581f605bed6a44a6a3)).
- Match hosted file decisions to immutable per-file hunks \(\#648\) ([58e39e4b7211523820e0fad8abb523167e2b8c95](https://github.com/malsabbagh/review-sensei/commit/58e39e4b7211523820e0fad8abb523167e2b8c95)).
- Keep same-path split sections as hunk evidence in hosted review \(\#647\) ([bf764603b7168a86506c80d23aaa724983c445ce](https://github.com/malsabbagh/review-sensei/commit/bf764603b7168a86506c80d23aaa724983c445ce)).
- fix\(v6\): allow non-submission proof write on head-mismatch abort \(\#649\) ([a4ed7f3b9fc33dc629ae345660a37d576ee348f5](https://github.com/malsabbagh/review-sensei/commit/a4ed7f3b9fc33dc629ae345660a37d576ee348f5)).
- feat\(budget\): raise max\_provider\_calls ceiling and repo config to 64 \(\#650\) ([ca767e1e76e6e95ea67dcb8b4965495ded2e652d](https://github.com/malsabbagh/review-sensei/commit/ca767e1e76e6e95ea67dcb8b4965495ded2e652d)).
- fix\(v6\): count decision-only-partial batches in review status \(\#654\) ([baef8939398395bc5febdbe11cb26c52b2cecb96](https://github.com/malsabbagh/review-sensei/commit/baef8939398395bc5febdbe11cb26c52b2cecb96)).
- fix\(v6\): allow accounted unverified batch hold recovery \(\#653\) ([818662aed1d3be0fdc8adc2ae8f3f9eefcea86e8](https://github.com/malsabbagh/review-sensei/commit/818662aed1d3be0fdc8adc2ae8f3f9eefcea86e8)).
- fix\(diagnostics\): log fixed-vocabulary invalid\_provider\_output stage and reason \(\#655\) ([d4a77b6fa47e2b09c22ed0c4ecb2ce72e3eb79af](https://github.com/malsabbagh/review-sensei/commit/d4a77b6fa47e2b09c22ed0c4ecb2ce72e3eb79af)).
- fix\(v6\): keep rescan-superseded same-head holds cleared for continuation \(\#656\) ([87362fc433c03ecde76bf06c74921d7c92bd572f](https://github.com/malsabbagh/review-sensei/commit/87362fc433c03ecde76bf06c74921d7c92bd572f)).
- fix\(v6\): retry transient ledger reads and allow owner-anchored recovery for holdless slots \(\#658\) ([ae6b6f9dcbb1c6c3293fd463bb0a2e3dc1f7801d](https://github.com/malsabbagh/review-sensei/commit/ae6b6f9dcbb1c6c3293fd463bb0a2e3dc1f7801d)).
- fix\(v6\): assemble cross-batch decision evidence and decouple triage packing \(\#652\) ([869273310d18f5bd4767943b081d61a823f4656c](https://github.com/malsabbagh/review-sensei/commit/869273310d18f5bd4767943b081d61a823f4656c)).
- fix\(v6\): emit @reviewsensei review remaining on review\_remaining pause checkpoints \(\#659\) ([3f7097dddbd7a7359becf746d4de57bd23883aff](https://github.com/malsabbagh/review-sensei/commit/3f7097dddbd7a7359becf746d4de57bd23883aff)).
- fix\(v6\): recover post-revocation orphaned write intents across head moves \(\#651\) ([df9ee146c3fe84565751e8d38616937c0b9f25e3](https://github.com/malsabbagh/review-sensei/commit/df9ee146c3fe84565751e8d38616937c0b9f25e3)).
- refactor\(v6\): extract primary diff planner and prompt sizing into core \(\#645\) ([e63a2e86c876f4855413862ebaef402bdf4e8d62](https://github.com/malsabbagh/review-sensei/commit/e63a2e86c876f4855413862ebaef402bdf4e8d62)).

## review-sensei-github 0.3.38 - 2026-12-06

- Pin `review-sensei==0.9.3`.

## 0.9.2 - 2026-12-02

Changes since [v0.9.1](https://github.com/malsabbagh/review-sensei/releases/tag/v0.9.1), from [e959963efeeb1893235e4169455d24a5e1c86af6](https://github.com/malsabbagh/review-sensei/commit/e959963efeeb1893235e4169455d24a5e1c86af6) through [34bebda11be7cd9648a7978e2ed1b4f8539f379a](https://github.com/malsabbagh/review-sensei/commit/34bebda11be7cd9648a7978e2ed1b4f8539f379a).

Previous annotated tag object: `365f4ae8be9e0d19daffae9bcb129f0b088c3537`.

- docs: record released v0.9.1 ([9b87978a9b68bfd1812b46d503e7f5721f0017a0](https://github.com/malsabbagh/review-sensei/commit/9b87978a9b68bfd1812b46d503e7f5721f0017a0)).
- Qualify signed v6 finding verification and replay on installed wheels \(\#592\) ([b3a9a49870c97ef6e1dc1a480e3d5ce2c4f3f962](https://github.com/malsabbagh/review-sensei/commit/b3a9a49870c97ef6e1dc1a480e3d5ce2c4f3f962)).
- Add icons to V6 GitHub finding metadata \(\#593\) ([df252b335998f35c2ca70e4ec32d8f54ca83b338](https://github.com/malsabbagh/review-sensei/commit/df252b335998f35c2ca70e4ec32d8f54ca83b338)).
- Honor exact v6 dispositions for verified historical review threads \(\#594\) ([d6fb755750e2901ddf9729d784055befc797176e](https://github.com/malsabbagh/review-sensei/commit/d6fb755750e2901ddf9729d784055befc797176e)).
- Preserve model summaries separately from rendered v6 reviews \(\#595\) ([24cafe565fc90997309e8686579191b11ff64223](https://github.com/malsabbagh/review-sensei/commit/24cafe565fc90997309e8686579191b11ff64223)).
- Recover fresh V6 reviews after an accounted deadline hold \(\#590\) ([f7c13ec78fbd6db754ac4c947700ddf5c5786bc4](https://github.com/malsabbagh/review-sensei/commit/f7c13ec78fbd6db754ac4c947700ddf5c5786bc4)).
- Qualify v6 finding equivalence across Ollama and Jev \(\#591\) ([1c82b7b32ef52d97c6016d6e188cfd1feebda2cd](https://github.com/malsabbagh/review-sensei/commit/1c82b7b32ef52d97c6016d6e188cfd1feebda2cd)).
- Qualify installed v6 finding closure, native approval and check replay \(\#596\) ([374af0d44edec0f1d1443e0f39cf1c443e1b2237](https://github.com/malsabbagh/review-sensei/commit/374af0d44edec0f1d1443e0f39cf1c443e1b2237)).
- Reconcile duplicate v6 check delivery by native ID \(\#597\) ([34bebda11be7cd9648a7978e2ed1b4f8539f379a](https://github.com/malsabbagh/review-sensei/commit/34bebda11be7cd9648a7978e2ed1b4f8539f379a)).

## review-sensei-github 0.3.37 - 2026-12-02

- Pin `review-sensei==0.9.2`.

## 0.9.1 - 2026-12-01

Changes since [v0.9.0](https://github.com/malsabbagh/review-sensei/releases/tag/v0.9.0), from [b8bf8668407263e9ceff67572c7ea271c90e5d73](https://github.com/malsabbagh/review-sensei/commit/b8bf8668407263e9ceff67572c7ea271c90e5d73) through [b2f3fe573ae0ec249c5e721fd8f684990b00e693](https://github.com/malsabbagh/review-sensei/commit/b2f3fe573ae0ec249c5e721fd8f684990b00e693).

Previous annotated tag object: `41fd3c75712ec156914baf9c529a8dad6703e9b0`.

- docs: record released v0.9.0 ([8ef8709b76feed7ee0d42d62b90022407144b266](https://github.com/malsabbagh/review-sensei/commit/8ef8709b76feed7ee0d42d62b90022407144b266)).
- Route new installations and reinstalls through one v6 review writer \(\#531\) ([b1053a002810ab09bbeeb7d4f520b52edb0221bc](https://github.com/malsabbagh/review-sensei/commit/b1053a002810ab09bbeeb7d4f520b52edb0221bc)).
- feat: promote official review-sensei-v6.yml workflow and V6\_\* Worker vars \(\#533\) ([57425349d4462ffe36fc6d488c7e79fdde2d3a80](https://github.com/malsabbagh/review-sensei/commit/57425349d4462ffe36fc6d488c7e79fdde2d3a80)).
- ci: enable ReviewSensei v6 in repository review workflow \(\#532\) ([1955dfd25ddd3b74ea9cc0f2575548509ba31ec4](https://github.com/malsabbagh/review-sensei/commit/1955dfd25ddd3b74ea9cc0f2575548509ba31ec4)).
- fix\(cloudflare\): avoid escaping angle brackets before canonical SHA-256 hashing \(\#534\) ([d44bee3c3843f6b9e331d8bffc3b2b72debea09a](https://github.com/malsabbagh/review-sensei/commit/d44bee3c3843f6b9e331d8bffc3b2b72debea09a)).
- feat\(cloudflare\): make v6 the default target without V6\_REPOSITORIES allowlist \(\#535\) ([3a063231348cab2e02a8c2a950e64c8d4b6b9491](https://github.com/malsabbagh/review-sensei/commit/3a063231348cab2e02a8c2a950e64c8d4b6b9491)).
- feat\(skills\): add migrate-reviewsensei-v6 skill for third-party repo upgrades \(\#536\) ([52c12716dbda2ac7e9df2aab7460468dd088cb28](https://github.com/malsabbagh/review-sensei/commit/52c12716dbda2ac7e9df2aab7460468dd088cb28)).
- feat\(v6\): enforce operation\_entry, rescan mentions gate, artifacts output, and eyes reactions \(\#538\) ([91a5512d91e26e71abbad92fb0582bf6c2897bac](https://github.com/malsabbagh/review-sensei/commit/91a5512d91e26e71abbad92fb0582bf6c2897bac)).
- feat\(v6\): add optional hosted\_runner and diagnostics artifact upload \(\#537\) ([1319d8c287baff06b27e03d13ac3b75a4ad1c46c](https://github.com/malsabbagh/review-sensei/commit/1319d8c287baff06b27e03d13ac3b75a4ad1c46c)).
- feat\(v6\): bring fresh analysis fidelity to v5 parity \(Gaps \#6, \#10, \#11, \#14\) \(\#539\) ([f1746b4fcea75442dbaedf870f15ff4923e43a8e](https://github.com/malsabbagh/review-sensei/commit/f1746b4fcea75442dbaedf870f15ff4923e43a8e)).
- feat\(cloudflare\): allow multi-capability v6 onboarding leases and checks-scoped check\_run adoption \(\#540\) ([2bf98ac37f83a09d715ac7bd6c351ee4fde2f52c](https://github.com/malsabbagh/review-sensei/commit/2bf98ac37f83a09d715ac7bd6c351ee4fde2f52c)).
- feat\(v6\): cross-push verification and finding history \(Gap \#8\) \(\#541\) ([b9382d249f739e1a678e17fa292265d219ba98d7](https://github.com/malsabbagh/review-sensei/commit/b9382d249f739e1a678e17fa292265d219ba98d7)).
- feat\(v6\): add post-delivery check runs, auto-approval, and thread resolution \(Gaps \#1, \#4, \#5\) \(\#542\) ([af6df1e3ee3d33819df38b8dbc4beeebced9c2d9](https://github.com/malsabbagh/review-sensei/commit/af6df1e3ee3d33819df38b8dbc4beeebced9c2d9)).
- feat\(v6\): Wave 2B maintainer commands, overrides, and post-delivery clearances \(\#544\) ([c31542d8a606f637a2576ccb5936de2af6512ea1](https://github.com/malsabbagh/review-sensei/commit/c31542d8a606f637a2576ccb5936de2af6512ea1)).
- feat\(v6\): add bounded review\_remaining retained batch coverage and engine support \(Gap \#3\) \(\#545\) ([a0360d79fbb91989d883549b05090bf5a0371062](https://github.com/malsabbagh/review-sensei/commit/a0360d79fbb91989d883549b05090bf5a0371062)).
- feat\(v6\): evidence-backed reassessment of human replies \(Gap \#9\) \(\#546\) ([70af97ce0fc4d2ac441f2ea53fd97dc8d6fe727c](https://github.com/malsabbagh/review-sensei/commit/70af97ce0fc4d2ac441f2ea53fd97dc8d6fe727c)).
- Qualify the v6 workflow channel from its signed source \(\#543\) ([af327bda6242548b71dc0391b1aa446f963b3977](https://github.com/malsabbagh/review-sensei/commit/af327bda6242548b71dc0391b1aa446f963b3977)).
- feat\(v6\): wire Wave 2B maintainer commands, review\_remaining, and reassessment post-delivery \(\#547\) ([6a8bece004b5c4d99da00f324239d93d75c09eab](https://github.com/malsabbagh/review-sensei/commit/6a8bece004b5c4d99da00f324239d93d75c09eab)).
- Omit implicit settings from new ReviewSensei configs \(\#549\) ([747c6804d58b8d1b977e4a838e2f44859399d221](https://github.com/malsabbagh/review-sensei/commit/747c6804d58b8d1b977e4a838e2f44859399d221)).
- Verify v6 writer liveness with the coordinator’s Actions read access \(\#553\) ([f6dd2e5df790c5b62b0202e65f964146d338e7c4](https://github.com/malsabbagh/review-sensei/commit/f6dd2e5df790c5b62b0202e65f964146d338e7c4)).
- Fix v6 Worker qualification on large PR comment pages \(\#548\) ([bd4c3385567597a2566df7a9c7e98e05cc30074c](https://github.com/malsabbagh/review-sensei/commit/bd4c3385567597a2566df7a9c7e98e05cc30074c)).
- Stream v6 review inputs beyond 512 KiB \(\#552\) ([4271bd08490edde0b496d2e0f8425c40237763be](https://github.com/malsabbagh/review-sensei/commit/4271bd08490edde0b496d2e0f8425c40237763be)).
- Explain v6 mention refusals for App-attributed comments \(\#550\) ([fa4af4d9dd2dd71b5c2ab789fdff24782ac26d9e](https://github.com/malsabbagh/review-sensei/commit/fa4af4d9dd2dd71b5c2ab789fdff24782ac26d9e)).
- Converge v6 native approval from verified review receipts \(\#555\) ([e982a7b880876fb492ba9c7a0c89d8ca497623ae](https://github.com/malsabbagh/review-sensei/commit/e982a7b880876fb492ba9c7a0c89d8ca497623ae)).
- Recover incomplete review batches and start fresh on a new head \(\#556\) ([650a651dfd06a82ad211de154c2a1361cd3e9a9b](https://github.com/malsabbagh/review-sensei/commit/650a651dfd06a82ad211de154c2a1361cd3e9a9b)).
- Reconcile native reviews using the App-attributed write intent \(\#554\) ([66b1d92b8546279d5b692650def8bc1aa249d5ee](https://github.com/malsabbagh/review-sensei/commit/66b1d92b8546279d5b692650def8bc1aa249d5ee)).
- Recover interrupted v6 writer leases from the installed runner \(\#558\) ([6ee01c56f6916baca859fe2284a7530cf330089f](https://github.com/malsabbagh/review-sensei/commit/6ee01c56f6916baca859fe2284a7530cf330089f)).
- Keep reviewable hunks when one line exceeds the review limit \(\#560\) ([22be3663e6b4575576f7e9d6a0df0b7ae60e1e3d](https://github.com/malsabbagh/review-sensei/commit/22be3663e6b4575576f7e9d6a0df0b7ae60e1e3d)).
- Preserve blocking findings when v6 restores completed batches \(\#562\) ([0569a9f7c3b02f1d84c2c9e889b7b71166269926](https://github.com/malsabbagh/review-sensei/commit/0569a9f7c3b02f1d84c2c9e889b7b71166269926)).
- Validate native review comments against the exact PR diff \(\#564\) ([8fbef5eb13885a3c8602f908944bbae25fc95f13](https://github.com/malsabbagh/review-sensei/commit/8fbef5eb13885a3c8602f908944bbae25fc95f13)).
- Authorize v6 mention and command comments by authenticated user identity \(\#566\) ([966d8bd3ffa34ddefe7ef883131620ec5e167f84](https://github.com/malsabbagh/review-sensei/commit/966d8bd3ffa34ddefe7ef883131620ec5e167f84)).
- fix\(v6\): scope batch prior-finding instructions to batch paths \(\#568\) ([22b05c74eb99e499f932b9fb40a27f4e87edd294](https://github.com/malsabbagh/review-sensei/commit/22b05c74eb99e499f932b9fb40a27f4e87edd294)).
- Give v6 maintainer dispositions distinct finding targets \(\#565\) ([d3af648da7bf8c008a90e8919c22939842350351](https://github.com/malsabbagh/review-sensei/commit/d3af648da7bf8c008a90e8919c22939842350351)).
- fix: retry invalid provider output from stage complete calls \(\#570\) ([c4a28c77471ea2c2734c524dcf276a0cb7bcb34e](https://github.com/malsabbagh/review-sensei/commit/c4a28c77471ea2c2734c524dcf276a0cb7bcb34e)).
- Resume partial reviews from verified hunk checkpoints \(\#559\) ([e4e995f972e2d165e37f719bd7fc4c1e051a406e](https://github.com/malsabbagh/review-sensei/commit/e4e995f972e2d165e37f719bd7fc4c1e051a406e)).
- Preserve v6 writer lineage after a definitive mint refusal \(\#563\) ([deafcda25acc8f83ec0d7c26d8b88f2c95d8d97c](https://github.com/malsabbagh/review-sensei/commit/deafcda25acc8f83ec0d7c26d8b88f2c95d8d97c)).
- Resume a checkpointed v6 review once after GitHub’s rate limit resets \(\#561\) ([64dcb9f07d80ff00368dd17f956d2ef543e52a2f](https://github.com/malsabbagh/review-sensei/commit/64dcb9f07d80ff00368dd17f956d2ef543e52a2f)).
- fix\(v6\): allow multi-batch model calls when reconciling a lost publish write \(\#573\) ([4893720ee0934806d58377e411e41e634424d3ad](https://github.com/malsabbagh/review-sensei/commit/4893720ee0934806d58377e411e41e634424d3ad)).
- fix\(ci\): compact mandatory-rules docs and preserve deadline across verified throttle resume \(\#576\) ([1e02ab6a2ab1eed4b47220a975f5e4efb94d7c0b](https://github.com/malsabbagh/review-sensei/commit/1e02ab6a2ab1eed4b47220a975f5e4efb94d7c0b)).
- Include bounded PR batch inventory in v6 batch prompts \(\#567\) ([cf83e42a6e59dfc451fb8db594054ad5f109fda2](https://github.com/malsabbagh/review-sensei/commit/cf83e42a6e59dfc451fb8db594054ad5f109fda2)).
- fix\(v6\): surface carried-forward blockers in review body and gates \(\#569\) ([1f2015e1951d651a2368a0bee2949a018c89065d](https://github.com/malsabbagh/review-sensei/commit/1f2015e1951d651a2368a0bee2949a018c89065d)).
- fix\(v6\): resolve adopted batch outputs and partitioned manifests in maintainer commands \(\#574\) ([c968ea5958a721f55d0c29ec2b3485ec67efc9f5](https://github.com/malsabbagh/review-sensei/commit/c968ea5958a721f55d0c29ec2b3485ec67efc9f5)).
- Scope v6 batch findings to each batch's assigned paths \(\#571\) ([5f12891cb17b1d875dc9f88e3ab62931a67676ab](https://github.com/malsabbagh/review-sensei/commit/5f12891cb17b1d875dc9f88e3ab62931a67676ab)).
- fix\(v6\): explicitly verify cross-hunk and cross-file carried-forward fixes \(\#577\) ([a560f556d315779765f244404e8d8219f32df38b](https://github.com/malsabbagh/review-sensei/commit/a560f556d315779765f244404e8d8219f32df38b)).
- Make v6 GitHub reviews easier to scan \(\#578\) ([fc428357006972fc381d581731dc750169b11444](https://github.com/malsabbagh/review-sensei/commit/fc428357006972fc381d581731dc750169b11444)).
- Test cold recovery after GitHub accepts a blocking review \(\#581\) ([ed0968b5141c5c224432cadc58e24e41d9280af5](https://github.com/malsabbagh/review-sensei/commit/ed0968b5141c5c224432cadc58e24e41d9280af5)).
- fix\(v6\): clear prior-head analysis holds for continuation and attempt diagnostics \(\#580\) ([6a8c970fa2ff4bd86845c91c245b2207d3bdc451](https://github.com/malsabbagh/review-sensei/commit/6a8c970fa2ff4bd86845c91c245b2207d3bdc451)).
- Make the first-review instructions match the V6 runner and CLI \(\#584\) ([864219df97c62e574b833812b4105da1b71fe1b3](https://github.com/malsabbagh/review-sensei/commit/864219df97c62e574b833812b4105da1b71fe1b3)).
- Preserve carried-forward findings across renames and batched reviews \(\#572\) ([4e8a305d48cec344bb0d69ef5192e1c6778a2ad8](https://github.com/malsabbagh/review-sensei/commit/4e8a305d48cec344bb0d69ef5192e1c6778a2ad8)).
- Test installed V6 hunk coverage across a GitHub throttle \(\#582\) ([c63683a66a5b1a437f702dab27a21530b5cfbe38](https://github.com/malsabbagh/review-sensei/commit/c63683a66a5b1a437f702dab27a21530b5cfbe38)).
- chore\(deps\): bump the codeql-action group with 2 updates \(\#588\) ([8482bec6163810e315dd8e72955947ff4b64a50b](https://github.com/malsabbagh/review-sensei/commit/8482bec6163810e315dd8e72955947ff4b64a50b)).
- chore\(deps\): bump coverage from 7.17.4 to 7.17.5 \(\#585\) ([d471463c5fa0c48325c498ccf5b62e261e1f7617](https://github.com/malsabbagh/review-sensei/commit/d471463c5fa0c48325c498ccf5b62e261e1f7617)).
- chore\(deps\): bump anchore/sbom-action from 0.24.3 to 0.24.4 \(\#589\) ([013ee35147697db92e16490a91a538e3f6398f9f](https://github.com/malsabbagh/review-sensei/commit/013ee35147697db92e16490a91a538e3f6398f9f)).
- Verify V6 generated callers before setup PR writes \(\#583\) ([6c76c656e1b03c993181c180e0a31d4b75723ee4](https://github.com/malsabbagh/review-sensei/commit/6c76c656e1b03c993181c180e0a31d4b75723ee4)).
- chore\(deps\): bump pypi-attestations to 0.0.32 and sigstore to 4.6.0 \(\#586\) ([2445f01e3e71a5a222d697ecd18f37daaf7f3f32](https://github.com/malsabbagh/review-sensei/commit/2445f01e3e71a5a222d697ecd18f37daaf7f3f32)).
- Require explicit per-finding evidence before v6 resolves review threads \(\#579\) ([b2f3fe573ae0ec249c5e721fd8f684990b00e693](https://github.com/malsabbagh/review-sensei/commit/b2f3fe573ae0ec249c5e721fd8f684990b00e693)).

## review-sensei-github 0.3.36 - 2026-12-01

- Pin `review-sensei==0.9.1`.

## 0.9.0 - 2026-11-28

Changes since [v0.8.28](https://github.com/malsabbagh/review-sensei/releases/tag/v0.8.28), from [40b4f52face3402fc3a9cd51387bde7cf53c3951](https://github.com/malsabbagh/review-sensei/commit/40b4f52face3402fc3a9cd51387bde7cf53c3951) through [5ae9a1064e7bbc8eb9cb4ebb3dd0d09772eb0ecf](https://github.com/malsabbagh/review-sensei/commit/5ae9a1064e7bbc8eb9cb4ebb3dd0d09772eb0ecf).

Previous annotated tag object: `902312cffab823663c09b97bb1b1ee995b7a202b`.

- docs,github: add ADR 0144, v6 recovery proposal, and credential matrix \(\#509\) ([68c1b20df9ab72f6553ca2ed41ae029146e61f55](https://github.com/malsabbagh/review-sensei/commit/68c1b20df9ab72f6553ca2ed41ae029146e61f55)).
- github: add v6 dual-credential transport and rate-limit/permission classifiers \(\#510\) ([570deb2fa0aff5588306baa607a6f539c7ec2f82](https://github.com/malsabbagh/review-sensei/commit/570deb2fa0aff5588306baa607a6f539c7ec2f82)).
- docs: record released v0.8.28 ([91f4b19b72807acf8e2e094bf7ac6dc81f6a5f18](https://github.com/malsabbagh/review-sensei/commit/91f4b19b72807acf8e2e094bf7ac6dc81f6a5f18)).
- github: implement v6 recovery ledger, stability pagination, recovery engine, and Gap 10 diagnostics \(\#511\) ([b42bc20e5d0e3aed2884b3555650610d7848adcb](https://github.com/malsabbagh/review-sensei/commit/b42bc20e5d0e3aed2884b3555650610d7848adcb)).
- test: add v6 release-gate qualification suite covering all 8 gates \(\#512\) ([d886faca6f4018a5303456625bdf5ca2425e89e9](https://github.com/malsabbagh/review-sensei/commit/d886faca6f4018a5303456625bdf5ca2425e89e9)).
- github: isolate v6 REST and GraphQL quota buckets per credential \(\#513\) ([ff406a44754d5016fead2435e547b9fd0536e17b](https://github.com/malsabbagh/review-sensei/commit/ff406a44754d5016fead2435e547b9fd0536e17b)).
- v6 Phase 0 Issuance Audit &amp; Phase 1 Shared Coordinator Contract Freeze \(\#515\) ([fcd2c4fd8b07b96d44777b8bed8b058e149def73](https://github.com/malsabbagh/review-sensei/commit/fcd2c4fd8b07b96d44777b8bed8b058e149def73)).
- feat\(v6\): add one-writer pilot runner, coordinator client, callable workflow, and PR recovery tests \(\#517\) ([482eeb8559066bca6d4b08937a0e6f80b8965408](https://github.com/malsabbagh/review-sensei/commit/482eeb8559066bca6d4b08937a0e6f80b8965408)).
- docs\(v6\): freeze two-gate token clearance and write reconciliation contract \(\#518\) ([0c8d45f9c97f76f508b68899422a3638d7bbfdb7](https://github.com/malsabbagh/review-sensei/commit/0c8d45f9c97f76f508b68899422a3638d7bbfdb7)).
- v6 Phase 2 &amp; 4: Serialized Worker PR Coordinator, Token Escrow, and Revocation Tests \(\#516\) ([156759cf3f25b02fb30750f7e5c467c46e0860bf](https://github.com/malsabbagh/review-sensei/commit/156759cf3f25b02fb30750f7e5c467c46e0860bf)).
- feat\(v6\): two-gate Python runner, ledger, client, and reconciliation tests \(\#519\) ([9e928fb1a2ff8104336759bc3c3ded93a17844d1](https://github.com/malsabbagh/review-sensei/commit/9e928fb1a2ff8104336759bc3c3ded93a17844d1)).
- Fix v6 cross-runtime wire parity and reconciliation bounds \(\#520\) ([f03c87263279b9f6d63511bd09f6ff2459fa6737](https://github.com/malsabbagh/review-sensei/commit/f03c87263279b9f6d63511bd09f6ff2459fa6737)).
- fix\(cloudflare\): preserve token on 200 v6 lease acquire response \(\#521\) ([df1d2c351081abca088e20d0066b19066a0f7810](https://github.com/malsabbagh/review-sensei/commit/df1d2c351081abca088e20d0066b19066a0f7810)).
- feat\(v6\): remove HOLD-&gt;IDLE shortcut, persist initial results, and add integrated Worker acceptance qualification \(\#522\) ([a2ca7a5fd9828ae6f4f59b35e9ffd83caf9c0484](https://github.com/malsabbagh/review-sensei/commit/a2ca7a5fd9828ae6f4f59b35e9ffd83caf9c0484)).
- fix\(v6\): install workflow commit candidate, wire lazy fresh-PR analysis, and harden recovery transitions \(\#523\) ([5144fc7ca43c4fc1ed3594db3f5ea2c9bf251db5](https://github.com/malsabbagh/review-sensei/commit/5144fc7ca43c4fc1ed3594db3f5ea2c9bf251db5)).
- v6: complete diff inventory, restartable batching, and lossless delivery \(\#524\) ([048848f8395990286161629f94f3358d89167d2f](https://github.com/malsabbagh/review-sensei/commit/048848f8395990286161629f94f3358d89167d2f)).
- fix\(v6\): harden batch coverage, line=None replay, provider call budget, and pagination bounds \(\#525\) ([db0b0d59db63cdf995482e3bbff117a3f18bb765](https://github.com/malsabbagh/review-sensei/commit/db0b0d59db63cdf995482e3bbff117a3f18bb765)).
- fix\(v6\): recheck write authority per attempt and fail closed on corrupt App markers \(\#528\) ([bc17122bc9d8b9fa15d3cc7c08a481ac505076e8](https://github.com/malsabbagh/review-sensei/commit/bc17122bc9d8b9fa15d3cc7c08a481ac505076e8)).
- fix\(v6\): support resumable Worker reconciliation across capped/throttled scans \(\#530\) ([40e7d9487d05c84732a8a9ea610ef0ff52cdeb6b](https://github.com/malsabbagh/review-sensei/commit/40e7d9487d05c84732a8a9ea610ef0ff52cdeb6b)).
- v6: durable incomplete-batch call accounting and workflow wheel hashing \(\#526\) ([5f401d794950e9d4c3ad21a87a2b11d1c6350e59](https://github.com/malsabbagh/review-sensei/commit/5f401d794950e9d4c3ad21a87a2b11d1c6350e59)).
- feat\(v6\): split oversized batch plans into bounded parts and binding manifest \(\#527\) ([5ae9a1064e7bbc8eb9cb4ebb3dd0d09772eb0ecf](https://github.com/malsabbagh/review-sensei/commit/5ae9a1064e7bbc8eb9cb4ebb3dd0d09772eb0ecf)).

## review-sensei-github 0.3.35 - 2026-11-28

- Pin `review-sensei==0.9.0`.

## 0.8.28 - 2026-11-26

Changes since [v0.8.27](https://github.com/malsabbagh/review-sensei/releases/tag/v0.8.27), from [99f4a9cbb627b555e9132189d961e29827e07cbb](https://github.com/malsabbagh/review-sensei/commit/99f4a9cbb627b555e9132189d961e29827e07cbb) through [77dc79d5b5f1489178018bba2c30ec2988cfabe3](https://github.com/malsabbagh/review-sensei/commit/77dc79d5b5f1489178018bba2c30ec2988cfabe3).

Previous annotated tag object: `7172613b5da7189ff72f9a8c9605d55272a68338`.

- docs: record released v0.8.27 ([2a900db41383bcc23f0e98f1cca4648e9e2204bb](https://github.com/malsabbagh/review-sensei/commit/2a900db41383bcc23f0e98f1cca4648e9e2204bb)).
- Harden paged readback, no-transaction startup recovery, broker PR lookup retries, and historical executor diagnostics \(\#506\) ([283f6fb37424c052163c4aa69953ccac77a11e17](https://github.com/malsabbagh/review-sensei/commit/283f6fb37424c052163c4aa69953ccac77a11e17)).
- Add verified generated-mirror coverage and mandatory context overflow diagnostics \(\#505\) ([92c3d1ff50c8533bfffb21f677bdfc229afe4fa3](https://github.com/malsabbagh/review-sensei/commit/92c3d1ff50c8533bfffb21f677bdfc229afe4fa3)).
- Handle benign PR/base lifecycle races and terminal reruns cleanly in hosted runs \(\#504\) ([a98a15d2489d052209d8ef2afcb963e70baa5cec](https://github.com/malsabbagh/review-sensei/commit/a98a15d2489d052209d8ef2afcb963e70baa5cec)).
- Offload overflow body explanations to verified companion prose reviews \(\#507\) ([e77fb906fa40e14c3c8b00fe50ed1c33e7ff90f3](https://github.com/malsabbagh/review-sensei/commit/e77fb906fa40e14c3c8b00fe50ed1c33e7ff90f3)).
- Handle originalCommit on drift thread updates and prevent Tier 4 same-file collision \(\#508\) ([77dc79d5b5f1489178018bba2c30ec2988cfabe3](https://github.com/malsabbagh/review-sensei/commit/77dc79d5b5f1489178018bba2c30ec2988cfabe3)).

## review-sensei-github 0.3.34 - 2026-11-26

- Pin `review-sensei==0.8.28`.

## 0.8.27 - 2026-11-26

Changes since [v0.8.26](https://github.com/malsabbagh/review-sensei/releases/tag/v0.8.26), from [71388ea45480c7ba1b41b19ad99ebf02c13713a9](https://github.com/malsabbagh/review-sensei/commit/71388ea45480c7ba1b41b19ad99ebf02c13713a9) through [4b4cea7af07664a85a73788647e8d84f8aacb53b](https://github.com/malsabbagh/review-sensei/commit/4b4cea7af07664a85a73788647e8d84f8aacb53b).

Previous annotated tag object: `cdc5ead4474a682bded330de38d96d5a25e7deec`.

- docs: record released v0.8.26 ([fed5fb462cb20f730d4d66f7f1189037ba9b9056](https://github.com/malsabbagh/review-sensei/commit/fed5fb462cb20f730d4d66f7f1189037ba9b9056)).
- Show consistent next safe action when a review stalls \(\#500\) ([f9c2dbd7ecfbcc283373cf4d96d8ffd1bde635d4](https://github.com/malsabbagh/review-sensei/commit/f9c2dbd7ecfbcc283373cf4d96d8ffd1bde635d4)).
- Scope supplemental documents for version-only dependency updates \(\#501\) ([560766ce11459706a687bdd0d18b586fab861984](https://github.com/malsabbagh/review-sensei/commit/560766ce11459706a687bdd0d18b586fab861984)).
- Test publication recovery after a workflow lookup outage \(\#502\) ([3d0bc8ced59d5c213a23f45ab0b6f863c61d4696](https://github.com/malsabbagh/review-sensei/commit/3d0bc8ced59d5c213a23f45ab0b6f863c61d4696)).
- Fix hosted lifecycle gaps across broker lookup, publication recovery, command settlement, capacity, and drift matching \(\#503\) ([4b4cea7af07664a85a73788647e8d84f8aacb53b](https://github.com/malsabbagh/review-sensei/commit/4b4cea7af07664a85a73788647e8d84f8aacb53b)).

## review-sensei-github 0.3.33 - 2026-11-26

- Pin `review-sensei==0.8.27`.

## 0.8.26 - 2026-11-25

Changes since [v0.8.25](https://github.com/malsabbagh/review-sensei/releases/tag/v0.8.25), from [9ced89b99d5a25158acbd27fda53f3c696841076](https://github.com/malsabbagh/review-sensei/commit/9ced89b99d5a25158acbd27fda53f3c696841076) through [e8631447482de45ca39c4eef1e817d752da48187](https://github.com/malsabbagh/review-sensei/commit/e8631447482de45ca39c4eef1e817d752da48187).

Previous annotated tag object: `3b7babd71c7fc678847754b8114a0bab92f6b335`.

- chore\(deps\): bump actions/create-github-app-token from 3.3.0 to 3.4.0 \(\#498\) ([6a799ca8976526a7e2ea8616b8651badfc42515c](https://github.com/malsabbagh/review-sensei/commit/6a799ca8976526a7e2ea8616b8651badfc42515c)).
- chore\(deps\): bump coverage from 7.17.3 to 7.17.4 \(\#496\) ([54543d8805a7a6633cf7a40130ab88e903c55488](https://github.com/malsabbagh/review-sensei/commit/54543d8805a7a6633cf7a40130ab88e903c55488)).
- chore\(deps\): bump ruff from 0.17.5 to 0.17.6 \(\#495\) ([30aaaf3fdc334a17a973bced20d82186ee41a79d](https://github.com/malsabbagh/review-sensei/commit/30aaaf3fdc334a17a973bced20d82186ee41a79d)).
- chore\(deps\): bump the codeql-action group with 2 updates \(\#497\) ([cd241ffed04f7b4441d5fb3baf3584dd98a92b48](https://github.com/malsabbagh/review-sensei/commit/cd241ffed04f7b4441d5fb3baf3584dd98a92b48)).
- chore\(deps\): bump pyyaml from 6.0.3 to 6.0.4 \(\#494\) ([e8631447482de45ca39c4eef1e817d752da48187](https://github.com/malsabbagh/review-sensei/commit/e8631447482de45ca39c4eef1e817d752da48187)).

## review-sensei-github 0.3.32 - 2026-11-25

- Pin `review-sensei==0.8.26`.

## 0.8.25 - 2026-11-24

Changes since [v0.8.24](https://github.com/malsabbagh/review-sensei/releases/tag/v0.8.24), from [fa17524bda0ed310ada7e1ee849ba660341eae57](https://github.com/malsabbagh/review-sensei/commit/fa17524bda0ed310ada7e1ee849ba660341eae57) through [1ddee6d7ad66061193825787d346e23f18d559f0](https://github.com/malsabbagh/review-sensei/commit/1ddee6d7ad66061193825787d346e23f18d559f0).

Previous annotated tag object: `1941f6ace7a8c8d8c4ee1efa083b03b6694eb85a`.

- docs: record released v0.8.24 ([44475ff5df8d0b146407b0e2c0bff6a9380ecced](https://github.com/malsabbagh/review-sensei/commit/44475ff5df8d0b146407b0e2c0bff6a9380ecced)).
- fix: private-repo capability scopes, check-read token propagation, and GraphQL diagnostics \(\#499\) ([1ddee6d7ad66061193825787d346e23f18d559f0](https://github.com/malsabbagh/review-sensei/commit/1ddee6d7ad66061193825787d346e23f18d559f0)).

## review-sensei-github 0.3.31 - 2026-11-24

- Pin `review-sensei==0.8.25`.

## 0.8.24 - 2026-11-24

Changes since [v0.8.23](https://github.com/malsabbagh/review-sensei/releases/tag/v0.8.23), from [4f4ba153e4f625e29b9daab1ab9fe30fe07913c2](https://github.com/malsabbagh/review-sensei/commit/4f4ba153e4f625e29b9daab1ab9fe30fe07913c2) through [1b66fe7b18b5deaaeadcf0566b678487baa6c1b6](https://github.com/malsabbagh/review-sensei/commit/1b66fe7b18b5deaaeadcf0566b678487baa6c1b6).

Previous annotated tag object: `e487cf73f98d5e8df4004c9d4c4dc7f9ce606d64`.

- docs: record released v0.8.23 ([ed7fc66b17650ada275f0a84a2da37b36e7b1fc8](https://github.com/malsabbagh/review-sensei/commit/ed7fc66b17650ada275f0a84a2da37b36e7b1fc8)).
- fix: resolve pre-write settlement, GraphQL retry, dictionary recovery, and binary partial bugs \(\#482\) ([da187344663858cc7274570f413be7dd2245f424](https://github.com/malsabbagh/review-sensei/commit/da187344663858cc7274570f413be7dd2245f424)).
- fix\(recovery,github\): P0 exact-attempt cessation, G08 owner overlap, and PR \#482 follow-ups \(\#483\) ([7473b745926ed1b99c033c351c1f518c5821b29c](https://github.com/malsabbagh/review-sensei/commit/7473b745926ed1b99c033c351c1f518c5821b29c)).
- Plan byte-aware issue comment pages across receipt and fence paths \(\#488\) ([20f2a74d013383e73a847ad1f21a5b52dfb58f32](https://github.com/malsabbagh/review-sensei/commit/20f2a74d013383e73a847ad1f21a5b52dfb58f32)).
- fix\(containment,recovery\): harden G02 writer fencing and G03/G29/G30/G31 offline recovery \(\#484\) ([1fa3bcb1b1913013c6b3cdfbd1feb2cb0182a533](https://github.com/malsabbagh/review-sensei/commit/1fa3bcb1b1913013c6b3cdfbd1feb2cb0182a533)).
- Complete G11 provenance, G12 capacity/interruption, G15 enrollment bridge, and G17 recovery context gaps \(\#485\) ([3853cc9ea66c4f8dd6ef8e8975ba82968e0180e4](https://github.com/malsabbagh/review-sensei/commit/3853cc9ea66c4f8dd6ef8e8975ba82968e0180e4)).
- fix\(lifecycle\): close G10, G14, and G16 restart, drift, and rollover gaps \(\#486\) ([dc5eea20c6ab53c264ddd43bff0ec52ea20a9b66](https://github.com/malsabbagh/review-sensei/commit/dc5eea20c6ab53c264ddd43bff0ec52ea20a9b66)).
- Harden G13 accepted history, G27 source lifecycle composition, and G32 unstarted cancellation \(\#487\) ([abe84cf0b7e92dbacb80422a5f31859b115a40c9](https://github.com/malsabbagh/review-sensei/commit/abe84cf0b7e92dbacb80422a5f31859b115a40c9)).
- fix: allow single-page multi-part lifecycle checkpoints and step-down recovery scans \(\#490\) ([1dd59dbfc95f5565f714ecea30c29aebfad90070](https://github.com/malsabbagh/review-sensei/commit/1dd59dbfc95f5565f714ecea30c29aebfad90070)).
- fix\(review\): inject batch scope context, boundary-aware subdivision, and rename coverage parity \(\#491\) ([9656084b2fc95ce7138911b3aa3ae1590d859dec](https://github.com/malsabbagh/review-sensei/commit/9656084b2fc95ce7138911b3aa3ae1590d859dec)).
- fix: close cross-PR cessation, multipage pricing, and reassessment key parity gaps \(\#492\) ([64003470cb226941d8daf279a2e25ff005697323](https://github.com/malsabbagh/review-sensei/commit/64003470cb226941d8daf279a2e25ff005697323)).
- test\(dist\_safe\): add installed-wheel integrated gap composition contract \(\#493\) ([88390ecfea3c910e04bf619d42ca21f6017eddef](https://github.com/malsabbagh/review-sensei/commit/88390ecfea3c910e04bf619d42ca21f6017eddef)).
- Qualify Python releases and signed v5 independently of npm \(\#489\) ([1b66fe7b18b5deaaeadcf0566b678487baa6c1b6](https://github.com/malsabbagh/review-sensei/commit/1b66fe7b18b5deaaeadcf0566b678487baa6c1b6)).

## review-sensei-github 0.3.30 - 2026-11-24

- Pin `review-sensei==0.8.24`.

## 0.8.23 - 2026-11-22

Changes since [v0.8.22](https://github.com/malsabbagh/review-sensei/releases/tag/v0.8.22), from [51b1d91f63a0c86f17a0526e1d2f60bcc8dd00ce](https://github.com/malsabbagh/review-sensei/commit/51b1d91f63a0c86f17a0526e1d2f60bcc8dd00ce) through [e016d09abb6e75db321bb4b6e58a5ed593464404](https://github.com/malsabbagh/review-sensei/commit/e016d09abb6e75db321bb4b6e58a5ed593464404).

Previous annotated tag object: `6ee2832c37252abea4ce1bd28f77365b3fec9513`.

- Fix installed Python qualification pagination and lifecycle scheduling \(\#476\) ([ceda47dc1f1dfd41abe392dfede61c5cf68ff2e7](https://github.com/malsabbagh/review-sensei/commit/ceda47dc1f1dfd41abe392dfede61c5cf68ff2e7)).
- Cut Python 3.11 installed lifecycle overhead and expose qualification progress \(\#477\) ([bce57cb31219a5c22316d5f77085b15369814ef9](https://github.com/malsabbagh/review-sensei/commit/bce57cb31219a5c22316d5f77085b15369814ef9)).
- Remove avoidable tracing and loopback setup cost from qualifications \(\#478\) ([06c1bd6e4b1dedffc5aa5d470f0aafbcee72d90f](https://github.com/malsabbagh/review-sensei/commit/06c1bd6e4b1dedffc5aa5d470f0aafbcee72d90f)).
- fix: allow state-advancing disposition commands past semantic no-progress stop \(\#470\) ([8dd272f75fd57c3e80d4e4a9f43d7ff1f0c59790](https://github.com/malsabbagh/review-sensei/commit/8dd272f75fd57c3e80d4e4a9f43d7ff1f0c59790)).
- fix\(github\): close confirmed withheld-approval accounting runs \(\#471\) ([f401f115542da02a463f7c07c1dd29e0f407bbdd](https://github.com/malsabbagh/review-sensei/commit/f401f115542da02a463f7c07c1dd29e0f407bbdd)).
- Hold legacy finding-inventory migration and policy drift before session rollover \(\#472\) ([33122c5d831e1229fc2dc086b69580f7b736de04](https://github.com/malsabbagh/review-sensei/commit/33122c5d831e1229fc2dc086b69580f7b736de04)).
- Reconstruct Attempt-2 recovery contexts with trusted overrides and custom stages \(\#473\) ([1b3fa9d8fb494a908873665853c6e02baf697f50](https://github.com/malsabbagh/review-sensei/commit/1b3fa9d8fb494a908873665853c6e02baf697f50)).
- Fix pre-effect command stranding and add opt-in G32 CLI cancellation \(\#474\) ([f7a2229b64cfca9479e922e06d2895af45b7daf1](https://github.com/malsabbagh/review-sensei/commit/f7a2229b64cfca9479e922e06d2895af45b7daf1)).
- fix\(github\): wire ADR 0142 prospective abort close witness \(\#475\) ([a1e0be59257d873ee8ce3f36c655f940820c9052](https://github.com/malsabbagh/review-sensei/commit/a1e0be59257d873ee8ce3f36c655f940820c9052)).
- fix\(github\): fix advisory drift promotion crash and add authenticated pre-write settlement recovery \(\#479\) ([330f5e96d7cdb46de16882da238771e245cae6c7](https://github.com/malsabbagh/review-sensei/commit/330f5e96d7cdb46de16882da238771e245cae6c7)).
- fix\(approval\): separate coverage from findings and enforce reconstruction parity \(\#480\) ([e8413fded43a8086bf090fde838c70df7fbe5e99](https://github.com/malsabbagh/review-sensei/commit/e8413fded43a8086bf090fde838c70df7fbe5e99)).
- fix\(capacity\): break down preflight budget and prove K=1..5 fit within 512 \(\#481\) ([e016d09abb6e75db321bb4b6e58a5ed593464404](https://github.com/malsabbagh/review-sensei/commit/e016d09abb6e75db321bb4b6e58a5ed593464404)).

## review-sensei-github 0.3.29 - 2026-11-22

- Pin `review-sensei==0.8.23`.

## 0.8.22 - 2026-11-19

- Add a purpose-bound durable finding lifecycle, cold reply/command consumers,
  exact native receipt reconciliation and complete-tail capacity guards. Retain
  hidden obligations, uncertainty and original funding across restarts.
- Compress complete pending checkpoints against authenticated immutable base
  snapshots without dropping history or increasing storage and response limits.
- Carry bounded accepted-action semantic history through authenticated terminal
  accounting, and preserve original recovery-context file privacy on cold reads.
- Refuse incomplete enrolled trust observations rather than inventing actor IDs
  or copying missing live facts from enrollment. Keep historical incident packet
  labels bound to their exact repository identities.
- Add an opt-in signed broker current-observation contract using existing reads.
  Legacy requests stay the default; durable trust enrollment and permission
  history continuity remain separately required.
- These are source changes, not deployment, historical settlement or completion
  of every lifecycle gap. Missing original evidence and decision-gated authority
  contracts remain explicit holds.

## review-sensei-github 0.3.28 - 2026-11-19

- Pin `review-sensei==0.8.22`.

## 0.8.21 - 2026-11-12

Changes since [v0.8.20](https://github.com/malsabbagh/review-sensei/releases/tag/v0.8.20), from [a4c605c51162dd37dc1b938e6e77fb535ff6a566](https://github.com/malsabbagh/review-sensei/commit/a4c605c51162dd37dc1b938e6e77fb535ff6a566) through [98ec9789e5f060a4dc0b73144780ba6a89a0082b](https://github.com/malsabbagh/review-sensei/commit/98ec9789e5f060a4dc0b73144780ba6a89a0082b).

Previous annotated tag object: `ffaf25468dbf682e43cb09bbfb047b6bd86c393e`.

- docs: record released v0.8.20 ([0650ea1d93b882f663f12d03e66c7593a0d7e88c](https://github.com/malsabbagh/review-sensei/commit/0650ea1d93b882f663f12d03e66c7593a0d7e88c)).
- Harden read-only completion query validation \(\#413\) ([189e875f917e24619726dd75c3f77540cef67d06](https://github.com/malsabbagh/review-sensei/commit/189e875f917e24619726dd75c3f77540cef67d06)).
- Balance branch coverage with measured class timings \(\#414\) ([a3aede12a25c76a58b06f0b98a2797e53af4577a](https://github.com/malsabbagh/review-sensei/commit/a3aede12a25c76a58b06f0b98a2797e53af4577a)).
- Balance Windows checkout workers with measured timings \(\#415\) ([6ed47a3dbef22cf597896be1c070c6fd71f1edd3](https://github.com/malsabbagh/review-sensei/commit/6ed47a3dbef22cf597896be1c070c6fd71f1edd3)).
- Run macOS checkout tests in isolated workers \(\#416\) ([f006538cd4bd097f19a37e7d5eb0a96de350e145](https://github.com/malsabbagh/review-sensei/commit/f006538cd4bd097f19a37e7d5eb0a96de350e145)).
- Preserve installed-suite hooks and exact test accounting \(\#417\) ([cfc4cc9ed12b494d0b70382034b04c133c890c16](https://github.com/malsabbagh/review-sensei/commit/cfc4cc9ed12b494d0b70382034b04c133c890c16)).
- Retain bounded review accounting finalization observations \(\#419\) ([e91a7e4b8c6c6fdb9d61b906e0bc3c7ee47432c8](https://github.com/malsabbagh/review-sensei/commit/e91a7e4b8c6c6fdb9d61b906e0bc3c7ee47432c8)).
- Preserve checkout hooks and restore isolated scheduling \(\#418\) ([9333f51391fc4a98bd6014c74b7f04f6df01fcfc](https://github.com/malsabbagh/review-sensei/commit/9333f51391fc4a98bd6014c74b7f04f6df01fcfc)).
- chore\(deps\): bump mypy from 2.4.0 to 2.4.1 \(\#420\) ([b86cc2b76d093ff249b7ac6082064ca0b2b849d0](https://github.com/malsabbagh/review-sensei/commit/b86cc2b76d093ff249b7ac6082064ca0b2b849d0)).
- chore\(deps\): bump ruff from 0.17.2 to 0.17.3 \(\#421\) ([22b554a8e5d569a878b89662d011941e9dba0821](https://github.com/malsabbagh/review-sensei/commit/22b554a8e5d569a878b89662d011941e9dba0821)).
- Fix hosted supersession cleanup capability \(\#422\) ([baa473a51705ef68bea4ef9d69b0efbb8d31fc6c](https://github.com/malsabbagh/review-sensei/commit/baa473a51705ef68bea4ef9d69b0efbb8d31fc6c)).
- Clarify routing-only workflow preflight \(\#424\) ([0a5e608e2cf3b06edc0070f466e9e62e564edd1b](https://github.com/malsabbagh/review-sensei/commit/0a5e608e2cf3b06edc0070f466e9e62e564edd1b)).
- Document and test reviews of conflicted branches \(\#429\) ([7cf11698e6ed3e8b496d59f83603bafc9aea00a7](https://github.com/malsabbagh/review-sensei/commit/7cf11698e6ed3e8b496d59f83603bafc9aea00a7)).
- Reject malformed draft flags before publication \(\#425\) ([a75cbb535a9df4091159a569c6effbbe68053045](https://github.com/malsabbagh/review-sensei/commit/a75cbb535a9df4091159a569c6effbbe68053045)).
- Bind generated replies to their prepared base context \(\#428\) ([0da8016302ab8a8b0876e54ae0f4f5385a82b80e](https://github.com/malsabbagh/review-sensei/commit/0da8016302ab8a8b0876e54ae0f4f5385a82b80e)).
- Add reader-only support for prospective G34 retained results \(\#431\) ([90bf2552676e71438e56bb22fef7c14d74fc9d68](https://github.com/malsabbagh/review-sensei/commit/90bf2552676e71438e56bb22fef7c14d74fc9d68)).
- Authenticate bounded observed action-result ancestry \(\#436\) ([a5c0cd1584d73ddebc18784a57d33e3c13301afc](https://github.com/malsabbagh/review-sensei/commit/a5c0cd1584d73ddebc18784a57d33e3c13301afc)).
- chore\(deps\): bump pypi-attestations from 0.0.30 to 0.0.31 \(\#435\) ([c6536b1fe34bc2496ca9c8eb864b14f2aceadba1](https://github.com/malsabbagh/review-sensei/commit/c6536b1fe34bc2496ca9c8eb864b14f2aceadba1)).
- chore\(deps\): bump ruff from 0.17.3 to 0.17.4 \(\#432\) ([dbedd17c693656473ea59d99c659084faba052cf](https://github.com/malsabbagh/review-sensei/commit/dbedd17c693656473ea59d99c659084faba052cf)).
- chore\(deps\): bump coverage from 7.17.0 to 7.17.2 \(\#434\) ([fedfa7d6caac9bb0ad54b367013c620763bd5de4](https://github.com/malsabbagh/review-sensei/commit/fedfa7d6caac9bb0ad54b367013c620763bd5de4)).
- Test partial predecessor command admission boundaries \(\#430\) ([233cceb5f134ececdd014f3e50133abfcd0a5263](https://github.com/malsabbagh/review-sensei/commit/233cceb5f134ececdd014f3e50133abfcd0a5263)).
- Preserve clean cancellation during HTTP response construction \(\#437\) ([76718d10923654cb6464c24f7b6480682862fc3f](https://github.com/malsabbagh/review-sensei/commit/76718d10923654cb6464c24f7b6480682862fc3f)).
- chore\(deps\): bump the codeql-action group with 2 updates \(\#433\) ([c40f341e48aaf321a8ea0f11f695c6377ce6f53b](https://github.com/malsabbagh/review-sensei/commit/c40f341e48aaf321a8ea0f11f695c6377ce6f53b)).
- Preserve bounded pull-request lookup failure evidence \(\#439\) ([4dd0ea1f65a8b2508da0c310b8968e995f350a6d](https://github.com/malsabbagh/review-sensei/commit/4dd0ea1f65a8b2508da0c310b8968e995f350a6d)).
- Preserve bounded primary and cleanup diagnostics \(\#423\) ([1af38c27f62a77a779c4b59d924a5970fd84f2d5](https://github.com/malsabbagh/review-sensei/commit/1af38c27f62a77a779c4b59d924a5970fd84f2d5)).
- Synchronize routing preflight architecture rules \(\#426\) ([63d24ebb2a0b02e1fc3d28cc927d90c42cd4cc6b](https://github.com/malsabbagh/review-sensei/commit/63d24ebb2a0b02e1fc3d28cc927d90c42cd4cc6b)).
- Close fresh review accounting after a proven check rejection \(\#440\) ([eeb306498601156f958a9af223851c5049af23d1](https://github.com/malsabbagh/review-sensei/commit/eeb306498601156f958a9af223851c5049af23d1)).
- Add opt-in bounded review decision providers \(\#427\) ([3b749a37a32d142cfb21e4ef487665361c8f95b3](https://github.com/malsabbagh/review-sensei/commit/3b749a37a32d142cfb21e4ef487665361c8f95b3)).
- Qualify an unconnected canonical recovery authority candidate \(\#438\) ([546c7cb354dba173ba53b2db54f1591ac5aa991f](https://github.com/malsabbagh/review-sensei/commit/546c7cb354dba173ba53b2db54f1591ac5aa991f)).
- Cover post-header PR lookup transport failure \(\#441\) ([a26fe480df541d3c1af5bf27dd7a43c44510a4c1](https://github.com/malsabbagh/review-sensei/commit/a26fe480df541d3c1af5bf27dd7a43c44510a4c1)).
- Close Batch 3 historical recovery matrix, pre-entry abort, pending reassessment, and publication overflow gaps \(G03, G29, G30, G31\) \(\#449\) ([8fe73f07fcb1b328c7cab4bf60a902a14775f26d](https://github.com/malsabbagh/review-sensei/commit/8fe73f07fcb1b328c7cab4bf60a902a14775f26d)).
- Close Batch 1 provenance, recovery context, representability and capacity gaps \(G11, G17, G34, G12\) \(\#448\) ([6db7e78101a3bc6759e232ca53b21d9c062b2614](https://github.com/malsabbagh/review-sensei/commit/6db7e78101a3bc6759e232ca53b21d9c062b2614)).
- Close Batch 2 stale-ledger fencing, concurrency, unstarted-action recovery, and source-comment lifecycle gaps \(G02, G08, G32, G27\) \(\#446\) ([31708755338c85c75500f638e5d82a211e7b4230](https://github.com/malsabbagh/review-sensei/commit/31708755338c85c75500f638e5d82a211e7b4230)).
- Close Batch 4 finding window, drift, artifact authority, and trust transition gaps \(G10, G16, G14, G15\) \(\#445\) ([44ad1b7a75c94405a5c3b038308986193a5af008](https://github.com/malsabbagh/review-sensei/commit/44ad1b7a75c94405a5c3b038308986193a5af008)).
- feat\(github\): codify event routing, convergence, and merge-queue contracts \(G01, G07, G13, G26, G28\) \(\#443\) ([598e791ce0cbeffd0bdaa9e08e290ddae8da361d](https://github.com/malsabbagh/review-sensei/commit/598e791ce0cbeffd0bdaa9e08e290ddae8da361d)).
- Formalize operational limits, title freshness, policy drift, and quota boundaries \(G09, G19, G20, G21, G25\) \(\#444\) ([45452f0e2e33dc4530aff6fb003ba28bc971b52d](https://github.com/malsabbagh/review-sensei/commit/45452f0e2e33dc4530aff6fb003ba28bc971b52d)).
- Observe bounded check proof hook failure stages \(\#442\) ([a78454e0444e37210c4037ab7c424182edd903d6](https://github.com/malsabbagh/review-sensei/commit/a78454e0444e37210c4037ab7c424182edd903d6)).
- Close Batch 5 reopen lifecycle, force-push ancestry, and draft/close timing gaps \(G05, G06, G23\) \(\#447\) ([07179c0f2bd6b761a95449ce3ce29d4633c80094](https://github.com/malsabbagh/review-sensei/commit/07179c0f2bd6b761a95449ce3ce29d4633c80094)).
- feat\(publisher\): wire Stage B G10, G16, G14, G15 into ordinary review, verify, and admission paths \(\#455\) ([efde425bf5b6c315770d8f537b5d98a6c1bdb62b](https://github.com/malsabbagh/review-sensei/commit/efde425bf5b6c315770d8f537b5d98a6c1bdb62b)).
- Qualify G02/G08/G09/G19/G20/G21/G25 writer-token, title, policy, quota, and indivisible-work boundaries \(\#453\) ([0ee95e2c0f97a7bc8b2e422ae6ded54976639cc7](https://github.com/malsabbagh/review-sensei/commit/0ee95e2c0f97a7bc8b2e422ae6ded54976639cc7)).
- feat\(github\): add Stage D offline historical attempt-evidence packets \(G03, G29, G30, G31\) \(\#450\) ([e2fed2bb44e93e9fc413dc9a275b3884814bcc6c](https://github.com/malsabbagh/review-sensei/commit/e2fed2bb44e93e9fc413dc9a275b3884814bcc6c)).
- fix\(recovery,lifecycle\): wire ordinary G17 recovery handoff and complete G05/G06/G23 qualification \(\#451\) ([14e79c626fa0c9b14fb3d1422b3e8386ba000901](https://github.com/malsabbagh/review-sensei/commit/14e79c626fa0c9b14fb3d1422b3e8386ba000901)).
- fix\(lifecycle\): qualify G34 snapshot representability, G12 capacity envelope, and G11 provenance \(\#452\) ([90c8d588fb0d8efe3485c39e9cb18e46813dc84b](https://github.com/malsabbagh/review-sensei/commit/90c8d588fb0d8efe3485c39e9cb18e46813dc84b)).
- feat\(github\): wire G27/G32/G13 caller lifecycle &amp; qualify G01/G07/G26/G28 \(\#454\) ([98ec9789e5f060a4dc0b73144780ba6a89a0082b](https://github.com/malsabbagh/review-sensei/commit/98ec9789e5f060a4dc0b73144780ba6a89a0082b)).

## review-sensei-github 0.3.27 - 2026-11-12

- Pin `review-sensei==0.8.21`.

## 0.8.20 - 2026-11-01

Changes since the published core `0.8.18` / hosted `0.3.24` release. The
`0.8.19` / hosted `0.3.25` sections below retain an unpublished preparation.

- Preserve supported `hosted_runner` overrides when migrating installed callers;
  refuse ambiguous input mappings without changing the caller file ([#402](https://github.com/malsabbagh/review-sensei/pull/402)).
- Add inactive, non-executable comment-intent proposals and a provider-neutral
  decision-provider seam, including source-bound multi-item planning that keeps
  independent claims, restrictions and pending evidence separate ([#403](https://github.com/malsabbagh/review-sensei/pull/403),
  [#404](https://github.com/malsabbagh/review-sensei/pull/404)).
- Emit bounded, sanitized hosted lifecycle diagnostics that distinguish admission,
  publication and caller completion without adding requests or approval authority
  ([#405](https://github.com/malsabbagh/review-sensei/pull/405)).
- Propagate authenticated confirmation of current thread-resolution effects into
  caller accounting while retaining lost-response uncertainty, charges and
  unrelated unknown effects ([#406](https://github.com/malsabbagh/review-sensei/pull/406)).
- Restore same-version preparation retries for unpublished engine/hosted releases,
  preserving selected tags, dates and reviewed notes while checking receipt
  ancestry and unused publication versions ([#408](https://github.com/malsabbagh/review-sensei/pull/408)).
- Clarify agent guidance and remote-authoritative release qualification: required
  exact-commit remote CI remains authoritative; redundant local release tests and
  builds are not prerequisites ([#407](https://github.com/malsabbagh/review-sensei/pull/407)).

Comment-intent proposals remain inactive. Publishing this release does not
activate historical recovery or establish that earlier review effects are settled.

## review-sensei-github 0.3.26 - 2026-11-01

- Pin `review-sensei==0.8.20`.

## 0.8.19 - 2026-11-01

Changes since [v0.8.18](https://github.com/malsabbagh/review-sensei/releases/tag/v0.8.18), from [d626185fff387dab14aedd48b2b0684e92c84739](https://github.com/malsabbagh/review-sensei/commit/d626185fff387dab14aedd48b2b0684e92c84739) through [322bed4d494cd10689c5499faba8c3be80fc01a7](https://github.com/malsabbagh/review-sensei/commit/322bed4d494cd10689c5499faba8c3be80fc01a7).

Previous annotated tag object: `d0daf24cacc506009ae3a81f9c4eb6f460fab0b8`.

- Preserve hosted runner overrides during caller migration \(\#402\) ([186b4093c036642c0c7b8351fe9ad9454db3c0fb](https://github.com/malsabbagh/review-sensei/commit/186b4093c036642c0c7b8351fe9ad9454db3c0fb)).
- docs: record released v0.8.18 ([d4615ac33199480a423630425b991cee52e1cfff](https://github.com/malsabbagh/review-sensei/commit/d4615ac33199480a423630425b991cee52e1cfff)).
- Add inactive comment-intent proposals and decision-provider seam \(\#403\) ([63d6141d2a8621116a7ec013179c9126337d5bff](https://github.com/malsabbagh/review-sensei/commit/63d6141d2a8621116a7ec013179c9126337d5bff)).
- Add source-bound multi-item comment intent proposals \(\#404\) ([d9a9239251a54f9b9abea96a6beb6c12dd11824f](https://github.com/malsabbagh/review-sensei/commit/d9a9239251a54f9b9abea96a6beb6c12dd11824f)).
- Add bounded hosted lifecycle diagnostics \(\#405\) ([322bed4d494cd10689c5499faba8c3be80fc01a7](https://github.com/malsabbagh/review-sensei/commit/322bed4d494cd10689c5499faba8c3be80fc01a7)).

## review-sensei-github 0.3.25 - 2026-11-01

- Pin `review-sensei==0.8.19`.

## 0.8.18 - 2026-10-31

Changes since [v0.8.17](https://github.com/malsabbagh/review-sensei/releases/tag/v0.8.17), from [15c08938bfbd2a2501ac418bdb3a4fed41406458](https://github.com/malsabbagh/review-sensei/commit/15c08938bfbd2a2501ac418bdb3a4fed41406458) through [59b30b0e2104f67be05d4009995fbaa2136ffa58](https://github.com/malsabbagh/review-sensei/commit/59b30b0e2104f67be05d4009995fbaa2136ffa58).

Previous annotated tag object: `c7cf64e0e4a5d47822aeda1fd4585b4cd02039a1`.

- docs: record released v0.8.17 ([74a5181d700408474e36e7a3206cc7581cc9b3b4](https://github.com/malsabbagh/review-sensei/commit/74a5181d700408474e36e7a3206cc7581cc9b3b4)).
- Fix destination-bound default HTTPS transports \(\#394\) ([fd9ea77dfd459ec16aa67e5dc62a35326a6df079](https://github.com/malsabbagh/review-sensei/commit/fd9ea77dfd459ec16aa67e5dc62a35326a6df079)).
- Replace dynamic hosted command loading with typed imports \(\#398\) ([6ca02e6f9cf913915217420bd3e0a7082f667d09](https://github.com/malsabbagh/review-sensei/commit/6ca02e6f9cf913915217420bd3e0a7082f667d09)).
- Bind inactive native occupancy to original publication evidence \(\#399\) ([d9d26952de81682d9c362dcbe3b3048a5d169969](https://github.com/malsabbagh/review-sensei/commit/d9d26952de81682d9c362dcbe3b3048a5d169969)).
- Stage candidate disposition pages before multi-page migration \(\#400\) ([8850fbdde34292b87a264ce2794739798da133ae](https://github.com/malsabbagh/review-sensei/commit/8850fbdde34292b87a264ce2794739798da133ae)).
- Add a held launcher for controlled review restarts \(\#401\) ([46aa8da938ec63a435c93db15ff9aaadb0282f7b](https://github.com/malsabbagh/review-sensei/commit/46aa8da938ec63a435c93db15ff9aaadb0282f7b)).
- Repair isolated pinned historical reader probes \(\#397\) ([08940dd4ec02edf7b594f50154ace8d6b025b74d](https://github.com/malsabbagh/review-sensei/commit/08940dd4ec02edf7b594f50154ace8d6b025b74d)).
- Bind incremental reuse to effective provider and stage models \(\#395\) ([7fe72bb31e4fb41888cb85e161babfd35b7d650f](https://github.com/malsabbagh/review-sensei/commit/7fe72bb31e4fb41888cb85e161babfd35b7d650f)).
- Remove obsolete Intel crypto prerequisites and verify engine bundles \(\#396\) ([59b30b0e2104f67be05d4009995fbaa2136ffa58](https://github.com/malsabbagh/review-sensei/commit/59b30b0e2104f67be05d4009995fbaa2136ffa58)).

## review-sensei-github 0.3.24 - 2026-10-31

- Pin `review-sensei==0.8.18`.

## 0.8.17 - 2026-10-30

Changes since [v0.8.16](https://github.com/malsabbagh/review-sensei/releases/tag/v0.8.16), from [7f8e9a250e6ffaaa89ac2b3e2638027e3109b0d5](https://github.com/malsabbagh/review-sensei/commit/7f8e9a250e6ffaaa89ac2b3e2638027e3109b0d5) through [ccd183d210966baacbd4e071892efbecde2b375d](https://github.com/malsabbagh/review-sensei/commit/ccd183d210966baacbd4e071892efbecde2b375d).

Previous annotated tag object: `1ae442137e8e5bfb6c5283e96940d1b5aa04e37c`.

- docs: record released v0.8.16 ([8bd48ab6a5bf08bc3c274ccc4a540de19f4fdc73](https://github.com/malsabbagh/review-sensei/commit/8bd48ab6a5bf08bc3c274ccc4a540de19f4fdc73)).
- Preserve finite recovery accounting and preflight snapshot batches \(\#393\) ([e89857aade345302b743174c4223a5dc912a2a30](https://github.com/malsabbagh/review-sensei/commit/e89857aade345302b743174c4223a5dc912a2a30)).
- Clarify archive-backed narrative preservation guarantees \(\#380\) ([ab7ebb389e65353254d522e74862a457745abc8e](https://github.com/malsabbagh/review-sensei/commit/ab7ebb389e65353254d522e74862a457745abc8e)).
- Prepare strict publication selection and durable review verdicts \(\#392\) ([57bffa8254a9f81e555831e6d519963be4339826](https://github.com/malsabbagh/review-sensei/commit/57bffa8254a9f81e555831e6d519963be4339826)).
- Preserve historical review obligations during authenticated session transition \(\#387\) ([ccd183d210966baacbd4e071892efbecde2b375d](https://github.com/malsabbagh/review-sensei/commit/ccd183d210966baacbd4e071892efbecde2b375d)).

## review-sensei-github 0.3.23 - 2026-10-30

- Pin `review-sensei==0.8.17`.

## 0.8.16 - 2026-10-29

Changes since [v0.8.15](https://github.com/malsabbagh/review-sensei/releases/tag/v0.8.15), from [e006596160be74a9a72b9428c5675224afa347c6](https://github.com/malsabbagh/review-sensei/commit/e006596160be74a9a72b9428c5675224afa347c6) through [3c3b2093b24dff99f22b7d964e302e7fc5d0d6be](https://github.com/malsabbagh/review-sensei/commit/3c3b2093b24dff99f22b7d964e302e7fc5d0d6be).

Previous annotated tag object: `8e824a0c705e025f5fb1a1b60b389684a53f8527`.

- docs: record released v0.8.15 ([28ac723b84e810fce0b1987e4743133a0e7867a8](https://github.com/malsabbagh/review-sensei/commit/28ac723b84e810fce0b1987e4743133a0e7867a8)).
- chore\(deps-dev\): bump undici and wrangler in deploy/cloudflare \(\#389\) ([00925c639e9d64d02c7b7731ed9d4c3d4fcdd3c8](https://github.com/malsabbagh/review-sensei/commit/00925c639e9d64d02c7b7731ed9d4c3d4fcdd3c8)).
- Isolate unresolved review predecessors in authenticated quarantine ledgers \(\#390\) ([67ae175b021ad14404329c2315a8cd0b2e418bd1](https://github.com/malsabbagh/review-sensei/commit/67ae175b021ad14404329c2315a8cd0b2e418bd1)).
- Fix complete native root views for recovery consumers \(\#391\) ([3c3b2093b24dff99f22b7d964e302e7fc5d0d6be](https://github.com/malsabbagh/review-sensei/commit/3c3b2093b24dff99f22b7d964e302e7fc5d0d6be)).

## review-sensei-github 0.3.22 - 2026-10-29

- Pin `review-sensei==0.8.16`.

## 0.8.15 - 2026-10-27

Changes since [v0.8.14](https://github.com/malsabbagh/review-sensei/releases/tag/v0.8.14), from [52b5ca47ba3508a526312ce8424ff0c7fa1bb347](https://github.com/malsabbagh/review-sensei/commit/52b5ca47ba3508a526312ce8424ff0c7fa1bb347) through [8ab72ca718dd84822cfb3fc9c2d79a38aff1f463](https://github.com/malsabbagh/review-sensei/commit/8ab72ca718dd84822cfb3fc9c2d79a38aff1f463).

Previous annotated tag object: `568aed045a18ab5fa218360fb5c83907aef33908`.

- docs: record released v0.8.14 ([a1dc6af118164a2165dca8c9a4834da19ae8df73](https://github.com/malsabbagh/review-sensei/commit/a1dc6af118164a2165dca8c9a4834da19ae8df73)).
- Qualify installed consumers through current run entry points \(\#379\) ([64a982d495cfe66b0dc19e008ad0ebd15f691960](https://github.com/malsabbagh/review-sensei/commit/64a982d495cfe66b0dc19e008ad0ebd15f691960)).
- chore\(deps\): bump pypa/gh-action-pypi-publish from 1.14.2 to 1.14.3 \(\#386\) ([f0b0c10e73523f8f0c8d82fba479c419e32f44c8](https://github.com/malsabbagh/review-sensei/commit/f0b0c10e73523f8f0c8d82fba479c419e32f44c8)).
- chore\(deps\): bump the codeql-action group with 2 updates \(\#384\) ([7f138af53b3d91cba96cca5dec3a3fa394f1be23](https://github.com/malsabbagh/review-sensei/commit/7f138af53b3d91cba96cca5dec3a3fa394f1be23)).
- chore\(deps\): bump coverage from 7.16.2 to 7.17.0 \(\#382\) ([74f3e36a69d0f3f363daab7a78d16c46590d0bdd](https://github.com/malsabbagh/review-sensei/commit/74f3e36a69d0f3f363daab7a78d16c46590d0bdd)).
- Preserve literal Git paths through blocker admission \(\#388\) ([d071fcfb587595ba37cecef1e4d0bafef02e9704](https://github.com/malsabbagh/review-sensei/commit/d071fcfb587595ba37cecef1e4d0bafef02e9704)).
- chore\(deps\): bump sigstore from 4.5.0 to 4.5.1 \(\#381\) ([9f2f74381587506619d101a7a177420dad90d38d](https://github.com/malsabbagh/review-sensei/commit/9f2f74381587506619d101a7a177420dad90d38d)).
- chore\(deps\): bump actions/setup-python from 7.0.0 to 7.1.0 \(\#385\) ([4b8a6822d33cdc2c7f2cc11b4fb8106af3fdcc19](https://github.com/malsabbagh/review-sensei/commit/4b8a6822d33cdc2c7f2cc11b4fb8106af3fdcc19)).
- chore\(deps\): bump ruff from 0.17.1 to 0.17.2 \(\#383\) ([8ab72ca718dd84822cfb3fc9c2d79a38aff1f463](https://github.com/malsabbagh/review-sensei/commit/8ab72ca718dd84822cfb3fc9c2d79a38aff1f463)).

## review-sensei-github 0.3.21 - 2026-10-27

- Pin `review-sensei==0.8.15`.

## 0.8.14 - 2026-10-26

- Add the root `api_request_limit` setting, defaulting to 512 physical caller
  HTTP attempts per authenticated Actions run. Review, command and reply each
  execute in one owning process across startup, publication and cleanup. Count
  each Worker POST once; its internal request and deadline ceilings stay separate.
- Bind current authority to purpose, source, run, workflow and head. Reject old
  executable authority and separate hosted publication/recovery entry points.
  Retain historical review evidence through an explicitly read-only rescan reader.
- Preserve charged uncertainty and abandoned allocations across a proven stopped
  successor. Archive terminal predecessor accounting before a distinct new run;
  never replay unknown writes or infer terminal completion from missing fields.
- Qualify current lifecycle fixtures in the installed-wheel lane, including
  interruption, successor, retained rescan, commands and replies. Operational
  hold activation and release cutover require separate approval and verification.

## review-sensei-github 0.3.20 - 2026-10-26

- Pin `review-sensei==0.8.14`.

## review-sensei-github 0.3.19 - 2026-10-25

- Authenticate retained published inventory for explicit full rescans after a
  failed continuation leaves no current transaction. Keep the receipt and ledger
  unchanged, fence the same root on reads, and forbid inventory writes through
  this read-only authority. Ordinary decision and finalization readers still
  require their current transaction; coverage and approval gates are unchanged.
- Pin `review-sensei==0.8.13`.

## 0.8.13 - 2026-10-25

- Distinguish unavailable check capabilities, observed access denials, temporary
  failures and other check publication failures. Retain neutral legacy diagnostic
  wording and visible warnings when summary space is exhausted, without changing
  approval eligibility or adding retries.
- Parse diff records and count line budgets using physical LF boundaries,
  preserving embedded source separators and CRLF source bytes in reconstructed
  hunks instead of rejecting valid patches or stripping their carriage returns.
  Preserve the same physical lines and exact byte ranges during subdivision.
- Reserve the ordinary dispatches a deferred command needs for its check
  publication and native approval (1 request + the broker's capability-exchange
  liability + 2 check-publication calls + 5 approval reads), and reuse the
  operation's own review capability during refinalization, bound to the
  minting broker and OIDC assertion and idempotent for that same pair so an
  in-operation retry cannot be refused for a token it never sent. The packaged
  default is 18 (exchange liability 10); a caller-provided broker reports its
  configured liability on its control object, so the application derives the
  hold from it regardless of control type or which budget the envelope is
  bound to. A foreign envelope cannot mint cleanup authority, but the packaged
  default is never silently substituted for a broker that reports a larger
  liability, and a liability too large to hold fails loudly instead of running
  under that default.
  Decided-thread cleanup can no longer spend the room that lets the gate
  publish; the hold stays in force when a request reaches cleanup below the
  reserve, is non-reentrant, is acquired all-or-nothing, and is released only
  by the exact count reserved.
  A refused release is observed at `cleanup.hold` instead of replacing the
  cleanup outcome. An outstanding activation tail or an existing hold refuses
  the reservation without spending allowance, records the distinct
  `cleanup.hold` stage with reason `hold-conflict`, and leaves cleanup
  unconfirmed to resume under a later supported request's allowance.

## review-sensei-github 0.3.18 - 2026-10-25

- Pin `review-sensei==0.8.13`.

## review-sensei-github 0.3.17 - 2026-10-24

- Pin `review-sensei==0.8.12`.

## review-sensei-github 0.3.16 - 2026-10-24

- Pin `review-sensei==0.8.12`.

## review-sensei-github 0.3.15 - 2026-10-24

- Pin `review-sensei==0.8.12`.

## review-sensei-github 0.3.14 - 2026-10-24

- Pin `review-sensei==0.8.12`.

## 0.8.12 - 2026-10-24

- Preserve complete audited maintainer decisions in authenticated immutable
  snapshot parts, retaining bounded commands, complete readback and existing
  storage and request limits. Advance thread cleanup across retries without
  spending each allowance on an already resolved prefix.
- Add explicit bounded remaining-text review windows, bound to exact retained
  source and unchanged scope. Preserve prior findings, reject stale or corrupt
  evidence, and retain exact parents through interrupted checkpoint publication.
- Report allowlisted approval/check/thread observations and actionable recovery
  guidance without extra requests or new approval authority. Distinguish denied
  checks and uncertain writes from confirmed publication, and preserve one native
  approval under replay.
- Align remaining-command routing across installed Python and Worker callers;
  refuse unreadable original event intent instead of selecting ordinary review.

## review-sensei-github 0.3.13 - 2026-10-24

- Pin `review-sensei==0.8.12`.

## review-sensei-github 0.3.12 - 2026-10-23

- Pin `review-sensei==0.8.11`.

## 0.8.11 - 2026-10-23

- Preserve exact authenticated finding classifications during hosted media
  finalization, so optional proposals and resolved human decisions are not
  revived as model-proposed blockers after canonical result reconstruction.
  Keep unresolved findings, media receipts and coverage obligations intact.

- Accept GitHub's documented HTTP 200 response for native media-review approval,
  retaining HTTP 201 for audit comments, exact owned readback, bounded request
  accounting and explicit reconciliation without duplicate approvals. Include
  only fixed operation labels and numeric response status in failure diagnostics.

## review-sensei-github 0.3.11 - 2026-10-23

- Pin `review-sensei==0.8.11`.

## 0.8.10 - 2026-10-23

- Fund the required hosted media check capability for a separate cold Worker
  and annotated-tag fallback within the original dispatch allowance. Reduce
  repeated shared-directory tree reads without accepting incomplete or oversized
  evidence, retain explicit receipt recovery, and report sanitized broker failures.

- Treat an authorized same-head rescan as fresh analysis instead of reusing a
  retained partial review with a missing or incompatible continuation scope.
  Keep ordinary continuation scope validation, request authority, consumed
  request receipts and duplicate-delivery suppression unchanged.

- Honor the trusted caller's `hosted_runner` for read-only reusable bootstrap,
  so an opted-in Linux runner can start the workflow when GitHub-hosted billing
  is unavailable. Preserve the GitHub default, first-step label validation,
  trusted-base policy resolution and validated downstream routing.

- Run the complete installed lifecycle qualification in isolated processes,
  preserving the 300-second suite deadline and checking exact discovered and
  executed test inventories, including preserved incident regressions.
- Retain the successful major-channel gate's exact uploaded artifact ID across
  installed-lane retries; preserve final signature, source and lane checks.

## review-sensei-github 0.3.10 - 2026-10-23

- Pin `review-sensei==0.8.10`.

## 0.8.9 - 2026-10-22

- Split core Python and npm publication into independently retryable workflow
  runs started by the Release Marshal's single signed tag. Preserve matching
  core versions/source, exact artifacts/provenance, protected approvals, npm
  registry readback and Python-only v5 admission. Record each channel result;
  require owner verification of all six npm publisher identities before use.
  Order npm publication after the verified public Python release so its existing
  read-only token needs no draft visibility or broader permission.
  Retain script-free npm CLI installation and disabled implicit tool caching;
  pin approval/dependency and same-run recovery guarantees in regression tests.
  Hold npm until the original Python channel run reaches terminal success,
  including its independent result recording.

## review-sensei-github 0.3.9 - 2026-10-22

- Pin `review-sensei==0.8.9`.

## 0.8.8 - 2026-10-21

- Bound broker bootstrap exchanges and upstream reads, isolate pending JWKS work,
  and report sanitized transport/lookup failure facts without automatic POST replay.

## review-sensei-github 0.3.8 - 2026-10-21

- Pin `review-sensei==0.8.8`.

## 0.8.7 - 2026-10-20

- Refuse missing native reviews on terminal retries in either entry mode; when
  native replay is admitted, record a non-passing authority check without a
  terminal ledger rewrite.
- Add explicit trusted-library partial resolution for complete partitioned250-finding
  reviews, preserving all prose, current full-ID status and original read budgets.
  Fresh-process recovery, all-resolved approval and default CLI/hosted activation
  remain outside the qualified finite profile.

- Refuse unsafe OpenRouter evaluation endpoint metadata before live calls and
  report construction. Report missing composite-control identities as bounded
  input errors while preserving historical reports without controls.
- Extend reusable installed-provider acceptance through actual GitHub CLI issue
  and inline delivery, durable replay, preflight/refusal, credential isolation,
  learning controls and every hosted-policy projection combination.
- Preserve the exact evaluation corpus bytes in Windows Git checkouts so its
  pinned inventory and fixture/live controls retain the same hashes.
- Bound ordinary AI discussion, correction and transport retries by the original
  caller deadline and shared call/output allowance before publishing a reply.
- Separate exact local fixture conformance from live model quality without
  lowering corpus thresholds. Retain bounded control provenance, reject
  incomplete or contradictory promotion evidence, and count all expected
  findings in recall. Historical unbound reports cannot newly authorize support.
- Preserve canonical YAML and hosted-plan OpenRouter endpoint routing through
  the adapter; retired environment settings cannot replace or veto that policy.

- Preserve requested and observed OpenRouter identities independently; never use
  a returned model alias as the revision. Retain optional bounded token counters
  and report unknown usage honestly across failed/interrupted attempts.
- Accept bounded endpoint routing prefixes without relaxing privacy or fallback
  policy. Make the existing hosted DeepSeek/Morph candidate eligible to collect
  qualification evidence; it remains unqualified pending authorized live runs.
- Bind retained live qualification reports to their actual requested routing
  policy and endpoint; absent or changed bindings cannot authorize support.
  Permit the evaluator's existing skipped-case status in its report schema.
  Actual live quality remains independently required for qualification.

- Add explicit manual publication-only recovery from the original trusted policy,
  exact transaction context and retained result, without another provider call.
- Stage recovery-capable caller templates behind runner-first rollout; default
  setup and the installed caller retain the released compatible input contract.
- Complete durable publication before optional superseded-thread cleanup; resume
  bounded cleanup on exact retries while preserving current approval obligations.
- Require retained native approval authority on complete-review replay; missing or
  invalid authority keeps the check non-passing instead of reconstructing approval.
- Share scoped pagination observations and authenticated inventory context within
  one publication budget, retaining fresh ownership, storage and prose fences.
- Use one clock sample for recovery-artifact creation and expiry so the minimum
  supported lifetime remains valid across a wall-clock second boundary.

## review-sensei-github 0.3.7 - 2026-10-20

- Pin `review-sensei==0.8.7`.

## 0.8.6 - 2026-10-20

Changes since [v0.8.5](https://github.com/malsabbagh/review-sensei/releases/tag/v0.8.5), from [fb2352791caa993bcb34cd64b867af02c07c8f82](https://github.com/malsabbagh/review-sensei/commit/fb2352791caa993bcb34cd64b867af02c07c8f82) through [83f5f5a0d27e2542b8feef6a8822fb16cc6bee4b](https://github.com/malsabbagh/review-sensei/commit/83f5f5a0d27e2542b8feef6a8822fb16cc6bee4b).

Previous annotated tag object: `48c972a11cfd9393c7e967a215f2b0bb7db3c2ec`.

- docs: record released v0.8.5 ([82381eefa5783ac22b65016533f03bfb793a494d](https://github.com/malsabbagh/review-sensei/commit/82381eefa5783ac22b65016533f03bfb793a494d)).
- fix: select inventory reference when complete review frame overflows \(\#334\) ([83f5f5a0d27e2542b8feef6a8822fb16cc6bee4b](https://github.com/malsabbagh/review-sensei/commit/83f5f5a0d27e2542b8feef6a8822fb16cc6bee4b)).

## review-sensei-github 0.3.6 - 2026-10-20

- Pin `review-sensei==0.8.6`.

## 0.8.5 - 2026-10-20

- Recover oversized installed hosted startup, cleanup, operation replay and review
  histories within existing physical read limits. Size ledger fences before
  sealing and retain fail-closed activation, exact-head gates and publication recovery.

- Recover oversized GitHub App history and installation inventories with smaller
  pages while retaining the broker's response-byte, request and item limits.
- Qualify the next v5 release from verified engine and hosted PyPI artifacts,
  independently of npm completion. Preserve signed source, build/publication
  provenance, protected approvals and installed-CLI/downstream validation.

## review-sensei-github 0.3.5 - 2026-10-20

- Pin `review-sensei==0.8.5`.

## 0.8.4 - 2026-10-20

Changes since [v0.8.3](https://github.com/malsabbagh/review-sensei/releases/tag/v0.8.3), from [3dd5ec537bec429a4d0b280b2c2b0e9ac203f4a6](https://github.com/malsabbagh/review-sensei/commit/3dd5ec537bec429a4d0b280b2c2b0e9ac203f4a6) through [e02665a6e08ae1ec1c839e0051bf390b528c4f82](https://github.com/malsabbagh/review-sensei/commit/e02665a6e08ae1ec1c839e0051bf390b528c4f82).

Previous annotated tag object: `021871fe43b1e44b0e9ef18b89f1f19f72a732cf`.

- docs: record released v0.8.3 ([c09d7fc2c7ce176be747bc38a1164f40305bf858](https://github.com/malsabbagh/review-sensei/commit/c09d7fc2c7ce176be747bc38a1164f40305bf858)).
- config: enable complete publication inventories \(\#328\) ([7f943d58a436155c4f5283abff4177d17b3fc711](https://github.com/malsabbagh/review-sensei/commit/7f943d58a436155c4f5283abff4177d17b3fc711)).
- Bound complete inline review reconciliation with adaptive pages \(\#329\) ([e02665a6e08ae1ec1c839e0051bf390b528c4f82](https://github.com/malsabbagh/review-sensei/commit/e02665a6e08ae1ec1c839e0051bf390b528c4f82)).

## review-sensei-github 0.3.4 - 2026-10-20

- Pin `review-sensei==0.8.4`.

## 0.8.3 - 2026-10-19

Changes since [v0.8.2](https://github.com/malsabbagh/review-sensei/releases/tag/v0.8.2), from [279b5f76992eb84e297e8bfc1063da6f1145a371](https://github.com/malsabbagh/review-sensei/commit/279b5f76992eb84e297e8bfc1063da6f1145a371) through [8059defabed5396ca9ecc25fcbb3981c98338f97](https://github.com/malsabbagh/review-sensei/commit/8059defabed5396ca9ecc25fcbb3981c98338f97).

Previous annotated tag object: `0dd963666f1295dfab40f0a717b2c84d086378de`.

- docs: record released v0.8.2 ([083f5ddd917d086aebc893c83fb8bb968b6aa4d7](https://github.com/malsabbagh/review-sensei/commit/083f5ddd917d086aebc893c83fb8bb968b6aa4d7)).
- Merge pull request \#325 from malsabbagh/fix/default-publication-recovery ([6ad262d32da7ce105f625a0cf29790b9cd4de01c](https://github.com/malsabbagh/review-sensei/commit/6ad262d32da7ce105f625a0cf29790b9cd4de01c)).
- Merge pull request \#326 from malsabbagh/fix/default-human-inventory ([3c67941f7b45ae529f7ce5a817c1899675c2a58e](https://github.com/malsabbagh/review-sensei/commit/3c67941f7b45ae529f7ce5a817c1899675c2a58e)).
- Recover recorded decisions when review bodies reach capacity \(\#327\) ([8059defabed5396ca9ecc25fcbb3981c98338f97](https://github.com/malsabbagh/review-sensei/commit/8059defabed5396ca9ecc25fcbb3981c98338f97)).

## review-sensei-github 0.3.3 - 2026-10-19

- Pin `review-sensei==0.8.3`.

## 0.8.2 - 2026-10-19

- Keep current-head finding IDs addressable after App inline discussion replies
  create empty review containers; preserve newer review authority and refusals.

- Preserve prior concerns and history across every admitted full baseline
  refresh, including changed base/model recovery; omitted findings remain partial.
- Bound provider transport to the original remaining review deadline, recheck
  after durable dispatch callbacks, charge failed attempts, and reject durations
  outside the platform transport range before dispatch.
- Reconcile accepted human-assessment delivery without repeated inference,
  decisions or publication; complete retained computation before the next event
  while keeping unknown outcomes held. Read long histories with bounded adaptive
  pagination without increasing caps.
- Withhold new OpenRouter approval from unchecked profile/caller status claims.
  Positive runtime report binding and legacy standalone finalizer qualification
  remain pending. Extend installed/post-package lifecycle acceptance with explicit
  finite capacity and deployment limitations.

## review-sensei-github 0.3.2 - 2026-10-19

- Pin `review-sensei==0.8.2`.

## 0.8.1 - 2026-10-18

- Reconcile stored exact-head finding decisions using GitHub's required PUT
  review-update endpoint. Preserve incomplete-review gates and durable decisions
  when the update fails or its readback conflicts.

- Require a standalone `@reviewsensei rescan` (or supported alias) PR comment
  before starting fresh analysis. Narrative summaries, quoted examples and
  malformed commit selectors stay discussions. Apply the 4,096-byte command
  bound before hosted execution and report oversized requests explicitly.
- Explain discussion replies, `verify`, fresh analysis, comment edits and
  genuine maintainer assessments in ReviewSensei's published instructions.
  Preserve exact recognition of the previously released setup-v5 caller so
  managed installations can upgrade without overwriting operator edits.

## review-sensei-github 0.3.1 - 2026-10-18

- Pin `review-sensei==0.8.1`.

## 0.8.0 - 2026-10-18

- Report an incomplete media-command gate update when the check capability is
  unavailable, preserving the confirmation and providing explicit retry guidance.
- Let an authorized explicit rescan reanalyze a published incomplete review on
  the same head, with durable request replay protection and existing budgets.
  Ordinary duplicates and complete reviews remain suppressed; excluded content
  still withholds approval.
- A maintainer override is checked against the session schema before the
  GitHub ledger comment is written, so a batch the reader cannot load is
  not stored. The disposition array cap now matches the runtime item cap;
  the byte budget and per-head cap are unchanged. Ten short finding
  decisions in one comment persist together and read back. `verify` still
  exits 0 when approval is withheld for a real blocker, and exits 1 when
  gate re-evaluation itself fails. A record with more than four
  dispositions is not readable by the released 0.7.1 reader, so this
  schema alignment ships with the engine, the hosted package, and the
  workflow pin together.
- Align the review-to-approval lifecycle across the verifier, presentation,
  CLI exit codes, GitHub check run, and exact-head finalizer:
  - `github.reviews: auto-approve` and `blocking` now both report `failure` on
    the `ReviewSensei` check when required fixes remain, `action_required` when
    required human decisions remain without required fixes, and `success` only
    when all obligations are satisfied; human reassessment and validated
    human-confirmed media/generated coverage reconcile the check run on the
    same head while preserving the AI review's `partial` status.
  - CLI review exit code `2` takes precedence whenever required human decisions
    remain (including mixed required-fix and required-decision reviews), while
    exit code `1` indicates completed reviews with only required fixes.
  - Review summaries, body sections, and terminal output use a consistent
    three-way classification (`Required fix`, `Required decision`,
    `Optional improvement`).

## review-sensei-github 0.3.0 - 2026-10-18

- Pin `review-sensei==0.8.0`.

## 0.7.1 - 2026-10-16

Changes since [v0.7.0](https://github.com/malsabbagh/review-sensei/releases/tag/v0.7.0), from [a1fe2590fdeca0ee3475cc928eb1d133e93b7583](https://github.com/malsabbagh/review-sensei/commit/a1fe2590fdeca0ee3475cc928eb1d133e93b7583) through [e20f40032ea7dffb14342112b8fb8a39fb8dd87b](https://github.com/malsabbagh/review-sensei/commit/e20f40032ea7dffb14342112b8fb8a39fb8dd87b).

Previous annotated tag object: `7515b20b782724daf212ff15392e9ea6cedba52c`.

- docs: record released v0.7.0 ([ee405c7e49b34c8e490a8fe4f8e9d33162f0d844](https://github.com/malsabbagh/review-sensei/commit/ee405c7e49b34c8e490a8fe4f8e9d33162f0d844)).
- Bump actions/upload-artifact from 7.0.1 to 7.0.2 \(\#299\) ([7a27f674f1f49f6dba7b3531a952109841cdc16a](https://github.com/malsabbagh/review-sensei/commit/7a27f674f1f49f6dba7b3531a952109841cdc16a)).
- Bump ruff from 0.16.10 to 0.17.0 \(\#301\) ([b15f95bbf27f36cb3764cde89f845491a071e117](https://github.com/malsabbagh/review-sensei/commit/b15f95bbf27f36cb3764cde89f845491a071e117)).
- Bump actions/download-artifact from 8.0.1 to 8.0.2 \(\#300\) ([5237eabc0c85e22d78b89dbb433be7336b863bfd](https://github.com/malsabbagh/review-sensei/commit/5237eabc0c85e22d78b89dbb433be7336b863bfd)).
- Bump the codeql-action group with 2 updates \(\#303\) ([f954320f61e19e8d98cde98bcc45a5644810fdcf](https://github.com/malsabbagh/review-sensei/commit/f954320f61e19e8d98cde98bcc45a5644810fdcf)).
- Bump actions/setup-node from 7.0.0 to 7.1.0 \(\#302\) ([5d78c792007af2c13eddef031e4b0cb05a9741d8](https://github.com/malsabbagh/review-sensei/commit/5d78c792007af2c13eddef031e4b0cb05a9741d8)).
- Let maintainers confirm generated files excluded by policy. \(\#304\) ([e20f40032ea7dffb14342112b8fb8a39fb8dd87b](https://github.com/malsabbagh/review-sensei/commit/e20f40032ea7dffb14342112b8fb8a39fb8dd87b)).

## review-sensei-github 0.2.1 - 2026-10-16

- Pin `review-sensei==0.7.1`.

## 0.7.0 - 2026-10-13

- Prevented cancelled or killed reviews from leaking their session
  reservation (ADR 0079): `SIGTERM` now unwinds through the same cleanup
  as `SIGINT`, the owning run may release its own reservation even after
  the PR head has moved (broker `release_only` exchange plus a ledger
  exception scoped to release only), and an always-run workflow cleanup
  step repeats the owner-only release. A lost runner's leaked
  reservation is healed at review admission — one failed attempt
  charged to the old head, after which that same review proceeds on
  the current head — while a maintainer pause is never cleared
  automatically and status messages now distinguish "paused by
  maintainer" from "blocked by held reservation, owner run X". Deploy the
  broker before relying on the new exchange.

## review-sensei-github 0.2.0 - 2026-10-13

- Pin `review-sensei==0.7.0`.

## 0.6.23 - 2026-10-12

- Split the hosted GitHub runtime into the `review-sensei-github` distribution.
  The `review-sensei` engine no longer imports the broker, OIDC, or GitHub
  publication code. `review-sensei github`, `host-plan`, and
  `resolve-hosted-openrouter` print a move notice and run
  `review-sensei-github` when it is installed. The reusable workflow installs
  the hosted package pinned at the workflow commit and keeps `prepare-diff` on
  the engine. This change does not publish either package or move `v5`.

- Keep a review complete when optional document context is trimmed to the
  file or prompt budget. Those omissions stay on the context-admission
  record. Required documents that do not fit, unfinished diff coverage, and
  open findings still withhold approval.

- Send the ReviewSensei `User-Agent` on OIDC broker requests. Cloudflare's
  browser integrity check rejected urllib's default agent on
  `/github/session-grant` with error 1010 before the Worker ran, so every
  hosted maintainer command failed with `broker_unknown`.

## review-sensei-github 0.1.1 - 2026-10-12

- Pin `review-sensei==0.6.23`.

## 0.6.22 - 2026-10-12

- Supply the existing read-only GitHub token to hosted maintainer commands for
  actor and current-review metadata. Recognize GitHub's built-in maintain role
  when its legacy permission is `write`; ordinary write and custom write roles
  remain unauthorized for overrides. Session writes still use the OIDC broker grant.

## 0.6.21 - 2026-10-11

Changes since [v0.6.20](https://github.com/malsabbagh/review-sensei/releases/tag/v0.6.20), from [37e2d0c121fda31af4e48911ab29a0fc3bd0b4dc](https://github.com/malsabbagh/review-sensei/commit/37e2d0c121fda31af4e48911ab29a0fc3bd0b4dc) through [0b06914f9c934dccd03ffd2287441f5f1d54f73c](https://github.com/malsabbagh/review-sensei/commit/0b06914f9c934dccd03ffd2287441f5f1d54f73c).

Previous annotated tag object: `080be34b0a9c5267fa37166eca55364b2a1d9806`.

- docs: record released v0.6.20 ([2032a10b3e9afb70b61754735f43bf8007475262](https://github.com/malsabbagh/review-sensei/commit/2032a10b3e9afb70b61754735f43bf8007475262)).
- Fix CLI qualification defects and publication receipt checks \(\#272\) ([bf0d522775b8a4cc7f907ff34cf6aeccdc4a3941](https://github.com/malsabbagh/review-sensei/commit/bf0d522775b8a4cc7f907ff34cf6aeccdc4a3941)).
- test: qualify exact published CLI in isolated environments \(\#273\) ([0b06914f9c934dccd03ffd2287441f5f1d54f73c](https://github.com/malsabbagh/review-sensei/commit/0b06914f9c934dccd03ffd2287441f5f1d54f73c)).

## 0.6.20 - 2026-10-11

- Allow `advanced.resources.max_provider_calls` up to 32 (unified work also
  raises its chunk cap to match) and add `advanced.resources.review_deadline_seconds`
  up to 600 for the whole-review deadline, planning included. Defaults stay at
  8 calls, 8 chunks and 120 seconds. Released packages before this change
  reject either value above the old limits.
- Stop pinning `docs/architecture/mandatory-rules.md` in the packaged
  architecture category. It still loads through `docs/architecture/`, but
  admission may now trim it instead of refusing every batch.
- Move per-batch document admission diagnostics out of the published review
  summary into a `review-sensei: context-admission` stderr line. The model's
  summary and response budgets no longer lose 8,192 bytes to them, and the
  call cap no longer depends on summary space.
- Speed up unified planning on large diffs: prompt admission bisects the
  number of omitted documents (at most 9 renders instead of up to 65) and
  document scoring inputs are computed once per document. Planning the PR 271
  diff dropped from about 160 seconds to under 20.

## 0.6.19 - 2026-10-10

- Cache immutable human-inventory encodings without exposing mutable authority,
  and accept closed historical checkpoint-diagnostic profiles in current readers.

- Qualify complete evidence with varied finding prose and retained lifecycle
  state, and account for published finding text separately from the input
  summary allowance while preserving the fully framed GitHub body limit.

- Persist complete review baselines with lossless bounded inline evidence instead
  of projecting findings down to two. Keep the existing authenticated ledger,
  atomic transactions, byte reserves and fail-closed retries. Preserve all
  metadata through full review, admission and verification; count unique paths
  once and round-trip valid deep paths and defect identities.
- Separate full human-assessment inventories and prose from provider batch
  limits, reserve resolution growth, and retain unresolved obligations across
  reply batches. Encoded eligibility version 3 requires reader-first rollout.
- Report complete analysis whose baseline cannot fit as a persistence capacity
  failure, with approval withheld independently of human adjudication. No
  inventory truncation, release, runtime promotion or deployment is included.

- Prepare a GitHub Release draft from verified signed-tag builds, reviewed
  changelog notes and attested wheel, source archive and SBOM assets. Publish
  it only after both approved npm/PyPI jobs succeed. Reconcile retries against
  exact notes, source and asset digests without replacing existing content.

## 0.6.18 - 2026-10-09

Changes since [v0.6.17](https://github.com/malsabbagh/review-sensei/releases/tag/v0.6.17), from [d1f445caf3f416ba01c21cd4f76962bfceba54b5](https://github.com/malsabbagh/review-sensei/commit/d1f445caf3f416ba01c21cd4f76962bfceba54b5) through [c569ce22ec0beaca0377d708e122f4f0a540c350](https://github.com/malsabbagh/review-sensei/commit/c569ce22ec0beaca0377d708e122f4f0a540c350).

Previous annotated tag object: `31ca010c895f41d1840218aaa13d0d06e4f30319`.

- docs: record released v0.6.17 ([e0e43104f27b0ba8d901c9bfc94cf865272c317c](https://github.com/malsabbagh/review-sensei/commit/e0e43104f27b0ba8d901c9bfc94cf865272c317c)).
- Preserve full reviews when durable checkpoint metadata overflows \(\#232\) ([7709397f75ff25e3b7d786839bf71228d869e16b](https://github.com/malsabbagh/review-sensei/commit/7709397f75ff25e3b7d786839bf71228d869e16b)).
- fix: generate missing release notes in Release Marshal \(\#234\) ([c569ce22ec0beaca0377d708e122f4f0a540c350](https://github.com/malsabbagh/review-sensei/commit/c569ce22ec0beaca0377d708e122f4f0a540c350)).

## 0.6.17 - 2026-10-09

- Add opt-in Release Marshal signing with a dedicated GPG key after full
  prepared-main CI. Retain Mo's separate npm/PyPI approval gates and wait for
  both package publications before GitHub release assets. Provide a user-run
  private-backup/public-registration/secret-upload script and read-only metadata
  verification; personal SSH keys, rules and movable channels are unchanged.
  Report fixed signing-operation names and exit codes without private command
  diagnostics. Attempt every cleanup action, preserve an earlier signing error
  if cleanup also fails, and fail a successful signing run if cleanup fails.

- Prepare version metadata, dated reviewed changelog notes, current installation
  pins and generated source docs through an owner-only main workflow. The narrow
  dedicated App pushes one allowlisted, byte-verified commit; full exact-head CI
  and the owner's signed immutable tag qualify the Python/npm release. Retain
  the successful-release Pages/provenance snapshot and separately approved
  reader, channel, Worker and publication gates.
- Report the exact public App identity or declared-permission mismatch during
  readiness without exposing credentials. Support the recommended public Client
  ID for token authentication while retaining numeric App ID identity/rule checks.
- Retain the merged experimental shared review-work engine and constrained
  recovery receipts (#228). Legacy routing remains the default. Upgrade every
  shared-ledger reader before expanded or richer writes; old readers can
  misclassify oversized latest comments as absent.

- Admit up to 64 related paths under the existing metadata item ceiling and
  allocate up to 12 KiB of history inside a coordinated 20 KiB record / 40 KiB
  comment envelope. Check actual escaped bytes and reserve future lifecycle
  growth; keep one bounded full-review fallback when evidence cannot fit.
  Preserve omitted or downgraded prior findings as uncertain/partial on both
  incremental and fallback reviews. Shared-ledger readers must be upgraded
  before expanded writes; existing installed/pinned consumers reject them.

## 0.6.16 - 2026-10-06

- Report committed analysis with unfinished publication as requiring publication
  recovery, without another provider call or budget charge. Skip workflow
  publication when no result was produced, retain opted-in diagnostics after
  publication failures, and report a bounded review-create transport/HTTP cause.

- Make `@reviewsensei` the canonical mention handle, including `@ReviewSensei`,
  while retaining `@sensei`. Update current caller/installer routing, commands,
  broker recognition and finding reply prompts. Existing consumer callers need
  the workflow patch described in `docs/mention-handle-rollout.md`.

- Clean up owned analysis reservations when context construction or other
  pre-inference work fails. Authenticated `@sensei review continue` can recover
  abandoned analysis after live GitHub run proofs, without resetting session
  budgets or discarding saved publication work. Record optional OIDC run
  ownership for new reservations and serialize command/review writes.

- Persist a complete bounded human-finding inventory when distinct findings
  share a lifecycle fingerprint. Keep assessment identities stable across provider
  ordering and preserve every distinct validated finding (#222). Existing reviews
  missing this inventory require a fresh full review of the current head.
- Prioritize complete current patches for pending human findings within the
  existing evidence budget. Missing or oversized evidence produces a safe
  acknowledgment without inference or eligibility changes. Report closed,
  source-free rejection reasons; preserve literal evidence validation (#222).
- Resume exact-head approval after persisted human reassessment or an interrupted
  finalization, reconciling each source reply without duplicate assessment,
  acknowledgment or approval. Keep all authorization, freshness, coverage,
  qualification and blocker gates (#222).
- Refresh pinned CI tools to Ruff `0.16.10`, coverage `7.16.2`, mypy `2.4.0`
  and cryptography `50.0.2` (#217–#220), plus sbom-action `0.24.3` (#221).
  Retain the declared cryptography range and the static Intel OpenSSL/RSA gate.
- Align Python, the npm launcher, all five platform manifests and current install
  examples at `0.6.16`. Package publication, broker deployment, App Actions-read
  permission acceptance, `v5` promotion and consumer mention-handle patches remain
  separately authorized rollout steps; preserve immutable `0.6.14` and `0.6.15`.

## 0.6.15 - 2026-10-06

- Fix Intel macOS native packaging's OpenSSL ABI mismatch. Source-built
  cryptography now uses private static OpenSSL in both release paths; disable
  cached/shared cryptography reuse without downgrading the declared dependency.
  Preserve native/direct CLI parity, including the safe invalid-input exit.
- Audit the actual frozen cryptography binding's linked libraries and exercise
  RSA signing and verification using a temporary in-memory key. Add the failing
  macOS Intel / Python 3.11.9 combination to required PR CI so an incompatible
  native bundle cannot pass the release gate.
- Align Python, the npm launcher, five platform manifests and current install
  examples at `0.6.15`. Preserve immutable `0.6.14`, its published Python bytes
  and the separately managed `v5` workflow channel; publication remains a
  maintainer operation after this repair is reviewed and merged.

## 0.6.14 - 2026-10-06

- Recover valid stale review baselines through bounded full analysis, including
  a changed base or trusted context on the same head. Preserve prior finding
  admission, incomplete-work accounting, publication freshness and approval
  gates. Emit sanitized operational diagnostics to stderr even without retained
  artifacts, with specific baseline recovery reasons in run outcomes and Actions
  summaries (#209).

- Resolve mention-reply inference through the canonical backend configuration
  (#210), fixing `Unknown provider cloud-ollama` for configured cloud replies.
  Preserve explicit reply overrides, including options after global CLI flags.

- Explain broker token and session-grant rejections with bounded, catalog-backed
  reason, stage, action and operator hints (#211). Carry only validated safe
  diagnostics into CLI stderr, outcome JSON and Actions summaries; older Workers
  retain the generic fallback. Detailed broker reasons also require a separate
  Worker deployment.

- Reassess pending human-review findings when an authorized collaborator replies
  with `@sensei` and a concrete explanation. Validate finding identities and
  literal evidence from the human reply and current diff before refreshing
  exact-head eligibility. Approve only after every pending concern is assessed
  and the existing blocker, coverage, qualification and policy gates permit it;
  partial assessments and stale or unauthorized replies cannot grant approval.
  Existing pending reviews need a fresh review to record the bounded inventory.

- Add a validated `hosted_runner` input for the three hosted reusable-workflow
  jobs, defaulting to `ubuntu-latest`. Keep bootstrap and local Ollama routing
  unchanged. Tag-pinned callers must wait for the released `v5` workflow before
  sending the new input.

- Align the Python package, npm launcher and five platform packages at `0.6.14`.
  Publish and verify this version before promoting the separate `v5` workflow
  channel. Moving `v5` without a new package version still allows PyPI `0.6.13`
  to be installed and does not deliver the mention-reply fix. Package publication,
  Worker deployment, channel promotion and fresh end-to-end verification remain
  separate maintainer operations.

## 0.6.13 - 2026-10-04

- Refresh the Cloudflare Worker development toolchain to Wrangler `4.147.0`
  and matching workers-types `5.20261001.1` (#203), including transitive Undici
  `7.29.1` with [upstream security fixes](https://github.com/nodejs/undici/releases/tag/v7.29.1).
  These are development dependencies; this cutoff changes no Python review
  engine behavior and does not deploy the Worker.

- Update CI tooling and Action pins: Ruff `0.16.9` (#199), grouped CodeQL
  Action pins (#200), and checkout `7.0.1` in the uninstall workflow (#201).

- Expand the npm package descriptions and packaged CLI documentation with
  installation, local review, provider/model/authentication configuration,
  argument forwarding, lenses, outputs, and exit behavior. Keep Python and all
  six npm package versions aligned at `0.6.13`. The partial-review policy fix
  remains separate; this release does not change lockfile coverage policy.

## 0.6.12 - 2026-10-04

- Rank optional document context against the actual changed paths and budget it
  across active lenses, so large architecture/ADR catalogs no longer fail solely
  because they discover more than 64 documents. Preserve required and explicit
  files in full. Oversized optional documents can use bounded verbatim excerpts
  with source digests and line ranges; omissions and loss are visible in prompt
  metadata, stderr, and an optional `--context-selection-output` inventory.

- Accept GitHub's canonical `checks` permission when validating an exactly
  scoped `check_publish` token (#205), fixing rejection of valid `Checks: write`
  grants while retaining exact permission validation. Missing, downgraded,
  unrequested, and extra permission grants still fail. This release does not
  redeploy the Worker.

- The Python and npm package versions advance to `0.6.12`. Promotion of
  the movable `v5` workflow channel is a separate step after both registries
  are verified; preparing this release does not move that tag.

## 0.6.11 - 2026-09-27

- Submit `REQUEST_CHANGES` when automatic approval finds required fixes
  (#196). With `github.reviews: auto-approve`, a head that still has
  required fixes is published as GitHub's Changes requested review, and a
  later eligible clean head is still approved. `blocking` and `advisory`
  stay `COMMENT`. App-authored pull requests stay comments because GitHub
  rejects `REQUEST_CHANGES` from the pull request author. The
  `ReviewSensei` check remains the head-bound merge gate.

- List every packaged default in the installed configuration (#194).
  Setup was writing a `.reviewsensei.yml` that named only the backend.
  The generated file now lists each setting an operator can change, with
  a comment on each value, using the packaged defaults for the
  local-ollama backend. A repository that still has that exact
  backend-only file is recognized as managed so it can receive the full
  list; any other content at that path stays operator-owned and is not
  migrated.

- Saturate completed review counters at the diagnostic ceiling (#193).
  Completed initial reviews, verification rounds, and failed attempts now
  stop at their diagnostic bounds instead of growing past them, and a
  replay of a reservation that is already at the ceiling still validates.
  Inability to publish the `ReviewSensei` check no longer withholds an
  otherwise eligible automatic approval. The published review warns that
  the merge gate is unavailable until the App has `Checks: write`, the
  broker grants `check_publish`, and an administrator marks the check
  required.

- Stop annotating a maintainer handoff as a GitHub Actions error (#195).
  An `action_required` handoff still fails the run and records that
  status in the outcome summary, without a `::error` annotation that
  asked a maintainer to intervene before another automated pass.

- The Python and npm package versions advance to `0.6.11`; the movable
  `v5` reusable-workflow channel is unchanged.

## 0.6.10 - 2026-09-26

- Let a session advance again when its persisted path evidence exceeded
  the envelope bound. A baseline that retained more path evidence than
  the session envelope reserves could never progress and failed the
  review with `session convergence history exceeds the configured
  bound`; the persisted path projection is now narrowed to the envelope
  bound, and a narrowed baseline reports itself incomplete, so a reader
  released before the projection change plans a fallback-full pass
  instead of classifying a dropped path (#188).

- Publish one `ReviewSensei` check gate and decide default approval from
  persisted eligibility (epic #181 slice F, #187). Publication writes a
  single head-bound `ReviewSensei` check run — `in_progress` before
  publication, then concluded from the same validated result: `success`
  for a complete clean review, `failure` for required fixes,
  `action_required` for an incomplete review or a publication failure,
  `neutral` under the advisory policy, and `cancelled` on cancellation —
  and reuses it across reruns only when it is produced by this
  installation's App. It emits only `COMMENT` reviews: no persistent
  `REQUEST_CHANGES`, no merge endpoint, no auto-merge enablement.
  Automatic approval is decided from an eligibility document written
  beside the published review and re-read at delayed finalization: an
  eligible complete review of the exact head with no blocking or
  human-adjudication findings and no unresolved ReviewSensei threads
  emits exactly one `APPROVE`, optional-only findings stay genuinely
  non-blocking, and partial coverage, unverified qualification, stale
  heads, App-authored pull requests, and incomplete thread state
  withhold approval with a distinct public diagnostic. A new
  `check_publish` (`checks: write`) capability fails closed when the App
  lacks `Checks: write`, a new `review-gate` doctor diagnostic names the
  check identity and the administrator step that marks it required, and
  the mention-reply path no longer accepts `--enable-auto-approve` or
  `--no-auto-approve`.

- Complete the transition onto the canonical configuration (epic #181
  slice G, #188). Setup imports a retained
  `.github/review-sensei/config.yml` once into `.reviewsensei.yml`
  through one reviewed replacement: the import is bounded to an explicit
  field map with no dual-read precedence, preserves explicit disabled
  settings and provider choices, and reports a conflicting old/new value
  instead of silently resolving it. The installation guide defines the
  one-time, separately authorized removal of the managed obsolete
  repository variables, bounded to the set the migration and `doctor`
  report, with credentials and unrelated repository settings untouched.
  A count-exhausted legacy session resumes on the next eligible trigger
  without deleting findings, dispositions, transaction ownership, or
  meaningful history, and without manufacturing an empty clean review;
  the rollback limits are explicit and in-flight runs are defined.
  Current README, site, configuration, and help snippets are executed
  against the selected installed artifacts, and the retired variable
  counts, advisory-default claims, and fixed-allowance guidance are
  removed from current instructions.

- Reconcile an existing gate state and prove entry-point parity (epic
  #181 slice G, #188). The installation guide documents dismissing a
  prior review only when it was authored by this installation's App and
  reconciling a required `ReviewSensei` check across the rollback and
  `github.writes: false` states; no dismissal or Administration
  capability exists in the product, the App requests no `Administration`
  permission, and it never changes branch protection. One trusted
  fixture review is projected through the library, the CLI, the native
  launcher, and the hosted entry point with equivalent findings,
  dispositions, and coverage, and the differences between them are
  explicit: the CLI exit contract, the `COMMENT`-only review, and the
  check conclusion mapping.

- The Python and npm package versions advance to `0.6.10`; the movable
  `v5` reusable-workflow channel is unchanged.

## 0.6.9 - 2026-09-26

- Bound the derived related-path set instead of failing a wide review. A
  pull request whose changed files contribute more than 32 same-directory
  siblings died at the transaction checkpoint with `related paths exceed
  MAX_RELATED_PATHS`, after inference and before the convergence baseline
  was checkpointed, so every retry repeated the failure and the review could
  never complete. The derived sibling set now truncates at the bound in
  changed-path order, and explicitly supplied related context still fails
  closed (#189).

- Add the canonical `.reviewsensei.yml` repository configuration surface
  (epic #181 slice A, #182). A bounded, dependency-free YAML parser and a
  versioned typed schema own provider, model, endpoint, credential
  reference, and routing behavior, and `review-sensei config validate` and
  `config show --explain` report the effective configuration with per-field
  provenance. Resolution order stays explicit: command-line options, then
  the supported `REVIEWSENSEI_PROVIDER` and `REVIEWSENSEI_MODEL` overrides,
  then the selected YAML file, then the documented packaged defaults. This
  slice adds the surface without rewiring the review path.

- Give the local CLI a standalone review contract (epic #181 slice B,
  #183). An installed wheel or supported native binary reviews a supplied
  diff with no GitHub account, pull-request identity, Actions environment,
  OIDC assertion, app token, or hosted ledger. The default output is
  readable terminal text with `--format markdown` and `--format json`
  alternatives, review exits are `0` clean, `1` required fixes remaining,
  and `2` could not complete with one `review-sensei: reason=<token>` line,
  and backend selection is canonical through `--provider`/`--model` and
  their environment overrides. `--local-session` is the one explicit
  persistent-local-session operation.

- Remove the PR-wide review count caps (epic #181 slice C, #184). Rounds
  are no longer capped: a legitimate changed-head update is reviewable no
  matter how many rounds the pull request has completed. The five-round
  default, the eight-round ceiling, count vetoes, the workflow budget
  pre-check, and one-use count grants are gone, and the retired `--rounds`
  spellings are rejected rather than reinterpreted. Only live causes refuse
  a round: an operator pause, a no-progress verdict, or the per-head
  failed-attempt retry bound. The session ledger keeps completed-round
  counters as bounded diagnostic history.

- Unify review presentation and placement (epic #181 slice D, #185). One
  presentation layer renders the published summary and inline comments
  with `RS-XXXXXX` identifiers that stay stable across reruns. Body
  placement for non-enforced feedback is decided from host
  conversation-resolution facts — branch rules, then classic branch
  protection — never from a finding's own label: a positive requirement
  is conclusive, only a conclusive absence permits optional inline
  threads, unknown fails closed to the body, and blocking or anchored
  findings stay inline under every state. Automatic approval now
  requires an eligible admitted artifact — complete review status, no
  pending human assessment, complete coverage — evaluated once on the
  artifact that is actually published, so the published summary state
  and the approval decision cannot disagree; an ineligible run reports
  `approval_withheld` instead of approving. Thirteen golden fixtures pin
  the published bodies byte-for-byte, including escaping, Unicode,
  narrow-layout width, safe link schemes, and stable ordering
  invariants.

- Reduce setup to the thin **setup-v5** contract (epic #181 slice E,
  #186). Setup and the Cloudflare Worker generate the same three files:
  a read-only caller (`contents`, `pull-requests`, and `issues` read,
  `id-token: write`) that routes only on event shape and calls the
  public reusable workflow at the configured tag, the uninstall
  workflow, and the canonical `.reviewsensei.yml`. The reusable
  workflow resolves one hosted plan from the package, plans the runner
  from the plan's backend — cloud backends on `ubuntu-latest`, local
  backends on the operator's self-hosted `ollama` runner — installs the
  exact `review-sensei==X.Y.Z` from PyPI with a SHA-verified commit
  fallback only when that exact distribution is unavailable, and
  forwards only the allowlisted provider credentials, failing closed
  otherwise. Setup creates no repository variables, an installation
  token that still reports the retired Variables scope is rejected
  rather than normalized, and the retired
  `.github/review-sensei/config.yml` is removed only by the uninstall
  workflow.

- The Python and npm package versions and generated setup defaults advance
  to `0.6.9`; the movable `v5` reusable-workflow channel is unchanged.

## 0.6.8 - 2026-09-26

- Allow five automatic verification rounds. The default verification
  allowance rises from two to five, so installations that resolve the default
  policy get three more automatic rounds; a caller that supplies its own
  `review-convergence-policy` document, or constructs a
  `ReviewConvergencePolicy`, keeps the allowance it names, and the field
  stays bounded at eight. When those rounds are used, the reusable workflow
  reads the session ledger before starting the review CLI, posts the continue
  and rescan instructions, and completes the check successfully. A maintainer
  can allow another round, and the pull request author can do that when they
  are an owner, member, or collaborator. A baseline stays reusable when the
  only policy difference is the verification allowance. The workflow verifies
  the session comment before trusting it, and it posts the notice only when
  GitHub writes and the Actions token are available.

- The spent-budget hand-off moves from the CLI to the reusable workflow. The
  CLI no longer posts the maintainer notice and no longer exits `0` for a
  spent automatic review budget: it reports `action_required` with exit code
  `1`, like every other `action_required` result. A host that calls the CLI
  directly has to run the same ledger pre-check to keep the check
  successful, and a caller that relied on the removed
  `GitHubIssueCommentSessionLedger.publish_handoff_notice` method now posts
  the notice itself.

- Reconcile GitHub App installs that select multiple repositories one
  repository per Durable Object alarm so setup stays within the Workers Free
  plan CPU and subrequest limits. The webhook claims the delivery and arms
  that alarm before it returns 202. Transient GitHub failures wait one second,
  then five seconds, before the next attempt. If the alarm cannot be armed,
  the continuation stays stored, `setup_alarm_unavailable` is logged, and the
  webhook release or the runtime retry recovers it.

## 0.6.7 - 2026-09-23

- Prepare a new immutable PyPI and npm package cutoff after the published
  `0.6.6` Linux npm binaries failed on Debian 12 because their bundled Python
  required `GLIBC_2.38`. Both Linux architectures now build on Debian 12
  (glibc 2.36) and run a clean Debian 12 consumer smoke test in the tag and
  manual npm release paths. The same checks are required in pull-request CI
  (#174).

- Route the default OpenRouter model `deepseek/deepseek-v4.1-flash` through
  upstream `morph` after the former `deepseek` upstream returned HTTP 404 under
  the existing strict routing policy. Keep no fallbacks, denied data
  collection, ZDR, and required parameters (#174). The Python and npm package
  versions and generated setup defaults advance to `0.6.7`; the movable `v5`
  reusable-workflow channel remains separate.

## 0.6.6 - 2026-09-23

- Prepare a new immutable Python and npm package cutoff after the `v0.6.5`
  tag's npm deployment was rejected by the protected `npm` environment. The
  package manifests and installed setup defaults advance to `0.6.6`; the
  `v5` reusable-workflow channel remains separate.

- Include the npm release-path fixes merged in #172: tag and manual publishes
  share a version-scoped concurrency group, and manual bundle resume checks
  authoritative REST run metadata before accepting the original artifacts.
  The `npm` environment now permits `v*.*.*` tags as well as `main` dispatches;
  tag publication still requires npm Trusted Publisher registration for
  `release.yml` and maintainer environment approval.

## 0.6.5 - 2026-09-22

- Package cutoff pairing the movable public workflow channel `v5` with the
  merge-focused default: PyPI `review-sensei==0.6.5` and npm
  `@reviewsensei/cli@0.6.5` with matching platform packages. PyPI published
  through GitHub OIDC Trusted Publishing, but the initial npm tag job was
  rejected by the protected `npm` environment. Installed PyPI callers must
  move `REVIEWSENSEI_VERSION` to `0.6.5`.

- Merge-focused is now the runtime default and live `legacy` selection is
  retired (ADR 0055, issue #146 F7): new runtime configuration, CLI
  invocation, generated setup files (setup format v5), and managed callers
  default to `merge-focused`; explicit `legacy` use fails with a migration
  error; setup migrates an existing `REVIEWSENSEI_REVIEW_MODE=legacy`
  repository variable in place; recognized managed v4 installations receive
  a reviewable setup PR; and file-level findings are always folded into the
  review summary instead of being published as inline threads.

- Hosted maintainer-command caller wiring (issue #146 F5, #153) and the
  observed-convergence evidence harness (issue #146 F6, #154, ADR 0054) are
  included: generated callers forward the command context and route
  `@sensei` commands to the `command` operation, and the observed harness
  reports cutover readiness from recorded round evidence.

- npm publication lane fixes: bundle scripts invoked directly by workflow
  steps resolve the checkout root (#158; the 0.6.0 tag run packed its
  tarballs but failed before writing bundle metadata), a fresh preflight
  concludes registry absence after the short 404 budget (#159), and an
  already-complete published version is reported as a no-op success (#160).

- Hosted review lane fixes found by running the promoted channel against a
  real pull request (#171): the durable convergence-history component bound
  is derived from the reserved writer shape it must hold (4096 bytes, with
  the session record bound at twice it) instead of the 2048 bytes that
  refused every realistic checkpoint (ADR 0053), a finding whose inline
  target does not validate stays published at file level without making the
  round partial — checkpointing, publication, and approval gate on coverage
  of the reviewed paths — and a transactional analysis that cannot checkpoint
  now fails closed with a non-zero exit instead of reporting success without
  the context artifacts its caller publishes from.

- Maintenance: the Action pin gate fails on per-workflow version skew
  (#166); pinned `ruff` (#163), `coverage` (#162), and CodeQL action
  (#165) versions refreshed.

## 0.6.0 - 2026-09-21

- Package cutoff pairing the movable public workflow channel `v5` with the
  hosted maintainer-command interface: PyPI `review-sensei==0.6.0` and npm
  `@reviewsensei/cli@0.6.0` with matching platform packages, published
  through GitHub OIDC Trusted Publishing. Installed callers must move
  `REVIEWSENSEI_VERSION` to `0.6.0`; the `0.5.0` package does not contain the
  `github command` CLI or the session-ledger publication flags used by the
  promoted reusable runner.

- Added the issue #146 hosted maintainer-command path to the public reusable
  runner: `@sensei` maintainer commands resolve to the `command` operation
  through the new optional `comment_body`, `comment_actor`,
  `comment_actor_type`, and `comment_association` inputs (existing callers
  keep starting without them), run through the broker-attested session
  ledger, and publish with `--github-session-ledger`. Generated setup
  callers, command documentation, and the default-policy cutover remain
  pending in issue #146.

- Added the issue #146 convergence-integration foundation: review analysis
  and publication share one checkpointed transaction bound to repository,
  pull request, base/head, configuration, policy, evidence, reservation,
  generation, and result digests, with retry and recovery from the stored
  validated result without re-inference or double-counting, failing closed
  on generation, ownership, identity, and schema mismatches (ADR 0052); a
  durable, integrity-covered convergence history stores bounded PR-wide
  round state with terminal, idempotent suppression and replay integrity
  checks; no-progress handoff derives from post-admission blocker identities
  in that history instead of caller-controlled `--no-progress` switches; and
  maintainer commands carry durable identity, one-use continuation grants,
  broker-issued hosted mutation grants, and ledger-side pre-write
  verification scoped to repository, pull request, and head. Installed
  defaults and the `legacy` publication path are unchanged.

- Changed issue #146 F7 review convergence defaults to `merge-focused` and
  retires live `legacy` selection. Generated GitHub setup is now version 5;
  byte-exact setup-v4 installations, including the immediate pre-cutover
  merge-focused artifact, receive a reviewable migration PR, and setup
  replaces a stored `REVIEWSENSEI_REVIEW_MODE=legacy` variable with
  `merge-focused` in place. Blocking admission is a behavior change for
  installations that relied on the implicit default: it now follows the
  merge-focused evaluator, which requires admitted blocker evidence and
  ignores free-form classification, so repositories that previously blocked
  on critical/high severity or an explicit `blocking` flag may see fewer
  request-changes events and should review the migration instructions for
  `REVIEWSENSEI_REVIEW_MODE`. Existing session ledgers and finding identities
  are preserved. Release and rollback readback remain maintainer-operated
  gates.

- Added the issue #136 C7 sequential evaluation and observation-only
  shadowing: `evaluate-convergence` replays frozen synthetic sequences
  against the real session admission seams, publishes metrics and
  limitations, and never treats the cap as approval. `REVIEWSENSEI_REVIEW_SHADOW`
  observes an operator policy without changing GitHub events. The
  compatible publication default remained `legacy`. `REVIEWSENSEI_AUTO_APPROVE`
  stays unchanged.

- Added the issue #136 C4 baseline-aware verification planner: a complete
  compatible review becomes the last-assessed baseline. Later operator
  passes reuse ADR 0042 incremental plans and bounded related paths to
  cover existing concerns plus changed and impacted code. Late blockers
  require `new-regression` or `substantiated-missed-defect` and may record
  causal lineage. Omission is not a fix. Rebase, model, and policy changes
  invalidate the baseline. Doctor/plan display the scope. `legacy` and
  `REVIEWSENSEI_AUTO_APPROVE` stay unchanged.

- Added the issue #136 C3 durable session ledger: local filesystem and
  GitHub issue-comment adapters store bounded PR-wide round counters with
  integrity digests, CAS generation, reservation/commit/abort, expiry, and
  explicit missing/tampered state. Identity reuses the ADR 0042
  `repository` + `pull_request` pair. Doctor/plan display the record.
  Operator-mode GitHub publication may reserve and commit a counted round
  without refusing the review. `legacy` and `REVIEWSENSEI_AUTO_APPROVE`
  stay unchanged.

- Added the issue #136 C2 effective blocker-admission path: operator
  `advisory` / `merge-focused` / `strict` modes derive structured candidate
  facts, run the C1 evaluator before GitHub publication, preserve proposed vs
  effective classification, fold advisory observations into the review
  summary, and withhold `APPROVE` for human adjudication. Confirmed
  verification proves evidence locations only; it does not invent a failure
  condition or promote `blocking=false` findings. Published
  `blocker_candidates` and input `input_blocker_candidates` are distinct
  bases. Attribution uses each comment's side against new-file or old-file
  line maps. Admitted `effective_blocking` / `needs_human` stay runtime-only
  and are omitted from the v1 comment schema. Intersecting `auto_approve`
  with `automatic_github_review_events` can only withhold GitHub events.
  Named mandatory rules, specific violations, and required contracts are
  explicit; free-form `defect_kind` is not a qualifier. Operator-mode
  policies always use publication enforcement. Leftover blocker facts
  under display-only enforcement fail closed. Confirmed findings require
  caller-supplied blocker facts to admit. Derived facts bind comment
  identity.
  Omitted publication policy stays `legacy`. `--recover-from` uses
  `legacy` unless an explicit operator `--review-mode` is passed.
  Ambient `REVIEWSENSEI_REVIEW_MODE` cannot break recovery. Operator-mode
  recovery of a serialized result still fails closed when that flag is
  set. Advisory still posts a `COMMENT` review for folded observations.
  `legacy` and `REVIEWSENSEI_AUTO_APPROVE` stay unchanged.

- Added the issue #136 C1 review-convergence policy contract: versioned
  `legacy` / `advisory` / `merge-focused` / `strict` modes, deterministic
  blocker-admission and round-handoff evaluators, and doctor/plan display via
  `--review-mode` / `REVIEWSENSEI_REVIEW_MODE`. Existing installations stay on
  `legacy`. GitHub publication and `REVIEWSENSEI_AUTO_APPROVE` are unchanged.

## 0.5.0 - 2026-09-18

- Official first public package cutoff: PyPI `review-sensei==0.5.0` and npm `@reviewsensei/cli@0.5.0` with matching platform packages, published through GitHub OIDC Trusted Publishing. Setup-v4 callers follow the movable public workflow tag `v5` (`PUBLIC_WORKFLOW_TAG=v5`, `@v5`); package versions remain immutable `X.Y.Z` (`v0.5.0`). The broker still accepts `v4` during migration via `BROKER_ACCEPTED_PUBLIC_WORKFLOW_TAGS` / `brokerAcceptedPublicWorkflowTags`.

- Hosted GitHub setup selects the backend with `REVIEWSENSEI_PROVIDER_MODE`
  (`local-ollama`, `cloud-ollama`, or `openrouter`; `local` and `cloud` are
  aliases) and the model with `REVIEWSENSEI_MODEL`. `REVIEWSENSEI_PROVIDER_PROFILE`
  is no longer an operator setting. Hosted OpenRouter derives
  `OPENROUTER_UPSTREAM_PROVIDER` from `HOSTED_OPENROUTER_DEFAULTS` and validates
  the resolved default model (`DEFAULT_OPENROUTER_MODEL`) when `model` is empty.

- Documented ownership, licensing inventory, trademark usage, DCO-without-CLA
  contribution licensing, and the Community / Managed / Enterprise boundary
  (issue #89): `docs/ownership-and-licensing.md`, `TRADEMARKS.md`, and
  ADR 0040. Root MIT text and package license metadata are unchanged.

- Bound model, prompt, and routing promotions to real-provider evaluation
  evidence. `engine_digest` and `prompt_digest` are now computed from package
  identity, engine limits, and stage templates including full category
  definitions; `promotion_record_from_reports` requires at least three
  independent live runs with unique `run.invocation_id` values for
  `status=supported`; and `require_supported_promotion` is the fail-closed
  release/docs gate. Fixture reports cannot mint supported promotions.
  Operators can emit or validate records with `review-sensei promotion` or
  `scripts/validate_promotion_record.py` without adding live or secret flags to
  CI.
- Added the issue #35 compatibility-manifest contract that binds workflow
  commit, Python, npm, schema, and Worker identities with exact digests and
  trusted provenance. PyPI-primary and executing-commit fallback paths prove
  that identity; live disposable-repository canary and `v5` movement stay
  operator-only.
- Wired deterministic candidate-finding evidence verification into publication
  so only snapshot-bound confirmed candidates become findings. Legacy
  single-pass comments remain the default and are identified as `legacy`;
  incomplete verification is `partial` and cannot be approved. Evaluation
  comparison, model verification, and run-budget enforcement stay deferred.
- Closed remaining issue #42 gaps: explicit per-stage provider profiles, a
  shared adapter conformance suite for Ollama, fixture, and openai-compatible,
  observable revision recording, and CLI/schema documentation. Named profiles
  still do not fail over or forward credentials; installed workflows keep
  local/cloud Ollama defaults and do not pass `--profile`.
- Skip automatic ReviewSensei runs on draft pull requests instead of failing
  preflight with "pull request is not eligible for review". Review starts when
  a draft is marked ready for review.
- Added committed CodeQL SARIF fixtures and a CI proof step so a seeded
  warning or malformed report fails the findings gate, while clean Python and
  JavaScript/TypeScript reports pass. Fork pull-request CodeQL remains
  read-only, with no secrets and no `pull_request_target`.
- Extended `review-sensei doctor --network` with read-only loopback endpoint
  and model probes, optional repository-metadata checks that reuse an existing
  token, and compatibility-manifest validation. `plan` now records supplied
  base/head snapshot SHAs and still performs zero provider or GitHub writes.
- Added tag-ruleset readback for immutable `vMAJOR.MINOR.PATCH` tags and the
  movable `v4` channel, plus a validated `v4_promotion` JSONL record in the
  existing publication ledger. Live GitHub ruleset application remains
  maintainer-operator evidence.
- Closed remaining issue #30 gaps for trusted stage configuration: inactive
  category stages make zero provider calls while category-less independent
  output stages still run, generated setup-v4 callers now include the
  authoritative resolve-trigger job and stay compatible with the public
  reusable runner inputs, and custom stage JSON is loaded only from the
  reviewed trusted base.
- Closed remaining issue #27 gaps: publish steps now require success and are
  skipped when cancelled, confirm the live pull-request head with a bounded
  read-only `gh api` retry immediately before writes (SHA mismatch records
  `skipped_stale` and skips publish without failing the job; `401`/`403`/`404`
  fail closed immediately; other API unavailability uses exponential backoff
  with jitter then refuses publish; a malformed live SHA fail-closes), and expose an
  in-process bounded `ProviderAdmission` helper with lease release after
  cancellation or failure. Hosted GitHub Actions admission remains the
  PR-scoped reusable workflow concurrency group (`max_active=1`,
  cancel-in-progress for reviews). Logs for admission/cancellation stay
  metadata-only.
- Added issue #41 learning lifecycle diagnostics, opt-in finding feedback, and
  fixture with/without-learnings comparison. Existing learning files continue
  to load without the new metadata; superseded/retired entries stay off the
  prompt; diagnostics never mutate approved knowledge; absence of feedback is
  not approval; comparison reports estimates rather than causal proof.
  `LearningFeedback.from_dict` no longer coerces or drops non-string fields,
  `load_learning_feedback` re-checks `schema_version` independent of the schema
  layer, learning selection is shared through `LearningStore.selectable_entries`,
  and `learnings feedback` reports `known_learning_ids_scope` so an empty
  absence list cannot be read as approval. `evaluate --mode fixture
  --compare-learnings` keeps the fixture pass/fail exit contract instead of
  always exiting `0`, comparison deltas are restricted to an allowlist of
  quality keys, and `LearningStore.selection_digest` is the canonical
  review-time digest for incremental cache keys. `learnings diagnose` now
  requires an explicit `--learning-root` instead of defaulting to the current
  directory, per ADR 0005; the lifecycle selection rule is stated once in
  `LearningStore.selectable_entries` and reused by `for_paths`,
  `evaluate_fixture`, and the comparison; a renamed fixture quality key now
  fails the comparison loudly; and the feedback text output reports whether
  the absence list was enumerated.
- Added a reproducible source-distribution test contract and a downstream
  consumer harness (issue #34). Dist-safe tests run after `pip install
  dist/*.whl` from an unpacked sdist suite that cannot import checkout `src/`;
  checkout-only tests stay in the compatibility/quality lane. An operator-gated
  `downstream-canary` workflow placeholder documents live-canary steps without
  running them in required CI. `tests/fixtures/distribution-contract.json` is
  the single source of truth for required packaged entries, enforced against the
  built sdist by `scripts/check_sdist_contract.py`; the checkout lane fails
  first when a declared helper is missing from `MANIFEST.in` or a lane module
  imports an undeclared tests-root helper. The install smoke test reads the
  installed version instead of pinning `0.1.1`, with CI supplying
  `REVIEWSENSEI_EXPECTED_VERSION` to keep the exact-artifact assertion.

- Wired issue #40's opt-in, deterministic, bounded symbol-aware source context
  into the live review path. Default reviews still use documents and learnings
  only. `--enable-symbol-context` plus a trusted `--base-sha` selects Python
  relationships from the immutable base snapshot, records excerpt provenance
  and coverage outcomes, and fails closed on budget exhaustion. Head source
  remains untrusted data. Coverage names the relationship bound it reached
  (`directory-truncated` or `relations-truncated`), only Python sources count
  toward the caller-directory cap, and `source_context` loading requires the
  schema's exact types instead of coercing malformed input to defaults.
  Evaluation under #33 is required before default enablement.

- Added incremental review coverage and stable finding lifecycle identities
  for issue
  [#38](https://github.com/malsabbagh/review-sensei/issues/38). Reviews can
  re-analyze changed and related paths, emit `coverage_mode`, and track
  new/still-present/fixed/outdated/uncertain findings without treating a later
  omission as a fix. Finding identity uses path, symbol, defect kind, and
  optional evidence id, so reclassifying a lens does not open a second
  discussion. Cache state is optional, in-memory, and metadata-only.

- Wired structured `RunOutcome` envelopes, hard `ResourceBudget` enforcement,
  and publication-only `RecoveryArtifact` recovery through `ReviewService`, the
  CLI, and GitHub publication. Every run now distinguishes a clean review,
  partial coverage, an intentional skip, provider/budget failure, and
  publication failure without logging prompts, responses, or source text.
  Recovery republishes a retained validated result and cannot rewrite trusted
  learnings or configuration.

- Added explicit per-file/per-hunk coverage, deletion-aware left/file finding
  locations, and opt-in bounded chunk orchestration for issue #39. Per-request
  limits are unchanged; total-work budgets prevent silent truncation and
  unbounded provider calls. Partial or unknown coverage cannot be approved.

- Added the issue #103 `@reviewsensei/cli` npx launcher and five exact-target
  native package lanes. The launcher forwards the existing Python CLI without
  downloads or lifecycle hooks; native builds, tarball validation, npm SRI/
  provenance, platform-first publication, and version-forward rollback are
  documented but not published by this change.

- Added one transactional, sanitized correction attempt for invalid structured
  provider output, and changed learning-PR history discovery to bounded adaptive
  20/10/5/1-item pages so large pull-request bodies remain within the GitHub
  response-size ceiling.
- Aligned setup-v4 cloud and local execution so both provider modes support
  automatic/manual reviews, learning proposals, optional artifacts, and bounded
  multi-turn `@sensei` conversations. Published review summaries and inline
  findings instruct readers to reply with `@sensei`; authorized mentions now
  receive a temporary 👀 processing reaction that is removed after reply
  publication or another terminal outcome.
- Added issue #64's opt-in setup-v4 GitHub integration: public git-tagged
  reusable workflow callers, exact-head App-authored inline review publication,
  deterministic learning draft PRs, authorized bounded mention replies, and an
  issuance-only Cloudflare OIDC capability broker. Setup-v4 uses the protected
  public `v4` tag as its sole workflow channel; the broker resolves that tag and
  checks the runtime workflow SHA. Customer-owned `OLLAMA_API_KEY` is referenced
  by name only and all write/artifact switches default to false.
- Renamed the product identity from Code Sensei to ReviewSensei before public
  publication. The Python distribution is now `review-sensei`, the CLI is now
  `review-sensei`, and the import namespace is now `review_sensei`. The
  internal repository remains private; public URLs point at `reviewsensei.dev`
  and `malsabbagh/review-sensei`. Historical changelog entries and ADRs retain
  the original name for accuracy.
- Added a commit-oriented, fail-closed publication-boundary audit
  (`scripts/audit_publication.py`) that resolves an exact source commit and
  tree, applies the publication exclusion manifest, scans publishable blobs
  for credentials, private repository references, private-network endpoints,
  and unallowlisted identity metadata, and writes a deterministic redacted
  report. The publication workflow now runs the audit before dry-run and sync.
- Added an OIDC-protected GitHub App installation-token broker for issue
  [#38](https://github.com/malsabbagh/review-sensei/issues/38), with strict
  workflow policy, repository scoping, and fail-closed auditing.
- Added a narrow GitHub App JWT and installation-token authentication adapter
  for optional App-identity comments or reviews.
- Added GitHub App registration/branding, key rotation, revocation, and error
  contract documentation plus ADR 0013.

- Added community health files, issue forms, contributor onboarding, and
  maintainer governance guidance.
- Added a synthetic, privacy-scanned v1 evaluation corpus and report schema.
- Added credential-free fixture reviews and deterministic fixture evaluation.
- Added explicit live-model and remote-egress acknowledgements with offline CI.
- Added evaluation documentation, architecture boundaries, and ADR 0012.

## 0.1.1 - 2026-09-08

- Fixed standalone HTTPS provider calls by bundling and using a trusted CA
  bundle in native npm executables.
- Bumped the Python distribution and all npm launcher/platform packages to
  `0.1.1`.

## 0.1.0 - 2026-08-02
- Prepared reproducible package release metadata, archive validation, and a
  tag-driven OIDC/provenance/SBOM workflow for the first `0.1.0` publication.
- Added the provider-neutral, downward-only `ReviewLimits` contract for
  untrusted diff/request/provider data and publisher-facing results.
- Added strict NFC repository-path and Git C-quoted path validation, bounded
  one-pass diff analysis, bounded CLI/Ollama reads, sanitized failures, and
  stable first-wins exact-comment deduplication.
- Added migration and code-only rollback guidance; context root shorthand
  `path: "."` is replaced by explicit canonical sources.
- Replaced the hosted GitHub App architecture direction with an
  open-source-first product direction: Code Sensei runs in user repositories,
  primarily through GitHub Actions, without a hosted backend.
- Marked ADR 0006 as superseded for historical context.
- Added a portable immutable manual GitHub Actions workflow boundary:
  `code-sensei --version`, `code-sensei prepare-diff`, exact released package
  installation into a separate `RUNNER_TEMP` environment, bounded diff
  preparation without head checkout/execution, and a recorded installed-version
  artifact.
- Made local Ollama the default provider configuration
  (`http://127.0.0.1:11434/api`, no API key) and documented cloud provider
  egress as explicit opt-in.
- Added ADR 0011 for the portable immutable workflow decision.
- Added repository-local learning entries and validated learning proposals for
  future GitHub draft-PR persistence.
- Added provider-neutral review domain models and validation.
- Added unified-diff changed-line parsing.
- Added Ollama local and cloud adapter.
- Added explicit provider registry for future adapters.
- Added host-independent review concurrency plans for latest-wins runs,
  per-pull-request provider serialization, and isolated non-review triggers.
- Added configurable multi-stage reviews with reusable category configuration
  files containing stable ids, titles, and focus items.
- Added a default architecture lens plus per-lens path applicability, approved
  learning selection, and bounded target-branch document context with SHA-256
  provenance.
- Added single-pass prompt rendering and fail-closed validation for empty,
  oversized, symlinked, duplicate, malformed, or unknown stage/category fields.
- Added segment-aware recursive lens globs and deletion/rename-aware changed-path
  selection so context is loaded only for applicable lenses.
- Added CLI, documentation, security policy, and CI.
