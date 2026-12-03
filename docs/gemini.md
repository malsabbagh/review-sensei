# Gemini review and decisions in the core CLI

The core CLI can send a primary review to Google's Gemini Developer API and
independently run the optional decision pass there. To use both, place this
configuration in the trusted `.reviewsensei.yml` and supply the two named keys
in the CLI process environment.

```yaml
schema: 1
inference:
  backend: gemini
  model: gemini-3.8-flash
decision:
  enabled: true
  provider: gemini
  model: gemini-decision-1
  allow_remote: true
  api_key_env: DECISION_GEMINI_KEY
```

```sh
review-sensei --config .reviewsensei.yml --diff pr.patch
```

**Primary review.** The reviewer uses `GEMINI_API_KEY` by default. An explicit
`--api-key-env` can name another review key. Omit the entire `decision` section
for review alone. The Gemini backend sends the existing text prompt to
`POST /v1beta/models/{model}:generateContent` with the run's output cap and
requests JSON for stages that expect JSON. The adapter accepts a single finished
text candidate, drops thought parts, and passes the visible text to the engine's
usual result and location validators. The engine can use its existing bounded
repair call on the same reviewer for malformed review JSON. Use a bare model ID
compatible with `generateContent`. [Google's generation reference](https://aistudio.google.com/api-reference/generate-content)
and [Gemini 3.8 Flash model card](https://aistudio.google.com/docs/models/gemini-3.8-flash).

**Decision pass.** To keep the current reviewer, add only the `decision` section
above. It requires its own model selection, explicit remote permission and a
named credential. A named local-only review profile disallows remote decisions.
The shipped GitHub workflow has no Gemini credential route, so hosted planning
rejects Gemini for either role before inference.

Google's beta `POST /v1beta/decisions` accepts the existing bounded evidence
packet as `input` and each engine question as a named `choice` with a fixed
map of allowed answers. Gemini Decision 1 returns the selected ID, per-option
probabilities and confidence with zero generated text tokens. OpenRouter's
System One takes `state` and an upstream routing policy at `/api/v1/systemone`.
Both return typed answers keyed by question ID. Google's response schema omits
the serving model version. The decision receipt records the requested model and
uses `unreported` for `actual_model`. Optional token counters stay unknown when
absent. [Google Decisions API](https://aistudio.google.com/docs/decisions-api),
[Google response schema](https://aistudio.google.com/api-reference/decisions/create-decision#response),
and [OpenRouter System One](https://openrouter.ai/docs/api/api-reference/systemone/submit-a-system-one-request.md).

ReviewSensei retains the original findings on a refusal, an invalid answer,
ambiguous evidence or exhausted work. A targeted verification goes back to the
review provider with the supplied hunk hashes. Confidence grants no evidence
or verdict authority. The decision and verification calls share the original
call, byte and time allowances. Each adapter sends the selected key only to
`https://generativelanguage.googleapis.com` using `x-goog-api-key`. Redirects,
custom hosts and fallback routes are disabled. Google receives the same bounded
review prompt or decision packet that the engine prepared for the selected role.
[Data handling](data-handling.md#google-gemini-developer-api).

Google's four-choice example lists `0.99`, `0.004`, `0.003` and `0.002`,
which total `0.999`. ReviewSensei accepts probability sums within `0.000001`
of one. In the offline CLI fixture these values leave the decision incomplete
and the original blocking finding open for human review. The example may be
rounded for publication. A future authorized live test should check the sum of
the probabilities at the precision returned on the wire.
[Google's choice example](https://aistudio.google.com/docs/decisions-api#choice).

Synthetic HTTP fixtures exercise the core CLI with both roles, either role
alone, bad or blocked responses and evidence-bound verification. With a
candidate core wheel installed in a fresh virtual environment, run the tests
from outside the checkout. Live access, model quality, latency and cost remain
unqualified.

```sh
/path/to/venv/bin/python -I -m unittest discover -s /path/to/checkout/tests -p 'test_gemini*.py'
```
