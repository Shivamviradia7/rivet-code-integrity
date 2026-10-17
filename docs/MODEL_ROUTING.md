# Model routing and evaluations

The free Groq route remains the default. OpenAI and Anthropic adapters are optional upgrades. No API key, paid account or inference SDK is required to run the local app or local evaluations. A key alone never enables billable requests.

## Configure roles

**Settings → AI provider** configures the default provider, key, global source-sharing switch, review call budget and paid-request controls. Existing encrypted Groq keys remain in their original records. The hidden terminal helper also supports `--provider openai` and `--provider anthropic`; it stores ciphertext without making a network request. On other platforms, use server environment variables. `.env` is supported by the app, but remains plaintext and ignored by version control.

**Settings → Model routing** configures the patch author separately from the reviewer. An inherited route uses the default provider/model/consent. An explicit route names a provider/model and requires its own source-sharing consent. The global source-sharing switch remains a master off switch. The reviewer handles source review, candidate assessment, and patch counterexample challenges. The author generates exact-anchor code edits. Save & test each role makes a small real structured completion using that role, if its credentials and consent permit it.

To configure a credential without switching the default provider, use the private terminal helper or the provider's environment variable. `OPENAI_API_KEY` and `ANTHROPIC_API_KEY` are supported alongside the free-provider keys. The browser receives credential-presence metadata only. Authentication values are scrubbed from prompts, model data and cache entries across configured providers. This reduces accidental reflection; it does not isolate secrets from processes running as the same OS user.

Enable **Require different author and reviewer models** to require a different provider/model pair for verification. Every cloud-authored patch then needs a successful counterexample review, including patches for locally detected findings. The check compares the actual author identity recorded on the patch against the current reviewer, so changing settings after generation cannot silently use the author as reviewer. Missing author identity requires regenerating the patch. A routing-policy change after verification invalidates a cloud patch's apply receipt. Two model IDs are identity separation, not proof of independent training or correctness. Cloud-only findings still require trusted regression tests as well as the model challenge.

## Billing controls

OpenAI and Anthropic require explicit paid consent on the default or explicit role that invokes them. There is no automatic paid fallback and no arbitrary provider endpoint setting. OpenRouter stays restricted to `openrouter/free` or `:free` model IDs. Keep free-provider accounts on their free plans; the app cannot control account-level billing.

All paid adapters share a persisted request-attempt budget per UTC day, default 10 and configurable from 1 to 100. Connection tests, evaluation requests, failed requests and retries consume attempts; cache hits do not. Each request caps output at 4,096 tokens, source context remains bounded, and a request may retry once on a server error. Requests recheck routing and consent after waiting before sending. These are request/output caps, **not a currency budget or provider-side spend guarantee**. Configure spending limits on the provider account. No paid request was made during development or validation.

## Adapter contracts verified 17 October 2026

- [OpenAI structured outputs](https://developers.openai.com/api/docs/guides/structured-outputs?api-mode=responses), [Responses migration guide](https://developers.openai.com/api/docs/guides/migrate-to-responses), and [GPT-6 Astra](https://developers.openai.com/api/docs/models/gpt-6-astra): direct HTTPS `POST /v1/responses`, `text.format` JSON Schema with strict validation, `store:false`, no tools. The default optional model is `gpt-6-astra`. Refusal blocks and incomplete status are rejected. `store:false` disables response storage for state management; it is not a blanket claim about all provider retention.
- [Anthropic structured outputs](https://platform.claude.com/docs/en/build-with-claude/structured-outputs) and [API primer](https://platform.claude.com/docs/en/claude_api_primer): direct HTTPS Messages API using `output_config.format`, `max_tokens`, a top-level system prompt and a text content block. Default optional model: `claude-sonnet-5-5`; no sampling overrides or tool execution. Responses ending in truncation/refusal are rejected. Model availability and account access must be tested with the operator's account.

All adapters enforce the same local schema after parsing, regardless of upstream structured-output support. The app does not ingest model reasoning blocks, run model tools, or accept partial JSON as an applicable patch. Protocol tests use dummy keys and controlled transport responses. They do not establish live paid-account compatibility or reasoning quality.

## Evaluation suite

Open **Evaluations → Run evaluation**. Default local mode evaluates the complete bundled synthetic dataset without any provider calls. The cloud checkbox opts in to sending these synthetic fixtures through the configured reviewer. Each fixture may consume one review request; Groq pacing makes the full suite take many minutes. Start with a small subset to check integration, then use the full suite for comparisons. A partial subset is explicitly identified and must not be treated as the whole benchmark. Cloud failures keep receipts incomplete and hide aggregate precision/recall in the UI.

Reproduce locally:

```powershell
python evaluate.py --output evaluation.json
python evaluate.py --cloud --limit 3 --output cloud-smoke.json
```

The CLI uses environment credentials, does not load the workbench's encrypted credential store or `.env`, and cannot enable paid consent. Use the authenticated website to evaluate a configured paid route after explicit consent. Local exit codes: 0 complete with no measured errors, 1 complete with false positives/misses, 2 incomplete. The synthetic source is parsed, never executed.

The versioned [dataset](../evaluations/review_cases.json) has 28 small, labeled cases across security, performance, dead-code candidates and architecture policies, including paired safe examples and known inspection blind spots. Scoring matches locations and detector rules one-to-one, or matching cloud finding categories at the labeled location. Unexpected findings count as false positives; filtered true findings count as misses. This exact-location scoring is intentionally reproducible and can underrate differently located yet valid model findings; inspect the per-case evidence. The local [baseline receipt](evaluation-baseline.json) reports **12 true positives, 2 false positives and 2 misses; precision/recall/F1 each 85.7%**. Misses are indirect SQL construction; noise is safe literal DOM markup and `eval` in a JavaScript string. These are measured limitations, not hidden test failures.

This is a small authored regression set, not a held-out security benchmark, a runtime performance benchmark, or evidence of production accuracy. Model quality should be compared on a larger reviewed dataset from the intended repositories. The dataset hash, version, requested scope, role identity, per-case discrepancies, completion and usage are retained in receipts.
