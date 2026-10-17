# Research and product decisions

Verified against official public sources on **17 October 2026**. Product descriptions below are vendor claims, not independently measured performance. Proprietary engine internals are unavailable; public disclosures and our proposed implementation are distinguished. Prices and free quotas can change. This research preceded application code and architecture.

## Competitive research

### CodeAnt AI

**Public lineup:** AI code review and code health; code security spanning SAST, dependencies, secrets, IaC and SBOM; cloud posture and VM scanning; attack-surface discovery and blackbox, graybox and whitebox pentesting. Its current positioning connects prevention in code with offensive validation. The code-security page presents AI contextual triage alongside conventional scanners. Exact private model choices, orchestration and exploit validation infrastructure are not disclosed. Do not mistake advertised false-positive reductions for an independently established guarantee.

**Workflow:** connect a Git provider, select repositories, configure gates, review findings/fixes in the development workflow; broader security products continuously inspect other surfaces. **Buying motivation (our inference):** replace fragmented tooling, reduce triage and satisfy organizational security requirements. **Adopt:** one queue across security and maintainability, source evidence and explicit quality gates. **Defer:** cloud posture, live pentests, compliance claims and SCA without a real vulnerability feed.

Sources: [code security](https://codeant.ai/lp/code-security), [product overview](https://codeant.ai/in), [workflow](https://codeant.ai/blogs/how-to-review-ai-generated-code), [pricing](https://codeant.ai/pricing-us).

### Greptile

**Public lineup:** contextual PR review, security review, TREX runtime validation, independent validation, learning/custom context, CLI and agent integrations. Its documentation describes a graph of repository files, functions and dependencies, suggested fixes and learned feedback. Its October engineering article discloses codebase indexing/wiki context, task-specific model allocation, sandbox execution and evaluation against historical bugs. The changelog describes narrowly scoped review hypotheses and static/dependency scanning. These disclosures support a context-and-verification design; they do not expose the complete implementation.

**Workflow:** install Git integration, index repository, review changes with broader context, follow findings into a coding agent, then learn from reactions and fixes. Starter currently offers one developer and 50 credits/month; paid tiers add capacity. **Buying motivation (inference):** find cross-file regressions, remove repetitive review effort and provide runtime evidence. **Adopt:** import/caller context, small hypotheses, feedback memory and verification receipts. **Defer:** a swarm per review and provisioned runtime environments; both conflict with a tight free-token budget.

Sources: [overview](https://www.greptile.com/docs/introduction), [engineering disclosure](https://www.greptile.com/blog/how-to-build-a-code-review-agent), [changelog](https://www.greptile.com/changelog), [learning](https://www.greptile.com/learning), [pricing overview](https://www.greptile.com/).

### Fabraix / Nyx

This is **Fabraix**, not Fabrix.ai or Fabrix Security. **Public lineup:** Nyx, an adversarial verification harness for AI systems, with domain blueprints and managed audits. Public descriptions cover chatbots, coding/autonomous agents, multi-agent systems, browser/voice agents and reinforcement-learning systems. Nyx is described as blackbox, adaptive and multi-turn, covering security, logic and alignment. Its comparison page describes reproduction/remediation reports and severity scoring. Model weights, scheduling, scoring implementation and attack-generation details are proprietary. We cannot substantiate comparative superiority from its own comparison table.

**Workflow:** expose an authorized test surface, run adaptive probes, inspect reproducible failures and remediate. **Buying motivation (inference):** failures often span interactions and evade single-prompt evaluations; a managed test service saves specialist effort. **Adopt:** ask “what input would falsify this fix?” and attach reproducible checks. **Defer:** attacking deployed applications, multimodal simulation and unlimited adaptive testing. Stage 1 is source remediation, not a clone of an AI red-team service.

Sources: [product/blueprints](https://fabraix.com/pricing), [service definition](https://fabraix.com/terms), [public comparison](https://www.fabraix.dev/compare), [security model](https://fabraix.com/security).

### Other standout products

| Product | Public offerings / mechanism | Workflow worth adapting | Why buyers might pay (inference) |
| --- | --- | --- | --- |
| CodeRabbit | Review, Triage, Explain, Secure; PR/CLI/IDE/agent-loop review, learnings, pre-merge checks, one-click fixes. Deep Scan and Engineer are on-demand offerings. Higher tiers add architecture/blast-radius context. Private engine internals are not fully disclosed. | Make review a navigable workspace; prioritize action, show the exact diff and downstream impact. | Less context switching and faster completion of a review. |
| Qodo | Git review and codebase intelligence; Context Engine aggregates code, PR history, requirements and organizational patterns. Docs also describe architecture/security research across repositories. | Scoped repository standards and a context map that explains why a finding matters. | Team consistency and cross-repository knowledge. |
| Semgrep | Code, Supply Chain and Secrets with AI triage/autofix. Public docs describe reachability and contextual remediation. | Separate severity from contextual applicability; keep patches small; record triage reasoning. | Reduce a large AppSec backlog to actionable risk. |
| Sourcery | PR review, security scanning, IDE suggestions and findings API. Custom path-scoped review rules; native suggested code changes. | Review and apply in the same flow; explicit finding labels and resolved-finding feedback. | Reduce routine review/refactoring time without a new process. |

Sources: [CodeRabbit lineup/pricing](https://www.coderabbit.ai/pricing), [Qodo Context Engine](https://www.qodo.ai/features/qodo-context-engine/), [Qodo research interface](https://docs.qodo.ai/qodo-documentation/qodo-aware/capabilities), [Semgrep autofix](https://semgrep.dev/blog/2026/semgrep-autofix-public-beta/), [Semgrep triage](https://semgrep.dev/docs/semgrep-secrets/view-triage), [Sourcery overview](https://docs.sourcery.ai/), [rules](https://docs.sourcery.ai/reviews/review-rules/), [suggestions](https://docs.sourcery.ai/reviews/anatomy-of-a-review/).

## What we should sell eventually

The paid value is **reviewable risk reduction**, not comment volume. Our synthesis is a local workbench called **Rivet**: Review Inbox, Patch Studio, Codebase Map, Run Ledger and Provider Console. A developer opens a checkout, scans it, inspects evidence and impact, creates a minimal patch, runs verification and applies it with a guarded reversible operation. Suppression reasons persist. Run history makes coverage and omissions visible.

The first release focuses on Python AST analysis and lightweight JavaScript/TypeScript source/import inspection. It must not claim whole-program taint analysis, exhaustive dead-code detection, runtime performance profiling or production security certification. Architectural drift means new import edges since an explicitly captured baseline and configurable forbidden module boundaries. Performance rules are risk indicators unless measured. Private helpers with no static references are candidates, not proof of global unreachability.

## Free cloud inference — current comparison

| Provider | Current offer and structured output | Decision |
| --- | --- | --- |
| **Groq** | Free plan; `openai/gpt-oss-120b` supports strict JSON Schema. Published base free limits currently show 30 RPM, 1,000 RPD, 8,000 TPM and 200,000 TPD for this model; actual organization limits take precedence. | **Default.** Strong fit for compact code reasoning plus reliable machine-readable edits. Keep requests under the token budget and serialize calls. No claim that it beats all other models on our workload without evaluations. |
| **Gemini** | Pricing currently lists `gemini-3.8-flash` with free input/output and structured-output support. Actual quotas are project/tier dependent. Free-tier content may be used to improve Google products. | Alternative for larger context and comparison; retain configurable model IDs. Free tier is unsuitable for source that cannot be shared under those terms. |
| **Cerebras** | Current docs: $5 credit trial, expires in 30 days; requires a verified payment method; no permanently renewing free tier. | Exclude from zero-cost Stage 1 defaults. Revisit for paid capacity. |
| **GitHub Models** | Official docs state the service and inference API retired on 30 July 2026. | Do not build an adapter to a retired endpoint. Older free-tier comparisons are stale. |
| **OpenRouter** | Free models have low limits; official guide lists 20 RPM / 50 RPD for a free account. Model/provider availability and JSON support vary. | Optional free-only adapter, only `:free` IDs or `openrouter/free`; never route to a paid fallback. Validate JSON locally even if schema enforcement is unavailable. |

Sources: [Groq rate limits](https://console.groq.com/docs/rate-limits), [strict outputs](https://console.groq.com/docs/structured-outputs), [billing](https://console.groq.com/docs/billing-faqs), [Gemini pricing](https://ai.google.dev/gemini-api/docs/pricing), [Gemini structured output](https://ai.google.dev/gemini-api/docs/structured-output), [Cerebras trial](https://inference-docs.cerebras.ai/support/rate-limits), [GitHub retirement](https://docs.github.com/en/github-models), [OpenRouter free limits](https://openrouter.ai/blog/tutorials/how-to-get-the-lowest-cost-llm-inference-on-openrouter/), [OpenRouter support](https://openrouter.ai/support/).

### Get the recommended free key

1. Open [Groq Console API Keys](https://console.groq.com/keys) and sign in/create an account.
2. Remain on **Free**; do not upgrade or add billing for this release.
3. Choose **Create API Key**, name it `rivet-local`, and copy the value once.
4. In Rivet → Settings → Provider, select **Groq**, keep `openai/gpt-oss-120b`, paste the key and save. Alternatively set `GROQ_API_KEY` in `.env` using `.env.example`.
5. Enable the explicit source-sharing toggle, then **Test connection**. The test checks a real structured completion, not just token format.
6. Inspect [your account limits](https://console.groq.com/settings/limits). If quota is exhausted, wait for reset; Rivet retains local results and does not enable paid inference.

See [Groq quickstart](https://console.groq.com/docs/quickstart). For optional Gemini, open [AI Studio API Keys](https://aistudio.google.com/api-keys), create/select a project, create a key, leave billing disabled, and choose Gemini in Rivet. See [official key instructions](https://ai.google.dev/gemini-api/docs/api-key). For OpenRouter use [Keys](https://openrouter.ai/settings/keys); no top-up is needed to try available free models.

### Data and economics

Groq says inference content is not retained by default, with reliability/abuse exceptions; its data controls offer zero-data-retention settings. Its agreement disallows model training without permission. This is one reason to prefer it here over Gemini's free data terms. Source snippets still leave the machine when cloud analysis is enabled. Redaction reduces accidental secret exposure but is not a guarantee of anonymization. OpenRouter passes inputs to model providers whose terms differ. Review those before sending proprietary source. Sources: [Groq data controls](https://console.groq.com/docs/your-data), [agreement](https://console.groq.com/docs/legal/services-agreement), [OpenRouter privacy](https://openrouter.ai/privacy/).

Use local findings as leads, graph neighbors for bounded context, a small call budget and content-addressed caching. Do not spend a free quota on thousands of tiny parallel agents or whole-repository prompts. Connection errors, malformed responses and quota failures must remain visible. No paid infrastructure is needed, but a free tier cannot guarantee capacity or a production SLA. No live key was supplied during development; protocol fixtures are not live-model benchmarks.

## Architecture selected after research

**Python 3.11+ standard library** provides a loopback HTTP API, SQLite durability, Python AST inspection, git subprocess inspection and cloud HTTPS requests. A buildless HTML/CSS/JavaScript client avoids dependency installation and background compilation. Node is optional for JavaScript syntax checks. No embedding service or local model is required.

`checkout → bounded file inventory → AST/import graph + rules → optional cloud adjudication/discovery → ranked inbox → exact-anchor patch → structural checks + optional trusted tests → hash-guarded apply → receipt/revert`

All cloud operations run server-side. Keys never appear in GET responses, reports or browser storage; Windows UI-saved keys use DPAPI and other platforms keep UI keys in process memory. Environment keys stay in the environment. SQLite stores repositories, snapshots, findings, feedback, runs and patch receipts. A background thread handles scans; polling streams meaningful progress. Repository text is untrusted model input, never executable instructions.

Patches are validated exact replacements in existing inventoried source files. Reject path traversal, symlinks, stale content, ambiguous anchors and malformed edits. Verify syntax, local finding removal and new severe local regressions in a disposable source copy. Optional developer-configured test argv runs without a shell, with a timeout and scrubbed provider environment. This copy is **not an OS security sandbox**: run tests only for trusted repositories. Generated commands are never executed. Test output is bounded. Apply and revert both check content hashes, retain backups and preserve unrelated work. Verification is never described as proof of all behavior.

Stages 2–3 add integration/auth/paid-model capacity first, then remote sandboxes, richer dataflow, runtime evidence and cross-repository intelligence. See the live [build checklist](../CHECKLIST.md).
