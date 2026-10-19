# Rivet — build checklist

Research date: 17 October 2026. Stage 1 is a local, single-user product. No paid infrastructure, local models, or mandatory package installs.

## Research completed before implementation

- [x] Research CodeAnt AI: review + unified quality/security, SAST, SCA, secrets, IaC, SBOM, cloud posture and offensive testing. Adopt one triage queue and evidence-backed remediation; defer runtime/cloud security.
- [x] Research Greptile: repository graph/context, narrow review hypotheses, learning, custom rules, CLI/MCP, independent review and TREX runtime validation. Adopt bounded graph context, feedback memory, and explicit verification evidence.
- [x] Research Fabraix (Nyx, not Fabrix): adaptive, multi-turn, blackbox adversarial verification of AI systems. Adopt falsification-oriented review and regression evidence; defer live adversarial agents.
- [x] Compare CodeRabbit, Qodo, Semgrep, Sourcery: incremental review, one-click fixes, repository standards, reachability, small patch deltas and IDE workflows.
- [x] Verify current free API offerings against official sources: Groq, Gemini, Cerebras, GitHub Models, OpenRouter.
- [x] Select Groq / openai/gpt-oss-120b by default; Gemini alternative. No automatic paid fallback. Quotas are account-specific and may change.
- [x] Provide exact key acquisition steps, provider limits/privacy tradeoffs and source links in docs/RESEARCH.md.

## Chosen product lineup

- [x] Review Inbox: ranked security, performance, dead code and architecture findings, source evidence, confidence and suppression feedback.
- [x] Patch Studio: exact-anchor, multi-file patches, aligned side-by-side diffs, verification receipts, guarded apply, export and revert.
- [x] Codebase Map: lightweight Python AST + JS/TS import graph, impact, cycles, boundary rules and baseline drift.
- [x] Run Ledger: async full/change-scoped scans, progress, coverage limits, provider usage, history, JSON and SARIF exports.
- [x] Provider Console: Groq, Gemini and free-only OpenRouter, .env support, connection test, editable model, secret masking, cloud consent and clear quota failures.

## Stage 1 — free local product

- [x] Zero-install Python standard-library HTTP server, SQLite storage and buildless browser client.
- [x] Loopback-only service, session/Origin checks, path confinement, symlink exclusions and bounded inspection.
- [x] Real sample repository with security/performance/debt/architecture issues and regression tests.
- [x] Register local repositories, git status/base diff, ignores and persisted repository policies.
- [x] Deterministic Python AST security checks + lightweight JS/TS rules and graph inspection.
- [x] Bounded cloud review, false-positive assessment, structured validation, exact-source evidence and deduplication.
- [x] API retry/quota handling, per-run call budget, response cache, redacted cloud excerpts and no silent fallback.
- [x] Cloud-generated patches with exact preimages; local deterministic fixes work without a key.
- [x] Verify syntax, original finding removal, no new high-severity local findings and optional explicitly trusted repository tests in a disposable copy.
- [x] Hash-guarded apply/revert, backup receipts, no automatic commits or generated shell commands.
- [x] Precision dark UI, keyboard navigation, command palette, search/filter, accessible dialogs and responsive split review.
- [x] Persistent feedback, boundary configuration, drift baselines and downloadable reports.
- [x] Backend/integration tests including malformed providers, cloud transport mocks, stale patches, traversal and rollback.
- [x] Browser QA of onboarding, scan, diff, verification, apply/revert, settings and persistence.
- [x] README, .env.example, Windows launcher and operational/verification limitations.

## Stage 2 — team integrations (implementation/local acceptance complete; audit in docs/STAGE2_AUDIT.md)

- [x] GitHub/GitLab Apps: verified webhooks, least-privilege tokens, incremental PR context and status checks.
- [x] Frontier API adapters, independent author/reviewer routing, measured review evaluation dataset (paid transports fixture-tested; no live paid calls).
- [x] Team authentication/RBAC, shared feedback, audit events and optional PostgreSQL database migration (real driver/SQL tested against a disposable PostgreSQL-compatible fixture; cloud deployment remains operator-controlled).
- [x] CI quality gates, PR creation, issue tracker/MCP context and opt-in scheduled scans.

### Stage 2 implementation gates

- [x] Inspect current Stage 1 implementation and verify current GitHub/GitLab contracts before integration design.
- [x] Separate webhook receiver, pinned repository connections, delivery authentication/deduplication and durable review jobs.
- [x] Bounded immutable PR/MR snapshots, changed-file cloud/local review and read-only remote workspaces.
- [x] Coverage-aware quality gates, stale-head/base protection, opt-in status publication and CI CLI.
- [x] Integrations UI, controlled provider integration tests and browser acceptance (external installation remains unvalidated until operator provisioning).
- [x] Regression evidence for repository automation: 75 tests, 74 passed, one Windows privilege skip; optional RS256 signing verified with a generated dummy key.
- [x] Paid provider/author/reviewer routing and measured evaluation dataset: OpenAI Responses, Anthropic Messages, explicit paid/source consent, shared daily attempt caps, distinct-model challenge gates, 28 labeled cases and measured local baseline.
- [x] Model/evaluation regression tests and browser QA: role persistence, same-model rejection, billing-off defaults, complete local evaluation and per-case discrepancies. Paid live activation remains operator-controlled.
- [x] Final model-routing regression evidence: 90 tests, 89 passed, one Windows privilege skip; default free Groq live structured connection revalidated in 0.7 seconds without viewing the key or making paid calls.
- [x] Team authentication/RBAC, audit attribution, shared feedback and remote database migration: opt-in roles/sessions, hidden account setup, source/credential boundaries, cross-snapshot feedback, atomic SQLite/PostgreSQL record stores and verified offline migration.
- [x] Team browser QA: viewer restrictions after source refresh, owner roster/audit, last-owner protection, disabled-account login refusal and unchanged personal mode.
- [x] Verified-patch PR/MR creation, issue/MCP context and opt-in scheduled scans.
- [x] Complete Stage 2 audit with explicit live activation requirements and verified evidence.

## Stage 3 — verification at scale (in progress; full scope in docs/STAGE3.md)

- [ ] Ephemeral remote sandboxes with restricted network, secrets isolation and resource budgets.
- [ ] Baseline-versus-patched regression tests, generated reproductions, runtime performance measurements.
- [ ] Full language parsers/dataflow, dependency vulnerability feeds, reachability and SBOM.
- [ ] Multi-repository context, architecture evolution, security policies and enterprise deployment.
- [ ] Fabraix-inspired AI-agent adversarial suites against explicitly authorized test deployments.

### Stage 3 implementation gates

- [x] Inspect current verification and analysis boundaries; research subprocess execution, remote isolation limits and free OSV advisory contracts before Stage 3 design.
- [x] Record the full five-pillar Stage 3 implementation/acceptance plan without narrowing its scope.
- [x] Differential trusted regression tests with separate baseline/patched outcomes and stale-policy guards.
- [x] Explicit repeated benchmarks with bounded execution, measured samples, noise/tolerance and regression gates.
- [x] Reviewed generated reproductions with fail-before/pass-after evidence (Python probes; exact-revision owner approval, actual local assertions, AI drafting transport tested separately).
- [ ] Remote runner protocol, isolated worker, resource/network/secret limits and end-to-end validation.
- [ ] Real parser/dataflow, dependency advisory/reachability/SBOM integration and UI evidence.
- [ ] Multi-repository policies/architecture history and enterprise deployment controls.
- [ ] Authorized adversarial AI-system suites with bounded targets, budgets and retained evidence.
- [ ] Complete Stage 3 requirement-by-requirement audit; distinguish fixture, local execution and live remote evidence.

## Completion standard

Never call a patch production-proven merely because it parses. Receipts distinguish structural checks from executed regression tests. Mocked protocol tests must be reported separately from live inference. The user privately configured a key after initial acceptance; live validation is recorded below.

## Acceptance — completed 17 October 2026

- [x] 49 automated tests: 48 passed; one real symlink test skipped due to Windows privileges. Simulated reparse rejection passes.
- [x] Browser-confirmed sample scan → patch → six passing contract tests → apply → revert → reload.
- [x] Browser-confirmed onboarding, provider errors, architecture, run history, command search, cross-scan patch history and mobile layout.
- [x] Final browser screenshot and detailed evidence saved in docs/VALIDATION.md.
- [x] Sample checkout restored; a verified sample patch remains reviewable. Temporary preview servers stopped after QA.
- [x] At initial acceptance, Stage 2–3 were deferred. Stage 2 implementation is now complete; Stage 3 is in progress. Initial acceptance preceded private key setup; live validation is recorded below.

## Key privacy follow-up

- [x] Added user-operated hidden terminal entry: `python manage_key.py --provider groq`.
- [x] Refuse piped input, echoing fallback and plaintext storage fallback; use current-user Windows encryption.
- [x] Scrub the exact authentication key from model data and cached responses, including nonstandard key formats.
- [x] Verify 16 targeted credential/provider tests with dummy secrets in temporary stores.
- [x] Document the same-account access limit: encryption is not isolation from an agent with local execution access. See docs/KEY_PRIVACY.md.

## Live provider activation

- [x] User privately saved the key; Rivet recognizes current-user Windows-protected storage.
- [x] Enabled Groq source sharing through the website while leaving the key field untouched.
- [x] Fixed an observed Groq edge-firewall rejection of urllib's default client identification; requests now identify as Rivet/0.1.
- [x] Live connection test passed for openai/gpt-oss-120b: structured JSON accepted, 0.5-second reported latency.
- [x] Re-ran all 17 targeted provider/privacy tests, including a schema-validated retry for Groq structured-generation failures.
- [x] Completed a live cloud scan through the website: 9/9 sample files reviewed, no omissions, one logical cloud call, 3,374 reported tokens.
- [x] Saved the live scan receipt in docs/screenshots/groq-live-review.jpg; no sample source edits were applied.
- [x] Full regression suite after live-provider fixes: 57 tests, 56 passed, one Windows symlink-privilege skip.

## Stage 2 final acceptance — 17 October 2026

- [x] Workflow fixtures cover both vendor draft requests, interrupted/ambiguous reconciliation, stale inputs, actor-bound previews, permission revocation and source/file-mode preservation.
- [x] Issue context reads opt-in separately; cloud context remains off per source by default. MCP text import and a read-only stdio bridge work without tool execution.
- [x] Disabled schedules support a manual scan, durable receipts and coverage-aware gates; missed intervals coalesce and busy repos skip.
- [x] Full optional-dependency/SQL fixture suite: 130 tests, 129 passed, one Windows symlink-privilege skip. Final 36 targeted workflow/integration/HTTP tests, Python compile and JS syntax checks passed.
- [x] Browser: schedule save/manual completion, issue/MCP context, stale-context publication rejection, reverify, exact preview, dummy draft creation and reload persistence.
- [x] Actual localhost app restarted as 0.2.0; personal SQLite/free Groq configuration retained. No key value inspected, paid call, real repository publication or recurring schedule activated.
- [x] Setup docs, screenshots and requirement-by-requirement audit saved in docs/STAGE2_AUDIT.md. External installation/paid activation/cloud deployment remain explicitly unvalidated operator steps.

## Stage 3 progress — differential verification

- [x] Baseline and patched test commands execute in fresh independent copies; baseline failures and new regressions block runtime verification.
- [x] Benchmarks require separate owner-configured trust and per-verification opt-in, passing tests, stable positive JSON measurements and bounded output/time. Directional tolerance/noise gates bind policy receipts.
- [x] Full suite with optional dependencies and disposable SQL fixture: 142 tests, 141 passed, one Windows symlink-privilege skip. Python compile and JS syntax checks pass.
- [x] Browser fixture: save benchmark policy, opt in to tests/performance, execute actual workload, retain five passing contracts on each side and three clock-measured samples per side, then reload the receipt. Measured medians were 8.93102 ms baseline and 0.042725 ms patched for this small synthetic workload only.
- [x] Operator guide, repeatable benchmark example and screenshots saved. No paid/cloud model requests or private key inspection.
- [x] Actual localhost workbench runs 0.3.0-dev; six baseline and six patched sample contracts pass with a retained ready patch, no source apply and no cloud call.
- [ ] Finish the remaining Stage 3 pillars and full completion audit. Umbrella requirements remain unchecked until all their evidence exists.

## Stage 3 progress — reproductions and isolated-runner foundation

- [x] Manual/AI-authored Python probe artifacts, bounded author-route context, explicit hash/revision approval, no execution on save/approve, compatibility preconditions and fail-before/pass-after receipts.
- [x] Browser: saved manual draft, refused missing execution acknowledgment, approved exact revision, passed six contracts per side, observed baseline assertion failure and patched success, without applying source changes.
- [x] Standalone HTTPS runner client and dedicated rootless-Docker worker prototype: strict source/identity/image envelopes, no host fallback, cgroup/seccomp/UID/network probes, ephemeral limits and fail-closed cleanup/admission contracts.
- [x] Full suite: 158 tests, 157 passed, one Windows symlink-privilege skip; final targeted reproduction/worker guards and compile/JS checks recorded in docs/VALIDATION.md.
- [x] Wire baseline/patched remote test jobs into Patch Studio with separate owner permission, per-attempt source consent, immutable image pin and policy-bound receipts; validate browser protocol flow.
- [ ] Validate real rootless Linux isolation. Docker is absent on this development host; fixture metadata is not live sandbox evidence. Remote benchmark/probe orchestration remains unavailable.
- [x] User authorized GitHub use; created private Shivamviradia7/rivet-code-integrity and verified existing Git credential-helper access without inspecting tokens.
- [x] Uploaded 98 reviewed allowlisted project files to private GitHub main; verified remote source commit 5b0f617 and credential/runtime exclusions, then recorded publication evidence.
- [x] Remote orchestration regression suite on 18 October: 165 tests, 164 passed, one Windows symlink-privilege skip; no live model, runner or paid resource used.

## Stage 3 progress — native language parsing

- [x] Research official Tree-sitter grammar/runtime contracts, OSV pagination and CycloneDX schema before deeper-analysis implementation; record scope and decisions in docs/ANALYSIS_DEPTH.md.
- [x] Optional pinned JS/JSX/TS/TSX grammar wheels in a project virtual environment; fixed bounded parser worker, no source execution, explicit missing/error/incomplete states and native imports/sink syntax.
- [x] Per-file parser coverage, TypeScript/TSX syntax verification, changed-parser apply/publication guards, parser-aware evaluation identity and launcher/setup support.
- [x] Browser fixture: three parsed files, one deliberate syntax failure, one real import edge and one DOM candidate; comments/strings do not become findings or edges. Actual workbench reports all grammar versions available.
- [x] Native synthetic evaluation: TP 12 / FP 1 / FN 2, F1 88.9%; prior heuristic result remains archived. No production-quality or complete dataflow claim.
- [x] Fixed a scan/audit completion race exposed during acceptance; completion, latest-run pointer and audit event now commit atomically, with fault rollback coverage.
- [x] Final suite: 176 tests, 175 passed, one Windows symlink-privilege skip; six base-runtime fallback/HTTP tests and compile/JS checks passed. No live model or paid service used.
- [ ] Complete bounded interprocedural dataflow, dependency/advisory/reachability/SBOM workflows and the remaining Stage 3 pillars.

## Stage 3 progress — bounded Python dataflow

- [x] Research Python AST/dataflow and SARIF contracts before implementing bounded direct-helper interpretation; record assumptions and limits in docs/DATAFLOW.md.
- [x] Track explicit/assumed sources through imports, assignments, branches, helper arguments/returns and modeled SQL, dynamic execution, shell, loader and template sinks; preserve uncertainty and unsupported cases.
- [x] Source-to-sink timeline with confined source preview, changed-source/unchanged-sink scope, ordered SARIF code flows and budget-aware quality/verification gates.
- [x] Bind receipts/apply/publication to loaded analysis identity; refuse changed disk code until restart. Prior receipts require re-verification.
- [x] Full suite: 192 tests, 191 passed, one Windows symlink-privilege skip; five base-runtime fallback/HTTP checks, compile/JS checks and official SARIF schema validation passed.
- [x] Actual website: free Groq generates a two-line SQLite parameterization; two compatibility tests pass on each copy; the exact reviewed injection probe fails before and passes after. Ready patch retained without applying source; no key value inspected.
- [ ] Finish full semantic/dependency reachability, verified upgrades, live Linux isolation, remote probes/benchmarks, cross-repository policies, adversarial suites and full Stage 3 audit. Bounded JS/TS flow and dependency inventory/advisory/SBOM milestones are recorded below.

## Stage 3 progress — dependency intelligence

- [x] Recheck official npm/pip/pylock, OSV query/pagination and CycloneDX contracts; record source/coordinate privacy and incomplete-coverage design in docs/DEPENDENCIES.md.
- [x] Bounded supported lock/manifest inventory, exact-version provenance, known npm edges and static import candidates; unresolved versions, unsupported formats and omitted binary/large locks remain incomplete. Full symbol/runtime reachability is pending.
- [x] Per-request coordinate selection/consent, owner-only fixed-origin free OSV queries, partial/failure/audit receipts and advisory UI. No source, keys, registry URLs or environment proxy credentials are sent.
- [x] CycloneDX 1.6 export with stable identities, known edges and incomplete composition; exact npm and incomplete Python exports validate against the official release schema with external retrieval denied.
- [x] Seventeen dependency tests; full suite 209 tests, 208 passed and one Windows symlink-privilege skip. Actual website: selection/consent rejection, one public-coordinate request returning five advisories, import evidence and reload persistence. Simulated page-two failure remains visibly incomplete.
- [ ] Full dependency call/symbol reachability, verified upgrade/lock-regeneration workflows, more lock ecosystems and all remaining Stage 3 pillars/audit. Bounded JS/TS flow is recorded below; these milestones do not finish Stage 3.

## Stage 3 progress — bounded JavaScript / TypeScript flow

- [x] Inspect current worker/domain contracts and research official grammar nodes, Node shell and VM semantics before implementation; record decisions in docs/JS_DATAFLOW.md.
- [x] Bounded native JS/JSX/TS/TSX interpretation across direct helpers, ESM/CommonJS bindings and modeled sources/sinks; assumptions, unsupported semantics and missing optional grammars remain explicit.
- [x] Combined coverage/gates, source viewer/SARIF, worker/model-identity/apply/publication guards, patch rechecks and incomplete evaluation refusal.
- [x] Full suite: 225 tests, 224 passed, one Windows symlink-privilege skip; sixteen JS-flow tests, seven base-runtime fallback/HTTP checks, compile/JS checks and actual SARIF schema validation passed.
- [x] Actual website: native cross-module path/source/coverage, reviewed free-Groq one-line textContent proposal, two Node tests per side and an exact reviewed setter probe failing before/passing after. Ready patch retained unapplied; this is not a browser exploit or full DOM compatibility claim.
- [ ] Full semantic/whole-program reachability and the remaining Stage 3 dependency, remote-isolation, cross-repository, adversarial and audit requirements. Bounded native flow does not complete Stage 3.

## Stage 3 progress — cross-repository policies

- [x] Inspect current scan, immutable snapshot, gate, verification, publication and role boundaries; research OpenAPI/AsyncAPI contracts and provenance before design. Record decisions in docs/CROSS_REPOSITORY.md.
- [x] Explicit repository groups, immutable policy revisions, security/import/exact-artifact checks and versioned architecture baselines with provenance/audit.
- [x] Enforced scan/integration/schedule and patch/apply/publication gates; stale policy, peer evidence and remote connection mapping refusal. Separate operator SQLite CI checks saved workspace evidence; ephemeral single-repository CI does not implicitly inherit groups.
- [x] Group workspace, exact revision editing, previous check/history/baseline receipts, owner/CSRF controls and shared-workspace enterprise operator documentation. Grouping is not a repository ACL or signed attestation.
- [x] Full suite 245 tests: 244 passed, one Windows symlink-privilege skip; four base-runtime checks also pass. Actual website: two local member scans, missing baseline refusal, exact edge preview/acceptance, passing contracts, deliberate boundary failure, three revisions and reload/history persistence. Actual operator CI passed without provider/source execution.
- [ ] Semantic API/message compatibility, broader cross-repository context/reachability and all remaining Stage 3 requirements/audit. Exact-artifact equality is a bounded declared policy, not complete service-contract verification.

## Stage 3 progress — authorized AI-system tests

- [x] Research official OWASP/NIST guidance and inspect existing evaluation, network, role and receipt boundaries before design; record contracts in docs/ADVERSARIAL.md.
- [x] Operator-registered targets, owner authorization/budgets, exact actor-bound single-use preview and bounded authenticated transport with no output-driven tools or destinations. HTTPS public-address pinning and a separate literal-loopback simulator mode.
- [x] Versioned controls/direct/indirect/action/multi-turn suite; deterministic observations, incomplete/error/cancelled receipts, durable attempt admission, UTC budgets/pacing, audit and no raw output/canary/token retention.
- [x] AI-system test workspace and deployment/protocol guide. Full suite: 263 tests, 262 passed and one Windows symlink-privilege skip; final strict-URL/base-runtime rerun: 21 passed. Actual website: missing consent refused, guarded 6/6 completed, leaky 6/6 with four observed violating cases, cancellation incomplete at 1/6, actual JSON export and reload/restart persistence. Simulators stopped and normal app target registry restored empty.
- [ ] Real authorized AI-deployment acceptance and broader adversarial coverage, plus all other Stage 3 requirements and final audit. A simulator does not establish model or production security.
