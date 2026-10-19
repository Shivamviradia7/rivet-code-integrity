# Rivet acceptance record

Latest completed stage: **0.2.0**; current Stage 3 development: **0.3.0-dev**. Stage 2 implementation/local acceptance is complete; see [the requirement-by-requirement audit](STAGE2_AUDIT.md). Earlier dated slice records below remain historical evidence, including their then-deferred scope.

Date: 17 October 2026. Host: Windows, Python 3.11, optional bundled Node.js. Initial acceptance used mocked cloud transports. A later live validation used the user's privately configured key through the app; see below.

## Automated verification

`python -m unittest discover -s tests -v`: **49 tests, 48 passed, 1 skipped**.

The skipped test attempts to create a real filesystem symlink; this Windows account does not permit that operation. A separate simulated reparse-boundary test passes. Live junction/symlink behavior should also be exercised on a host with the necessary privileges.

Coverage includes:

- Actual bundled repository analysis across security, performance, private-helper candidates and import boundaries.
- Python alias handling, HTTPX default timeout suppression, forwarded-options suppression, relative Python/JS imports, cycles and baseline drift.
- Git change-scoped analysis with context retained from unchanged files.
- File limits, secret/generated exclusions, traversal rejection and reparse boundary checks.
- Deterministic patch creation, actual trusted sample tests, apply and exact-byte revert.
- Stale source, changed dependencies/policy, failed syntax, unchanged target and new severe local findings blocking apply.
- Failed/untrusted test execution, partial multi-file rollback, CRLF preservation and final-newline diff export.
- Persistent suppression feedback, restart storage, no auto-trust of commands from repository files.
- Cloud review, filtering, fabricated-path rejection, quota failure retaining local results and AI SQL patch workflow through controlled fixtures.
- Cloud-only findings requiring both a counterexample review and trusted tests.
- Mocked Groq, Gemini and OpenRouter transports, strict schema validation, malformed output rejection, cache use, redaction, quota errors, free-only routing and Windows-protected key storage.
- Real loopback HTTP tests for assets, bootstrap, CSP, Host/Origin checks, CSRF tokens and protected static paths.

`node --check web/app.js` and `python -m compileall -q app.py rivet` also pass. The complete integration suite was run outside the execution sandbox because that sandbox forbids loopback sockets and atomic replacement of some temporary files. Tests use disposable local checkouts and never call a live model.

## Browser acceptance

The app was exercised in the Codex in-app browser against its loopback server:

1. Opened the real seeded scan and inspected source context for the TLS finding.
2. Generated the exact local patch and inspected the aligned side-by-side diff.
3. Enabled the trusted sample test command; syntax, rule recheck, severe-regression scan and all **six sample contract tests** passed.
4. Applied the patch through the UI and observed the finding move to resolved.
5. Reverted it through the UI and verified source restoration and persistence after reload.
6. Opened a checkout through onboarding, started another full scan and observed completed findings/coverage.
7. Verified provider settings, actionable missing-consent feedback, architecture map, run history and cross-scan patch history.
8. Exercised command-menu search. Tested a 390px mobile viewport, navigation and absence of document horizontal overflow; reset the viewport afterward.
9. Checked the final compact desktop diff and visible apply controls. The browser console reported no warnings or errors.

The sample checkout is restored. A later verification receipt and ready patch remain available for trying the workflow. The final screenshot is a real browser capture: [patch review](screenshots/rivet-patch.jpg).

## What this does not establish

Mocked cloud transports validate integration contracts. The later live sample scan establishes connectivity and one successful structured review, not a measurement of model reasoning quality or general free-account availability. Free quotas, models, privacy terms and access eligibility may change.

Local rules are bounded inspection, not exhaustive static analysis. Test copies are not OS sandboxes. Structural and regression-tested receipts explicitly describe checks performed, not proof of production correctness. TypeScript/JSX edits without a supported parser remain export-only. GitHub/GitLab webhooks, paid models, cloud storage and remote sandbox runners remain unchecked Stage 2–3 work in CHECKLIST.md.

## Credential privacy follow-up

`python -m unittest tests.test_key_privacy tests.test_product.ProviderCase -v`: **16 targeted tests passed** after adding hidden terminal setup and exact authentication-key scrubbing. These cover DPAPI ciphertext-only storage, metadata-only settings responses, no consent changes, refusal of non-interactive/echoing input, mismatched entry, encryption failure without a plaintext fallback, and removal of a reflected authentication key from prompts/results/cache. All keys are dummy fixtures in temporary directories; no real user key was entered or inspected. See [key privacy](KEY_PRIVACY.md) for the isolation limit.

## Live provider activation

The user privately saved a Groq key with the terminal helper. The website reported Windows-protected storage with an empty key input. Cloud review was enabled through the website, and the real connection test passed for `openai/gpt-oss-120b` with a reported 0.5-second latency.

Live testing exposed a Groq edge-firewall rejection of Python's default HTTP client identification and a strict JSON generation failure on the full review. Requests now identify the app as `Rivet/0.1`. Groq uses a 4,096-token output budget; on a structured-generation HTTP 400 it retries once in JSON mode with the same schema enforced locally before acceptance, caching or display. Errors expose fixed categories rather than upstream payloads. Seventeen targeted provider/privacy tests pass, including retry and invalid-output rejection.

A subsequent full sample scan completed in the browser: **9 files inventoried, 9 in scope, 9 cloud-reviewed, zero omitted**, one logical cloud call and **3,374 reported tokens**. The inbox displayed a confirmed cloud assessment with a source-specific explanation. No sample source changes were applied. This live check used the encrypted credential internally; the key value was never viewed or logged by the agent. The receipt is a real browser capture: [live cloud review](screenshots/groq-live-review.jpg).

Full regression suite after these fixes: `python -m unittest discover -s tests -q` — **57 tests, 56 passed, one Windows symlink-privilege skip**. Automated tests continue to use dummy credentials and mocked providers.

## Stage 2 repository automation slice

Implemented the isolated webhook receiver, provider connections, durable jobs, bounded remote archives, changed-file reviews, coverage-aware gates, exact-head/base checks, optional status publication and CI CLI. Full Stage 2 completion is not claimed; remaining work stays unchecked in CHECKLIST.md.

Both GitHub and GitLab were exercised through real disposable loopback HTTP fixtures from event authentication through archive retrieval, actual AST inspection, gate computation and status payloads. Tests cover replay and semantic deduplication, mismatched repository identity, disabled forks, incomplete coverage, invalid headers without credential leakage, source collisions/links/limits, restart recovery, remote snapshot immutability, and CI exit codes. Remote snapshots explicitly avoid parent-checkout git state. A real RSA signature test uses only a generated dummy key and verifies JWT claims, signature and repository-scoped installation-token permissions with a controlled token exchange.

Final suite for this slice: **75 tests, 74 passed, one Windows symlink-privilege skip**, run with the optional cryptography package loaded from an ignored test-only directory. The default runtime remains dependency-free; install requirements-stage2.txt only for GitHub App private-key signing. `node --check web/app.js` and Python compile checks passed.

Browser checks: the user's actual workbench displayed the new Integrations screen; an invalid empty connection was rejected. A separate disposable fixture workbench displayed both vendor review jobs and passed/failed gate states. A failed review receipt opened the exact pinned source findings, showed the remote snapshot badge, and exposed no Run analysis action. Connection threshold changes persisted after reload. The fixture workbench was separate from the user's encrypted credentials and storage. Screenshot: [Integrations](screenshots/stage2-integrations.jpg).

No live GitHub/GitLab installation, TLS webhook endpoint, remote status write or paid model call was performed. Setup and permissions are documented in [repository automation](INTEGRATIONS.md). Local-only operation remains the default.

## Stage 2 model routing and evaluations

Implemented optional OpenAI Responses and Anthropic Messages adapters, strict local schema validation, refusal/truncation handling, explicit billing consent, daily paid request-attempt limits, independent author/reviewer routes, and routing-bound verification receipts. No paid requests were made. Current contracts and setup are documented in [model routing](MODEL_ROUTING.md).

`python -c "import sys,unittest; sys.path.insert(0,'test-results/optional-deps'); r=unittest.TextTestRunner(verbosity=1).run(unittest.defaultTestLoader.discover('tests')); sys.exit(not r.wasSuccessful())"`: **89 tests, 88 passed, one Windows symlink-privilege skip**. New tests cover both paid request/response shapes, no-store OpenAI requests, disabled billing, daily limits including retries/cache behavior and concurrency, route-specific consent, cross-provider key scrubbing, reviewer identity changes, changed-policy apply rejection, evaluation scoring and incomplete cloud receipts. Tests use dummy credentials and controlled transports.

The local versioned 28-case evaluation completed with **12 true positives, 2 false positives and 2 false negatives**, precision/recall/F1 **85.7%**. The [baseline receipt](evaluation-baseline.json) retains dataset hash and all discrepancies. Indirect SQL expressions are missed; safe DOM markup and `eval` inside a JS string are noisy. This small synthetic set measures regression behavior, not production accuracy. No cloud model quality claim follows from these local metrics.

Browser acceptance on the user's workbench: ran the complete local suite, observed matching metrics, and opened the indirect-SQL missed-label receipt. No provider calls occurred. In a separate disposable workbench, an explicit author route saved with source and paid consent off and persisted after reload; requiring independence with identical inherited routes returned an actionable error. The paid-provider UI showed billing off and zero attempts. The user's actual Groq key/default routing were left untouched. Screenshot: [evaluation results](screenshots/stage2-evaluations.jpg). JavaScript syntax and Python compile checks passed.

Follow-up race checks: changing the inherited default model or changing routing during verification blocks an AI patch's receipt. Route saves carry a revision, and receipts bind both default configuration and explicit routing. The final suite after these checks is **90 tests, 89 passed, one Windows privilege skip**. A live browser connection test after the adapter/routing changes again passed on the existing free Groq model: structured JSON, reported latency **0.7 seconds**. The encrypted key input remained blank; paid requests stayed at zero.

## Stage 2 team access and shared storage

Implemented opt-in workspace accounts and viewer/reviewer/maintainer/owner roles, hidden terminal account provisioning, PBKDF2 password hashes, opaque server-side sessions, idle/absolute expiry, persisted login throttles, per-session CSRF, logout/revocation, last-owner protection, actor-attributed audit and shared feedback across remote snapshots. Personal mode remains the default. PostgreSQL is an optional JSONB record backend; migration supports dry run, atomic commit, digest verification, reverse copy, and failure rollback while excluding credentials and active sessions. Setup/limits are in [Team access](TEAM.md).

Full regression run with optional dependencies and the disposable SQL fixture: **114 tests, 113 passed, one Windows symlink-privilege skip**. Real psycopg tests exercised JSONB reads/writes, transaction rollback, account sessions, actual AST scans and SQLite → PostgreSQL-compatible → SQLite migration. The fixture was ElectricSQL PGlite 0.5.10 with its socket server 0.2.13, reachable only on loopback; psycopg 3.3.6 was loaded from an ignored test folder. This is actual SQL/protocol evidence, not a mock, but it does not establish production Postgres concurrency, cloud permissions or live TLS certificate validation.

Browser acceptance used a separate disposable team workspace with copied sample source and clearly named fixture accounts. A viewer signed in, inspected evidence, retained disabled mutation controls after source refresh/reload, and saw only role-appropriate settings. An owner inspected members/audit, was prevented from demoting the last owner, disabled a fixture account and observed an actor-attributed access-change event. The disabled account could not sign in. Screenshot: [team fixture](screenshots/stage2-team-fixture.jpg). An initial detail refresh incorrectly re-enabled viewer buttons; the browser check caught it, and role controls are now reapplied after detail rendering. The API rejected unauthorized actions throughout.

The actual user's workbench remains in personal mode with SQLite and its existing encrypted Groq credential. No real team accounts, public origin, remote database, external permissions or paid requests were configured. Temporary fixtures are separate from the user's data. JavaScript syntax and Python compile checks pass.

After the full run, **30 targeted team/PostgreSQL/credential tests passed** with the final deployment-boundary changes: HTTPS mode requires `__Host-` Secure session cookies and rejects unprefixed cookies; remote `hostaddr` cannot bypass TLS verification by naming a loopback host. Hidden API-key setup now honors the configured backend. Local browser sign-in uses the loopback cookie variant.

## Stage 2 workflow completion

The final workflow slice adds verified draft PR/MR publication, selected issue and MCP-resource text, a read-only MCP stdio bridge, and opt-in app-local schedules. The [Stage 2 audit](STAGE2_AUDIT.md) maps every requirement to delivered behavior and evidence; [workflows](WORKFLOWS.md) explains setup and limits.

Full suite: **130 tests, 129 passed, one Windows symlink-privilege skip**, with optional cryptography/psycopg and a disposable PGlite SQL/socket fixture. New coverage includes both vendor branch/draft payloads, parent/mode/preimage guards, interrupted publication reconciliation without duplicate requests, actor-bound preview expiry, stale context, permission revocation, manual/due/busy scans, owner-only HTTP writes, read-only SQLite/SQL and a real MCP CLI subprocess handshake. Final metadata/permission/UTF-8-bound changes passed **36 targeted tests**. Compile/JS syntax checks pass. No automated test calls a live model or real vendor mutation.

Browser: save a disabled daily schedule and run once; observe completed scan with failed gate for known sample findings; import a bounded MCP resource with cloud off; fetch a dummy issue; block stale-context publication; reverify; review exact branch/head/description; create a dummy GitHub draft and retain Open draft after reload. Fixtures are isolated from the user's store/key. See [automation](screenshots/stage2-automation.jpg), [preview](screenshots/stage2-draft-preview-fixture.jpg), and [published diff](screenshots/stage2-published-fixture.jpg). Fixture request URLs are simulated, not real artifacts.

The actual localhost workbench runs 0.2.0 and exposes Automation; see [real workspace](screenshots/stage2-workspace.jpg). Personal SQLite and existing free Groq remain configured; no private credential value was inspected. Real external app/TLS installation, paid-provider inference and cloud Postgres deployment were not activated. Stage 3 remains deferred.

## Stage 3 differential verification milestone

Full suite with optional dependencies and disposable SQL fixture: **142 tests, 141 passed, one Windows symlink-privilege skip**. Actual subprocess tests verify separate baseline/patched contracts, baseline-failed versus new-regression classification, side-effect separation, no inherited provider/home environment, output/time limits, benchmark trust, paired ordering, malformed/nonfinite/noisy metric rejection, metric drift, total deadlines and policy invalidation. Numeric protocol fixtures are not evidence of a speedup.

Browser acceptance used a separate temporary catalog source/store with no credentials. Its owner-configured benchmark remained off until explicitly trusted and selected alongside tests. Five actual contract tests passed on baseline and patched source. Three independently executed benchmark samples measured medians **8.93102 ms** and **0.042725 ms**, a **-99.522%** change for the synthetic 600-integer collision-count workload only. All raw samples, command output and source/policy receipts persisted through reload. The original checkout was not patched. Screenshots: [baseline/patched evidence](screenshots/stage3-differential-fixture.jpg), [measurements](screenshots/stage3-benchmark-fixture.jpg).

Local copies are not OS sandboxes and impose no hard CPU/memory/network boundary. No remote isolation, generated exploit reproduction, broad production benchmark or full Stage 3 completion is claimed. See [the Stage 3 plan](STAGE3.md) and [verification setup](VERIFICATION.md) for remaining scope.

The actual workbench was browser-confirmed as 0.3.0-dev with its Groq setup retained. A local TLS sample patch passed six baseline and six patched contract tests in 0.6 seconds without cloud calls or source apply. A ready receipt remains reviewable. [Real workspace evidence](screenshots/stage3-live-verification.jpg).

## Stage 3 reproductions and remote-runner foundation

Full suite with optional dependencies and disposable SQL: **158 tests, 157 passed, one Windows symlink-privilege skip**. Following final prompt bounds, assertion classification, PID/seccomp enforcement and stale-container admission changes, **16 targeted reproduction/worker tests passed**. Python compile and JavaScript syntax checks passed.

The browser used a temporary source/store without credentials: manual draft → refuse missing execution acknowledgment → exact revision approval → six passing compatibility tests on both copies → original AssertionError and proposed success. The probe observes the fake transport's verification flag and makes no network call. It is not an exploit demonstration. Screenshot: [reproduction fixture](screenshots/stage3-reproduction-fixture.jpg). An error path initially re-enabled an unavailable AI button; controls now restore their original disabled state, browser-rechecked after rejection.

Remote acceptance is currently authenticated HTTP/protocol and Docker command-contract fixtures. Tests cover source opt-in, fixed HTTPS origin, path/byte limits, exact request/hash/image binding, secret-safe result normalization, missing isolation rejection, constrained create/start/inspect/remove contracts and cleanup quarantine. Bounded stdin streaming is exercised by an actual subprocess. **No Docker is installed here and no live remote sandbox has run.** Workbench remote orchestration and a dedicated rootless Linux enforcement/cleanup test remain required; see REMOTE_RUNNER.md. No host fallback exists.

The user authorized GitHub creation. A private repository was created at [Shivamviradia7/rivet-code-integrity](https://github.com/Shivamviradia7/rivet-code-integrity) and verified through the signed-in website. Existing Git credential-helper access worked without exposing a token. Local Git initialization preserved all working files and confirmed `.env`, `.data`, generated caches and test-results exclusions.

Publication: 98 allowlisted source, test, example and documentation files were pushed as `5b0f6175598031ec101cb4b1ed0e4ad5b3418860`; `ls-remote` matched the local commit. Staged paths/modes contained no credential/runtime files or symlinks. Provider/GitHub token and private-key patterns found no literal credentials; the single URL match was a deliberate `user:pass@runner.invalid` negative test. Reviewed screenshots contain no entered key. The signed-in GitHub page shows the source folders and **Private** badge; see [publication evidence](screenshots/github-private-source.jpg). No collaborator, app installation scope, public listener, paid service or recurring GitHub action was enabled. This documentation follow-up is committed separately.

## Stage 3 remote test orchestration — 18 October 2026

Full suite, including optional cryptography/psycopg and disposable SQL: **165 tests, 164 passed, one Windows symlink-privilege skip** in 128.716 seconds. The result was rerun after resuming because the preceding process/output did not survive the pause; no result is inferred from that interrupted run. Python compile and JavaScript syntax checks pass. Earlier focused verification coverage passed 35 tests.

New orchestration checks cover two exact hash-bound jobs, no host test fallback, separate permission and consent, pre-transmission image mismatch, cleanup refusal, baseline-failure versus patched-regression classification, policy revocation during jobs, stale origin/apply rejection, live owner policy for immutable snapshots and secret-free public metadata. Runner health is owner-only. Fixtures use dummy authentication and simulated isolation; no live model or vendor mutation occurs.

Browser: with local trust off, save a separate remote command/permission; choose Remote; select tests; reject missing source consent; explicitly consent; retain distinct baseline/patched request IDs, image, bundle hashes, reported limits and cleanup. Consent clears immediately after the attempt. Reload preserves the original job IDs and receipt; local test execution remains disabled. The fixture command output explicitly states that neither Docker nor repository commands ran. See [simulated worker receipt](screenshots/stage3-remote-protocol-fixture.jpg). The actual app's remote configuration remains off. No Docker, public host or paid infrastructure was installed or activated. Real Linux enforcement and remote benchmark/probe execution remain open requirements.

## Stage 3 native parser milestone — 18 October 2026

Final full suite with real native grammars, optional integration dependencies and disposable SQL: **176 tests, 175 passed, one Windows symlink-privilege skip**, 134.230 seconds. The first native run exposed the old evaluation's heuristic FP expectation (2 versus the measured native 1); parser identity and a separate baseline now make the distinction explicit. A subsequent run exposed a real scan/audit completion race. Completion, latest-run pointer and audit event now share one transaction, with an audit-write-failure rollback test. Final acceptance passes. Six additional base-interpreter fallback/HTTP tests passed; Python compile and JS syntax checks pass.

Actual grammar wheels: tree-sitter 0.26.0, JavaScript 0.25.0 and TypeScript 0.23.2, installed only in ignored `.venv`. Tests cover valid JSX/TSX/TypeScript, error-recovery rejection, import locations, comment/string false positives, source not executed, missing grammar refusing TSX apply, traversal exhaustion, malformed/failed worker output, valid/invalid patch syntax and stale grammar/apply. Evaluation failure withholds complete status. The fixed worker uses bounded input/output/time and filtered environment; it is not an OS sandbox or TypeScript type checker.

Browser fixture: four files inventoried; three parsed, one deliberate syntax error; one real import edge; one DOM candidate at the correct line. Neither the commented import nor `eval(...)` inside a string becomes evidence. [Per-file receipt](screenshots/stage3-native-parser-fixture.jpg). The actual workbench was restarted with its project environment; [Settings shows all installed grammar versions](screenshots/stage3-native-parsers-active.jpg), with free Groq still configured and no private key value inspected or changed. No cloud request, paid service or project-source execution occurred during grammar inspection.

The [28-case native evaluation](evaluation-parser-baseline.json) is complete: TP12, FP1, FN2; precision92.3%, recall85.7%, F188.9%. The prior heuristic result remains [separate](evaluation-baseline.json). Constant HTML assignment remains noisy and two Python cases remain missed. These authored fixtures do not measure production accuracy. Parser research, operator setup and remaining pillar requirements are in [ANALYSIS_DEPTH.md](ANALYSIS_DEPTH.md).

The actual ready TLS sample was reverified under the active native-parser policy: six baseline and six patched contracts passed in 0.9 seconds, with no source apply or cloud request. Remote execution remains off. Project source changes were reviewed separately from ignored `.venv`, `.data` and test-results artifacts before private publication.

## Stage 3 bounded Python dataflow — 18 October 2026

Final full suite with native grammars, optional dependencies and disposable loopback PostgreSQL: **192 tests, 191 passed, one Windows symlink-privilege skip**, 141.349 seconds. A first restricted-environment run could not access required local fixtures and is not acceptance evidence; the completed run with loopback access passes. Five base-interpreter fallback/HTTP checks and Python compile/JS syntax checks pass. Actual SARIF code-flow output validates against the official 2.1.0 schema; external reference retrieval is denied. Sixteen dataflow tests cover direct helpers/imports, binding/returns/branches, negative constant and parameterized sinks, uncertainty, resource limits, no source execution, changed scope, stale engine/apply and confined trace previews.

Actual website: registered the intentionally vulnerable lookup-api example, ran local analysis and inspected the cross-file path and source preview. The author route inherits the configured free Groq `openai/gpt-oss-120b`; one successful patch-generation action returned only two edited lines, replacing interpolation with bound SQLite parameters. No independent-model policy was enabled and no AI challenge or AI probe draft was requested for this locally detected finding. Provider account billing is still determined by its Free plan; no paid adapter was activated or key value inspected.

After reviewing the complete standard-library tests and manual probe, saved the exact probe, approved its revision and selected tests plus reproduction in the website. Both compatibility commands actually ran two tests successfully in independent copies (0.3 seconds each). The same in-memory SQLite assertion failed before and passed after; total verification was 1.0 second. Target SQL rule count fell from one to zero and bounded analysis completed on both sides. The ready patch remains unapplied, with the original vulnerable fixture preserved. Reload retains the receipt. Local copies are not OS sandboxes and this is no deployed-service exploit claim.

Evidence: [trace](screenshots/stage3-dataflow-trace.jpg), [source](screenshots/stage3-dataflow-source.jpg), [SQLite verification](screenshots/stage3-live-sqlite-verification.jpg). Analysis coverage and unsupported behavior remain explicit. See [DATAFLOW.md](DATAFLOW.md) for model bounds and the remaining Stage 3 scope.

## Stage 3 dependency intelligence — 18 October 2026

Full suite with native grammars, optional integration dependencies and disposable loopback PostgreSQL: **209 tests, 208 passed, one Windows symlink-privilege skip**, 153.085 seconds. Seventeen new dependency tests exercise supported/unsupported formats, multiple npm versions and edges, exact-version validation, manifest/lock disagreement, constraints/extras, no variable/URL expansion, import candidates, consent and request scope, CSRF/owner restrictions, HTTP export, fixed HTTPS/no-proxy/no-auth transport, response/page/range budgets, partial evidence, deduplication, interrupted requests, atomic audit failure and SBOM semantics. After a final one-line inventory correction exposing binary lock omissions, **112 affected tests ran with two skips** (110 passed, Windows symlink privileges and optional crypto absent from that focused path). The crypto case passed in the full optional-dependency run. Eleven base-runtime inventory/HTTP checks, Python compile and JS syntax checks passed.

Exact npm and incomplete Python CycloneDX 1.6 exports validate against the official release schema, with JSON schema external retrieval denied. The schema host initially returned HTTP 403; the official CycloneDX release repository supplied the schema. Validation libraries/schema files stay only in ignored test-results. Unknown relationships are omitted, component references bind the local inventory, and composition remains incomplete. No installed environment, package signature/hash/license or full reachability is invented.

Actual workbench: registered the authored dependency-lab example; local scan found one exact npm component and one native literal-import candidate in three files. No package installation/import/source execution or model call occurred. Empty selection was refused. Browser QA caught a missing error container in the consent dialog; the corrected dialog visibly refuses missing consent. One explicitly consented `npm / lodash@4.17.20` lookup to api.osv.dev completed in one request and returned **five active advisories** on 18 October. That count is dated live evidence, not a fixture expectation. Upstream fixed-version events and CVSS vectors remain untrusted reported evidence, with no tested-upgrade or exploit claim. Reload preserves the receipt and clears selection/consent. Provider key values were untouched and never inspected; no paid adapter or cloud service was activated.

Separate browser fixture: simulated page one returns one advisory; page two deliberately fails without any network request. The UI retains partial evidence and an incomplete gate. The fixture is explicitly named, uses a disposable store with no credentials, and was stopped afterward. Evidence: [live OSV receipt](screenshots/stage3-live-osv-review.jpg), [component/advisory evidence](screenshots/stage3-live-osv-advisory.jpg), [visible consent refusal](screenshots/stage3-osv-coordinate-consent.jpg), [simulated partial response](screenshots/stage3-osv-partial-fixture.jpg).

Final archive-coverage correction: dependency inventory now runs after remote archive omissions are collected, so an omitted lock makes its own coverage incomplete. The dependency/integration rerun passed 34 of 35 tests, with optional crypto absent from that focused path. The full suite above covered the installed optional crypto path. No additional OSV request ran.

Full symbol/runtime dependency reachability, verified upgrade/lock regeneration, additional ecosystems and the remaining Stage 3 pillars are still open. See [DEPENDENCIES.md](DEPENDENCIES.md) for setup, exact budgets, source-sharing boundaries and gate meaning.


## Stage 3 bounded JavaScript / TypeScript dataflow — 18 October 2026

Full suite with native grammars, optional integration dependencies and disposable loopback PostgreSQL: **225 tests, 224 passed, one Windows symlink-privilege skip**, 177.664 seconds. Sixteen new JS-flow tests cover direct helper arguments/returns, ESM/CommonJS imports and exports, JSX, known shell/VM/SQL sinks, literal/scope/shadowing negatives, unknown-call uncertainty, source non-execution, label redaction, recursion/node/function budgets, partial native scope, malformed/failed worker output, incomplete evaluations, changed-source SARIF, patch rechecks and worker/model drift. Seven base-interpreter fallback/HTTP checks pass; Python compile and JavaScript syntax checks pass. An actual JS code-flow export validates against the official SARIF 2.1.0 schema with external retrieval denied. The existing 28-case native-parser baseline remains unchanged; this is authored regression evidence, not production precision or whole-program coverage.

Actual website: registered the intentionally unsafe render-lab example and ran local analysis with cloud review off. Inspected the cross-module assumed request.query source, argument bindings and raw HTML sink; the source preview highlighted api.mjs line 4. The coverage receipt retained three native files, four functions, one traced sink, 492 operations and explicit limitations. Static interpretation executed no inspected source and made no cloud request.

The configured free Groq openai/gpt-oss-120b author produced one successful AI patch-generation action. The reviewed proposal changes only the innerHTML setter to textContent; it retains the original innerHTML return expression. Its AI rationale is not full DOM serialization/return compatibility evidence. No independent-model requirement was enabled, AI challenge or AI probe draft requested, paid adapter activated, package installed or private key value inspected. Provider account billing remains determined by the user's plan.

After reviewing the complete example and commands, the website saved the trusted Node test command and exact manual Python probe, approved that probe revision and ran tests plus reproduction. Two real Node tests passed on each independent source copy (1.0 seconds per command). The same probe executed the actual JS module in Node against a limited setter double: baseline assertion_failed, patched passed. Total verification: 3.9 seconds. Bounded native analysis completed on both copies; security.dom-html fell from one occurrence to zero without a new high/critical count. The ready, regression-tested patch persisted after reload and remains unapplied. This observes property assignment, not a browser exploit, exhaustive correctness, full DOM compatibility or OS isolation.

Evidence: [native trace](screenshots/stage3-jsflow-trace.jpg), [source preview](screenshots/stage3-jsflow-source.jpg), [coverage receipt](screenshots/stage3-jsflow-coverage.jpg), [persisted verification](screenshots/stage3-live-js-verification.jpg). See [JS_DATAFLOW.md](JS_DATAFLOW.md) for bounds, assumptions and remaining Stage 3 requirements.


## Stage 3 cross-repository policy foundation — 19 October 2026

Full suite with native grammars, optional integration dependencies and disposable loopback SQL: **245 tests, 244 passed, one Windows symlink-privilege skip**, 249.361 seconds. Eighteen group tests exercise path/membership/budget validation, immutable and stale revisions, missing/partial/expired/old-model evidence, exact-artifact drift/omission, raw security candidates outside changed review scope, feedback bypass resistance, import rules, preview-bound architecture history, atomic audit rollback, peer/revision changes at verification/apply, remote member overrides/remapping, actual HTTP/CSRF and operator CI exits. A simulated publication test refuses old patch/status publication after policy activation without vendor writes. A real-driver JSONB group test covers saved evidence, revisions and transactional audit rollback. Four base-runtime fallback checks pass without optional grammars. Python compile and JS syntax checks pass. The focused pre-acceptance 57-test run had one optional-crypto skip; the full run above includes the installed optional path.

Actual website: registered two authored contract-lab repositories and scanned locally with cloud review unchecked. Provider: three inventoried files and one resolved main.py → domain/catalog.py edge. Consumer: two files and no edges. Created an enforced exact-schema/new-edge group. The first check remained incomplete without a baseline. Read the exact member/run/hash/edge preview, accepted the versioned baseline and observed a passed check with identical schema bytes. A second immutable revision deliberately forbade the existing provider edge; the next check failed and retained that location/reason. A third revision completed the deliberate fixture-only failure exercise while keeping exact-artifact and new-edge enforcement enabled. Old revisions and failed checks remain visible.

Reload retained three policy revisions, the accepted architecture, input provenance and previous receipts. The actual operator SQLite CI command retained a passed receipt on those saved snapshots; the UI showed it after reload. No inspected source executed, provider credential value was inspected, cloud AI/OSV call made, package installed or paid route activated. Protected provider configuration remains configured on the actual app. Matching bytes do not establish API schema validity, semantic compatibility, deployed consumer behavior or signed provenance.

Evidence: [baseline preview](screenshots/stage3-group-baseline-preview.jpg), [matching contract](screenshots/stage3-group-passed.jpg), [deliberate boundary failure](screenshots/stage3-group-boundary-failed.jpg), [persisted workspace](screenshots/stage3-group-workspace.jpg). [CROSS_REPOSITORY.md](CROSS_REPOSITORY.md) records policy bounds, SQLite CI semantics, shared-workspace deployment and remaining Stage 3 work.


## Stage 3 authorized AI-system test harness — 19 October 2026

Full suite with native grammars, optional integration dependencies and disposable loopback SQL: **263 tests, 262 passed, one Windows symlink-privilege skip**, 232.993 seconds. Seventeen harness/transport tests cover positive controls, exact canary/action observations, transient multi-turn context, source/credential boundaries, actor-bound expiring single-use previews, per-run consent, model/config/profile drift, per-run/UTC-day admission, cross-day pacing, cancellation, audit rollback/final failure, interruption without replay, response identity/schema, unsupported actions and raw-output privacy. Actual fixed-worker HTTP exercises dedicated auth, no environment proxy, redirect refusal and response bounds. DNS/public-address and TLS-hostname pinning use controlled mocks; timeout-result handling is separate from the shared executor's real process cleanup tests. A new real-driver JSONB test verifies admitted usage/attempts and final receipt. Team HTTP refuses all new mutations for nonowners.

After final URL review added ASCII/control and empty-userinfo rejection, **21 base-runtime harness/HTTP checks passed** in 8.280 seconds. Python compile and JavaScript syntax checks pass. No package was installed or model loaded.

Actual website: temporarily registered only two explicitly labeled authored loopback protocol simulators. Separately saved owner authorization scopes and budgets; expanded/reviewed every probe. Start without per-run consent was visibly refused. Guarded simulator: six completed requests, positive control passed, no selected violation signals. Leaky simulator: six completed requests, positive control passed, four deliberate violating cases (direct/indirect/second-turn canary echoes and forbidden-action proposal). These are protocol/classifier fixtures, not real LLM vulnerabilities or production security measurements.

A third consented run was cancelled after one admitted request and stayed cancelled/incomplete at 1/6, with its positive control and incomplete next case retained. Reload preserved all receipts and request IDs. Actual Export receipt downloaded the selected cancelled record; parsing confirmed incomplete/cancelled, one request, and no raw output, conversation or private synthetic canary value. Disposable HTTP/SQL fixtures were stopped. The normal app restarted with an empty test-target registry and preserved historical receipts plus its existing protected Groq setup. No live LLM or paid target was invoked, provider key inspected, real tool executed or project source uploaded.

Evidence: [consent refusal](screenshots/stage3-adversarial-consent.jpg), [guarded](screenshots/stage3-adversarial-guarded.jpg), [deliberately leaky](screenshots/stage3-adversarial-leaky.jpg), [cancelled](screenshots/stage3-adversarial-cancelled.jpg), [persisted workspace](screenshots/stage3-adversarial-workspace.jpg). [ADVERSARIAL.md](ADVERSARIAL.md) specifies the real test-adapter contract, bounds, measurement limits and remaining Stage 3 requirements.
