# Stage 3 — verification at scale

Status: in progress, beginning 17 October 2026. The full Stage 3 roadmap remains in scope; completion requires a requirement-by-requirement audit and evidence for all five pillars below. The free local default and private provider setup remain supported.

## Delivery sequence

1. **Differential verification.** Execute explicitly trusted regression commands on isolated baseline/patched source copies; retain both outcomes and block a failing baseline. Add opt-in repeated benchmark commands with structured measurements, source/policy fingerprints, bounded execution/logs, and visible noise/regression results. Add reviewed generated reproductions with fail-before/pass-after evidence. Local copies are not OS sandboxes.
2. **Remote isolation.** Provide an opt-in authenticated runner protocol and deployable worker with ephemeral per-job environments, no provider/SCM secrets, disabled network, CPU/memory/PID/time/output budgets, immutable source bundles and hash-bound results. Fail closed if isolation is unavailable. Provisioning a remote host remains operator-controlled and may have costs; never silently execute remote source locally. Validate protocol fixtures separately from real isolation.
3. **Analysis depth.** Add optional real language parsers and bounded interprocedural dataflow, dependency manifests/locks, explicit free advisory-feed queries, reachability evidence and CycloneDX SBOM export. Keep unsupported/dynamic cases visible and never equate missing evidence with safety. No package installation or project build during inspection.
4. **Cross-repository policies.** Add explicit repository groups/contracts, versioned architecture history and security policies with enforcement, provenance, audit and enterprise deployment documentation. Preserve repository/source access boundaries and public-host allowlists.
5. **Adversarial verification.** Add opt-in AI-system evaluation suites against explicitly authorized test deployments, bounded fixtures/multi-turn probes, success/failure evidence, rate budgets and secret-safe receipts. Generated adversarial text is data, not authority to access new targets or tools.

Every pillar needs backend/API/UI/operator documentation, meaningful negative tests and end-to-end acceptance. A working slice does not complete Stage 3. External installations must be reported separately from live evidence; no paid API or cloud resource is activated automatically.

## Contracts researched before implementation

- [Python subprocess](https://docs.python.org/3/library/subprocess.html): timeouts require explicit child cleanup, and buffered communicate output can grow without bounds. The local executor therefore bounds retained/output bytes and records timeout/cleanup failures. Commands remain operator-trusted and do not provide resource isolation.
- [Docker resource limits](https://docs.docker.com/engine/containers/resource_constraints), [container creation](https://docs.docker.com/reference/cli/docker/container/create/) and [rootless limitations](https://docs.docker.com/engine/security/rootless/tips/): defaults do not establish CPU/memory isolation; the future worker must verify supported enforcement and reject unavailable limits. A remote container is not assumed equivalent to a hostile multi-tenant microVM.
- [OSV API](https://google.github.io/osv.dev/api/) and [batch contract](https://google.github.io/osv.dev/post-v1-querybatch/): no API key is required; batch results contain IDs/modified timestamps with per-query pagination. Querying private package coordinates must be separately opted in. Advisory failure/pagination cannot become a clean bill of health. Feed/reachability/SBOM work remains pending.

Initial milestone acceptance will record baseline/patched outcomes, benchmark samples/medians/tolerance, deliberate failures, bounded logs, unchanged source, and browser receipts. Subsequent milestones will update this document and CHECKLIST.md with evidence rather than checking off unimplemented umbrella requirements.

## Differential verification milestone

Implemented baseline/patched test receipts, failing-baseline rejection, new-regression classification, bounded command output/time, opt-in repeated benchmark configuration, median/noise/tolerance gates, fresh alternating source copies and policy-bound results. The browser exercised real standard-library contract tests and a clock-measured catalog optimization in a disposable workspace. Details and limits: [verification guide](VERIFICATION.md).

Full regression evidence: **142 tests, 141 passed, one Windows symlink-privilege skip**, including optional cryptography and real psycopg/SQL against the disposable loopback PGlite fixture. JavaScript syntax and Python compile checks passed. Captures: [differential tests](screenshots/stage3-differential-fixture.jpg), [runtime measurements](screenshots/stage3-benchmark-fixture.jpg). No paid calls or real remote runner were used. This milestone completes two implementation gates, not Stage 3 or its full regression/reproduction/runtime pillar.

The actual workbench was browser-confirmed as 0.3.0-dev with its Groq setup retained. A local TLS sample patch passed six baseline and six patched contract tests in 0.6 seconds without cloud calls or source apply. A ready receipt remains reviewable. [Real workspace evidence](screenshots/stage3-live-verification.jpg).

## Reproduction and remote-worker foundation

Python manual/AI drafts, exact-source owner review and approval, compatibility prerequisites and actual fail-before/pass-after observations are implemented. The browser sample retains six passing compatibility tests on both copies while the same reviewed probe fails by assertion before and passes afterward. See [probe workflow](REPRODUCTIONS.md).

A standalone HTTPS client, loopback control service, pinned rootless-Docker recipe and fixed entrypoint implement the first remote transport/worker foundation. Source/hash/image/cleanup identity, cgroup/seccomp/PID/UID/network checks and explicit admission failure have controlled protocol coverage. Patch Studio now orchestrates baseline/patched remote test jobs behind separate owner permission, exact image pin and per-attempt source consent. Receipts bind the live policy, connection, origin and image; revocation blocks apply/publication. Browser protocol acceptance uses a clearly named simulated worker; no actual Docker job is implied. Full regression suite on 18 October: **165 tests, 164 passed, one Windows symlink-privilege skip**.

See [deployment and remaining evidence](REMOTE_RUNNER.md). A live authorized rootless Linux deployment, remote benchmark/probe orchestration and the other Stage 3 pillars remain pending. No Docker was installed or cloud host provisioned on the user's machine. These missing gates prevent Stage 3 completion.

## Native parser milestone — 18 October 2026

Optional official JS/JSX/TypeScript/TSX grammar wheels now feed real import/sink syntax and per-file coverage through a bounded worker without executing source. Missing libraries preserve labeled heuristic inspection; syntax failures and incomplete work remain visible. TSX patch syntax is verified when available, with parser-policy guards on apply/publication. Evaluations retain parser identity and incomplete parsing prevents complete evaluation status. [Setup, research and limits](ANALYSIS_DEPTH.md).

Full suite: **176 tests, 175 passed, one Windows symlink-privilege skip**. Browser evidence uses real native parsing, including an intentional syntax error and a comment import that does not become a graph edge. The actual workbench runs with the project environment and reports installed grammars; no local model or heavy compute is involved. Native local evaluation on 28 synthetic cases gives TP12/FP1/FN2, compared with the prior heuristic TP12/FP2/FN2. These are authored regression fixtures, not production accuracy. Dataflow/dependency/reachability/SBOM and the other pillars remain unfinished.

## Bounded Python dataflow milestone — 18 October 2026

Explicit and assumed request sources now flow through assignments, direct imported helpers, argument/return paths and branch joins into modeled sinks. Findings display ordered source locations and uncertainty, exports include SARIF code flows, changed-source scans retain connected unchanged sinks, and exhausted analysis budgets block green gates and verification. Loaded analysis identity binds apply/publication and refuses a hot code edit until restart. [Workflow, research, limits and evidence](DATAFLOW.md).

Final suite: **192 tests, 191 passed, one Windows symlink-privilege skip**. Five base-runtime fallback/HTTP checks, compile/JS checks and schema validation of a real SARIF export also pass. The actual website generated a minimal SQLite parameterization with the configured free Groq author route. Two compatibility tests passed on both source copies; an exactly reviewed assertion probe failed before and passed after. The ready patch is retained unapplied. This authored fixture demonstrates SQL behavior, not exploitation of a live service. JS/TS flow, dependency/feed/reachability/SBOM and the remaining pillars stay open.

## Dependency intelligence milestone — 18 October 2026

Supported npm/Python lock and manifest inspection now retains version/path provenance, known npm edges, explicit uncertainty and static import candidates. A separate owner action selects exact coordinates and consents to one bounded OSV request scope. The fixed HTTPS client sends no source, registry URL or provider/SCM credentials, rejects redirects and preserves partial pages/errors. Durable audit-bound receipts distinguish unqueried, incomplete and returned advisory evidence. CycloneDX 1.6 exports retain only known relationships and explicitly incomplete pre-build composition. [Contracts, usage, bounds and limits](DEPENDENCIES.md).

Full suite: **209 tests, 208 passed, one Windows symlink-privilege skip**, 153.085 seconds. Exact npm and incomplete Python SBOM exports validate against the official release schema with external schema retrieval denied; seventeen dependency tests cover formats, stale locks, unknown versions, consent/CSRF/roles, transport, pagination, failure/audit, historical snapshots and export semantics. The actual website queried only the authored public `lodash@4.17.20` coordinate, retaining five active advisories from one request, with no package installation/source execution or model call. Simulated page-two failure is separate evidence and remains incomplete. Full dependency symbol/runtime reachability, automatic verified upgrades, expanded ecosystems and the remaining pillars remain open.

## Bounded JavaScript / TypeScript dataflow — 18 October 2026

Native JS/JSX/TS/TSX nodes now support bounded interpretation across direct helpers, relative ESM/CommonJS bindings, modeled input sources and HTML/eval/shell/VM/SQL sinks. Existing source previews, changed-source scope, SARIF paths, patch rechecks and analysis-identity guards include this evidence. Missing optional grammars remain explicit; partial native scope, worker failure and exhausted budgets prevent complete gates. This is modeled flow with visible receiver/entry-point assumptions, not whole-program reachability. [Contracts, bounds and acceptance](JS_DATAFLOW.md).

Full suite: **225 tests, 224 passed, one Windows symlink-privilege skip**, 177.664 seconds; seven base-runtime fallback/HTTP checks and actual SARIF schema validation also pass. The actual website inspected a cross-module request-to-HTML path and generated a reviewed one-line textContent setter change through the configured free Groq author. Two Node compatibility tests passed on each source copy; an exactly approved setter probe failed before and passed after in a 3.9-second verification. The ready patch persisted through reload and remains unapplied. The limited setter double does not establish real-browser behavior or full DOM return compatibility. Full semantic reachability, dependency upgrades, live Linux isolation/remote probes and benchmarks, cross-repository policies, authorized adversarial suites and the full Stage 3 audit remain open.
