# Rivet

A local, full-stack code integrity workbench: scan a checkout, investigate security and debt, create a minimal patch, inspect the diff, verify it, apply it, and revert it when needed.

**Stage 1 is implemented.** Python 3.11+ is the only required runtime. There are no mandatory packages, paid services, local LLMs, containers or build steps. Node.js is optional for JavaScript syntax checks. The browser client is buildless; the API and SQLite database run on your computer.

## Start

```powershell
git clone https://github.com/Shivamviradia7/rivet-code-integrity.git
cd rivet-code-integrity
python app.py
```

The repository is private; cloning requires an authorized GitHub account. If you already have the project folder, run `python app.py` there. Open **[http://127.0.0.1:4783](http://127.0.0.1:4783)**. On Windows you can also run `start.ps1` or double-click `start.bat`. Use `python app.py --port 4784` if the default port is occupied. Stop with Ctrl+C.

The first launch scans the bundled `atlas-api` sample repository. These are intentionally flawed fixtures, with simulated HTTP requests and six contract tests, not live infrastructure. Try the TLS finding → **Generate patch** → **Verification** → optionally check **Run trusted repository tests** → **Run verification** → **Apply patch** → **Revert patch**. Local inspection and supported local fixes work without a key.

For your own project choose **Open repository**, enter its absolute local path and run an analysis. Scanning does not modify source. Use full scan or changes against a git base such as `HEAD` or `main`. A change-scoped scan includes untracked source and keeps full inspected graph context.

## Enable free cloud AI

Recommended: **Groq / `openai/gpt-oss-120b`**. The current free plan supports strict JSON Schema and compact code reasoning. This is an architectural fit, not a claim of benchmark superiority. See [the complete dated research](docs/RESEARCH.md) for CodeAnt, Greptile, Fabraix, competitors and current API comparisons.

1. Sign in at **[console.groq.com/keys](https://console.groq.com/keys)**.
2. Stay on **Free**; choose **Create API Key**, name it `rivet-local`, and copy it.
3. In Rivet → **Settings → AI provider**, select Groq, paste the key, leave the default model, and enable the explicit source-sharing checkbox.
4. Click **Save & test connection**. It makes a real structured completion request. Success shows the model and latency.
5. Run analysis with **Include cloud review** checked. Use **Generate AI patch** for issues without a deterministic local fix.

Do not paste the key into chat or commit it. Windows UI-saved keys are protected with DPAPI for the current user. On other platforms UI keys are held in process memory; use an environment variable for persistence. API responses never include the saved key. The browser does not store credentials in localStorage.

For entry that also avoids browser fields and plaintext `.env` storage, open a **separate interactive PowerShell window** yourself and run:

On Windows, the simpler option is to double-click **setup-api-key.bat** in this folder. It keeps the terminal open and explains the hidden prompts. If using PowerShell directly:

```powershell
cd rivet-code-integrity
python manage_key.py --provider groq
```

Paste the key only into its hidden prompts. The helper refuses piped input or an echoing fallback, saves only Windows-encrypted ciphertext, and makes no network requests. It does not enable source sharing. Then start Rivet, select Groq in Settings, **leave the API key field blank**, enable source sharing if desired, and save/test. Use `--data-dir` if you configured a custom storage directory. Avoid including secrets in command arguments or screenshots.

**Privacy boundary:** encryption at rest does not make a key inaccessible to software running under the same Windows account. That includes agents with sufficient local code-execution access. The app must decrypt the key to authenticate to the selected provider, which receives it over HTTPS. Keeping a key technically inaccessible to a coding agent requires a separate account/VM or a credential broker outside the agent's access. See [key privacy](docs/KEY_PRIVACY.md).

Alternatively copy `.env.example` to `.env` and set:

```dotenv
AI_PROVIDER=groq
AI_MODEL=openai/gpt-oss-120b
GROQ_API_KEY=your-key-here
AI_CLOUD_ENABLED=true
```

Restart after editing `.env`. Process environment overrides `.env`; saved UI provider settings override environment selection/model/consent. A saved UI key takes precedence over an environment key for that provider. Removing a UI key does not remove an environment key.

Optional adapters: Gemini (`gemini-3.8-flash` default, [key page](https://aistudio.google.com/api-keys)) and free-only OpenRouter (`openrouter/free` or an explicit `:free` model, [key page](https://openrouter.ai/settings/keys)). Model availability and free quotas are mutable. There is no automatic provider or paid-model fallback. The app cannot prevent billing if you independently upgrade your provider account; keep it on Free for zero-cost operation.

Groq's current published default for the selected model is 8,000 tokens/minute. Calls are serialized and spaced 60 seconds apart. The default scan budget is three calls, configurable from one to five. Each call carries about 10,000 source characters plus candidate/context metadata. Content-addressed results are cached locally for seven days. Reports show reviewed files, omitted files, actual call usage and cache hits. Larger files remain locally scanned but may be omitted from cloud review. A key enables the engine; it does not remove free-tier capacity limits.

**Live-model validation:** after initial development, the user's privately configured Groq credential passed a real connection test and a full 9-file sample cloud review. See [the acceptance record](docs/VALIDATION.md). Automated tests use dummy credentials and mocked model transports; one successful live sample review is not a model-quality benchmark or a promise of account availability.

## Stage 3 development

The next stage is in progress as **0.3.0-dev**. Differential verification now runs explicitly trusted tests on separate baseline/patched copies and blocks pre-existing baseline failures. Optional benchmarks retain paired samples, medians, directional regression budgets and noise results. Nothing executes automatically. See [verification setup](docs/VERIFICATION.md), the [small measured workload](examples/catalog-benchmark/README.md) and the [full Stage 3 plan](docs/STAGE3.md). Reviewed Python reproduction drafts now add fail-before/pass-after observations behind exact-source owner approval; see [reproduction setup](docs/REPRODUCTIONS.md). The [remote runner prototype](docs/REMOTE_RUNNER.md) adds optional Patch Studio baseline/patched jobs with separate permission, source consent, image pins and retained worker reports. Optional [native JS/JSX/TS/TSX grammars](docs/ANALYSIS_DEPTH.md) now provide real syntax/import parsing, explicit per-file coverage and parser-bound verification. [Bounded Python source-to-sink traces](docs/DATAFLOW.md) now connect direct helpers across files, expose assumptions, export SARIF code flows and bind patch verification to the analysis engine. [Native JS/TS source-to-sink traces](docs/JS_DATAFLOW.md) extend the bounded direct-helper model to ESM/CommonJS code, with explicit assumptions and incomplete-coverage gates. Live Linux isolation, remote benchmarks/probes, full semantic/dependency reachability, verified upgrades, richer cross-repository semantic contracts/context and real authorized AI-deployment acceptance remain pending.

Stage 3 also adds a **Dependencies** workspace: offline supported npm/Python lock/manifest inventory, version provenance, static import candidates, owner-selected free OSV checks and a CycloneDX 1.6 pre-build SBOM. Each lookup needs fresh consent for its listed coordinates; source and provider keys are not sent to OSV. Unknown versions, unsupported formats and partial feeds remain visible. See [setup, evidence and limits](docs/DEPENDENCIES.md) and the [public-coordinate example](examples/dependency-lab/README.md). Full symbol/runtime reachability and verified lock upgrades remain pending.

**Repository groups** add versioned security/import policies, exact-artifact provider/consumer contracts, previewed architecture baselines, retained check history and enforced scan/patch gates over saved member evidence. Changed policies or peer scans invalidate old apply/publication evidence. Grouping grants no repository access and matching artifacts do not prove semantic API compatibility. See [group workflow and operator CI](docs/CROSS_REPOSITORY.md) and the [two-repository example](examples/contract-lab/README.md).

**AI system tests** add owner-reviewed, bounded control/direct/indirect/action/multi-turn probes against operator-registered test deployments. Receipts retain deterministic signal flags and request identities, with no raw target replies or credential values. The shipped loopback simulator exercises the harness without an LLM or costs; real AI-deployment acceptance remains separate. No target is enabled by default. See [authorization, adapter protocol and evidence](docs/ADVERSARIAL.md).

## Stage 2 — integrations and team workflows

Rivet **0.2.0** includes GitHub/GitLab connection drafts, isolated optional webhook ingress, durable PR/MR reviews, immutable snapshots and commit-bound quality gates. Verified patches can become owner-reviewed draft PRs/MRs on separate branches. **Automation** adds selected issue/MCP context, a read-only MCP evidence bridge and opt-in local scan schedules. Model routing, evaluations, team access and optional PostgreSQL migration are included. The free local workflow continues without new services.

Stage 2 implementation/local acceptance is complete. External installations and production cloud deployment are separately provisioned and have not been live-validated. Integrations, paid calls and recurring scans require explicit activation. See [repository automation](docs/INTEGRATIONS.md), [publication/context/schedules](docs/WORKFLOWS.md), [the completion audit](docs/STAGE2_AUDIT.md) and [CHECKLIST.md](CHECKLIST.md).

For an offline CI gate: `python rivet_ci.py /path/to/checkout --fail-on high --output rivet-report.json`. Exit 0 passes, 1 reports blocking findings, and 2 means incomplete/error. No repository tests are executed. Add `--cloud` only to permit cloud source sharing with environment credentials. Repository policy files are not auto-trusted in CI.

## Optional team access and shared storage

Team mode adds private sign-in, server-enforced workspace roles, shared feedback and actor-attributed audit records. SQLite remains the default; PostgreSQL is optional. Provision accounts privately with `manage_team.py`, then start with `python app.py --team`. No account, public listener or database service is created automatically. See [team setup and verified migration](docs/TEAM.md).

## Model upgrades and measured evaluations

Optional OpenAI and Anthropic adapters support separate patch-author and reviewer routes. Paid requests require explicit billing consent and share a daily attempt limit; no paid fallback is automatic. Groq remains the default. Configure **Settings → Model routing** and inspect **Evaluations** for labeled, reproducible review measurements. See [model routing and evaluation setup](docs/MODEL_ROUTING.md). Local evaluation makes no API calls: `python evaluate.py --output evaluation.json`.

## What works

- **Review Inbox:** ranked security, performance, dead-code candidates and architectural findings; exact source context, confidence estimates, direct import impact, persistent dismissal reasons and reversible AI filtering.
- **Patch Studio:** exact-anchor multi-file edits, syntax-highlighted aligned diffs, unified `.patch` export, verification receipts, hash-guarded apply and revert with source backups.
- **Codebase Map:** Python AST imports/symbols, lightweight JS/TS imports, cycles, forbidden module boundaries and new-edge drift against an accepted baseline.
- **Run Ledger:** background full/change-scoped scans, progress, restart interruption recovery, git metadata, usage and coverage receipts, JSON and SARIF 2.1 exports.
- **Provider Console:** server-side keys, .env support, real connection testing, explicit source sharing, editable models, quota errors, caching and no silent fallback.

Built-in checks include Python dynamic eval/exec, interpolated SQL in execute calls, dynamic shell commands, disabled request TLS verification, unsafe YAML loading, missing HTTP timeouts, potential N+1 queries and nested iteration, unreferenced top-level private helpers and credential-like literals. JS/TS rules flag eval, raw innerHTML and synchronous I/O. These are deliberately scoped checks, not a replacement for complete SAST/dataflow analysis.

Architecture boundary configuration can be saved in Settings or imported on registration from `.rivet.json`:

```json
{
  "ignores": ["generated/*", "vendor/*"],
  "boundaries": [
    {"from": "domain/*", "to": "infra/*", "reason": "Depend on an interface"}
  ],
  "instructions": "Validate API inputs and bind database parameters."
}
```

Test commands and trust flags in this file are intentionally not imported. In **Settings → Repository**, configure an explicit argument array, for example `["{python}", "-m", "unittest", "discover", "-s", "tests"]`, and enable trust only for code you intend to execute. Select test execution again for each verification. Test commands are never generated or run through a shell.

## Verification semantics

`draft → ready / blocked → applied → reverted`

Verification reads the current source, checks preimage hashes, makes a disposable copy, parses the edited files, reruns local rules and checks whether new severe rule counts appeared. Optional existing tests run on separate baseline and patched copies with a 45-second timeout per command and a 64 KB output cap and a minimal environment without inherited provider keys or home variables. The verification receipt records the source/policy snapshot; any later source or policy change blocks apply until reverified.

**Structural** means those available static checks passed; tests were not requested. **Regression-tested** additionally means the same configured test command exited successfully on both baseline and patched copies. A failing baseline blocks runtime verification. Explicit benchmark comparisons can also gate the patch; see docs/VERIFICATION.md. Neither means production-proven. A cloud-only finding with no deterministic rule also requires a second cloud counterexample review and trusted tests before apply. Model agreement is recorded as model judgment, never as proof. JSX/TSX/TypeScript syntax uses the optional Stage 3 grammars; missing or incomplete syntax validation blocks apply. This does not perform TypeScript type checking.

Apply only writes existing inventoried files, rejects stale/ambiguous anchors and path escapes, and retains exact preimages in SQLite. File replacement is atomic per file; partial multi-file exceptions trigger guarded rollback. Revert refuses to overwrite files changed after apply. External editors can race between filesystem checks and writes; Stage 1 does not provide OS-level transactions or locking against other processes. Avoid simultaneous edits during apply/revert. It does not create commits or push changes.

## Boundaries of Stage 1

- Personal mode is a single-user loopback service. Optional team mode requires accounts and an explicitly configured HTTPS reverse proxy for remote access; see docs/TEAM.md. Host/Origin checks, session tokens, CSP and bounded request bodies protect the local browser workflow; other local users/processes are outside this trust boundary.
- At most 400 UTF-8 source/config files, 96 KB per file and 2 MB total. Git ignore rules are honored for Git checkouts; built-in exclusions and configured globs apply elsewhere. No binaries, .env files, generated dependency trees or symlinks/junctions.
- Python AST is real parsing. JS/TS uses optional native grammars in Stage 3, with explicit heuristic fallback when absent. Stage 3 adds bounded Python/JS/TS flow, consented OSV lookups and pre-build SBOM export; whole-program reachability, verified upgrades and exhaustive dead-code proof remain unavailable. Stage 3 benchmarks measure only the configured workload. Rule confidence is an estimate, not measured precision.
- Cloud source redaction is best effort. Source excerpts still leave the machine when enabled. Review [provider privacy tradeoffs](docs/RESEARCH.md); Gemini free-tier terms differ from Groq. A clean report is not a security certification.
- Disposable test copies are **not OS sandboxes**. Trusted tests can access your machine/network. Only inventoried source/config files are copied; binary fixtures and project environments are not. This is suitable for lightweight tests with available dependencies. Remote isolation belongs to Stage 3.
- AI patches may change behavior incorrectly. Review the diff and test adequacy. A local rule disappearing is not proof that an issue is fully fixed.
- Backups, cached model responses and evidence contain source. Protect `.data/` as you would the checkout. To reset, stop Rivet and move `.data/` to a backup folder, then restart. Avoid deleting it if you still need patch revert receipts.

## Keyboard shortcuts

| Shortcut | Action |
| --- | --- |
| Ctrl/Cmd K | Command menu |
| J / K or ↓ / ↑ | Next / previous finding |
| / | Search findings |
| R | Run analysis dialog |
| 1 / 2 / 3 / 4 | Inbox / patches / map / runs |
| , | Settings |
| Esc | Close dialog |

## Tests

```powershell
python -m unittest discover -s tests -v
node --check web/app.js
```

The suite uses temporary checkouts and a loopback test server. On a host sandbox that forbids networking or file replacement, run it in a normal local terminal. One real symlink test skips if Windows does not permit symlink creation. No test calls a live LLM API.

The [checklist](CHECKLIST.md) tracks completed Stage 1–2 implementation and Stage 3 progress: differential tests, reviewed reproductions, remote sandbox execution, richer dataflow/dependency intelligence and adversarial AI-agent testing. See [the acceptance record](docs/VALIDATION.md) for automated and browser verification, screenshots and remaining limits.

## Source layout

```text
app.py                 Loopback API, static serving, launch/seed
rivet/inspection.py    File boundaries, git, AST, rules and graph
rivet/providers.py     Free-provider adapters, strict schemas, redaction and keys
rivet/engine.py        Repositories, async analysis, feedback and reports
rivet/patching.py      Patches, diffs, verification and reversible writes
rivet/storage.py       SQLite / optional PostgreSQL record transactions
rivet/integrations.py  Pinned vendor APIs, snapshots and review jobs
rivet/publications.py  Verified-patch draft publication and recovery
rivet/context.py       Selected issue/MCP context and fingerprints
rivet/schedules.py     Opt-in app-local scans and receipts
rivet/auth.py          Optional team sessions and workspace roles
rivet_mcp.py           Read-only MCP stdio evidence bridge
web/                   Buildless browser UI
examples/atlas-api/    Dependency-free flawed sample and contract tests
tests/                 Unit, protocol and integration coverage
docs/RESEARCH.md        Dated product/API research with primary sources
```
