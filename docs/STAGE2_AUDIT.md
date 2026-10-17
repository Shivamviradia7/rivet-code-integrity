# Stage 2 completion audit

17 October 2026 · Rivet 0.2.0. Stage 2 implementation and local/fixture acceptance are complete. External installations, paid inference and production cloud deployment remain operator activation steps. Stage 3 remains deferred.

| Roadmap requirement | Delivered behavior | Evidence and limits |
| --- | --- | --- |
| GitHub/GitLab integrations | Separate authenticated webhook ingress, pinned numeric identity, deduplication, durable jobs, immutable bounded archives, incremental PR/MR context and opt-in commit statuses | Both vendor HTTP fixtures exercise real workers/AST/gates. Generated dummy RSA key validates App JWT and scoped token permissions. No live installation/public endpoint. |
| Frontier upgrades | OpenAI Responses and Anthropic Messages, independent author/reviewer routing, source/billing consent, daily attempt caps, no paid fallback | Controlled transport/error/budget/race tests. Existing free Groq previously revalidated live. No paid calls. |
| Evaluations | Versioned 28-case synthetic suite, coverage-aware metrics, visible per-case discrepancies | Local baseline TP12/FP2/FN2; precision/recall/F1 85.7%. Regression set, not production model accuracy. |
| Team access | Opt-in roles, private account provisioning, expiring opaque sessions, CSRF, revocation/throttling, last-owner protection | Authenticated HTTP and isolated browser acceptance. New schedule/context/publication writes are owner-only. One shared workspace, no SSO/MFA or per-repository tenancy. |
| Feedback/audit | Shared connection scope across snapshots, async actor attribution and access/config/feedback/publication/schedule events | Persistence/attribution tests and browser evidence. Application history is not tamper-evident auditing. |
| PostgreSQL/migration | Optional JSONB store, transaction lock, remote TLS requirement, dry-run/commit/verify/reverse migration | Real psycopg with disposable PGlite/socket SQL fixture, including rollback and read-only MCP transactions. Production Postgres concurrency/cloud/TLS not live-tested. Credentials/sessions excluded; filesystem not moved. |
| CI gates | Local or cloud-explicit CLI, JSON/SARIF, exit 0/1/2; incomplete coverage never green | Subprocess tests and provider status fixtures. Bounded inspection, no untrusted local test execution. |
| Draft PR/MR creation | Expiring actor-bound preview, preimages/parent/mode preservation, separate branch, current head/base/context/policy/permission checks and uncertain-attempt recovery | Both vendors tested for duplicate/ambiguous response reconciliation, stale input and permissions. Browser preview → dummy GitHub draft → persisted Open draft. No real remote writes. |
| Issue context | Selected GitHub/GitLab title/body, read opt-in, conditional GitHub Issues permission, per-source cloud consent and context-bound receipts | API fixture and browser issue fetch. No comments, arbitrary URLs or continuous synchronization. |
| MCP | Bounded reviewed resource-text import and read-only evidence stdio server | Stream and CLI subprocess tests, SQLite read-only and actual SQL transaction rejection. MCP 2025-11-25; OS/client authorization is independent of browser sessions. No external tool execution. |
| Scheduled scans | Disabled/cloud-off defaults, local intervals, manual Run once, durable receipts, busy skips and coalesced missed intervals | Actual AST scans through tests and browser. App must run; no tests/apply/commits/publication. |
| UI/docs | Integrations, evaluations, team settings, Automation tabs, diff/publication preview and operator guides | Browser acceptance, saved captures, updated README/CHECKLIST and setup docs. |

## Final evidence

Full suite with optional cryptography/psycopg and disposable SQL fixture: **130 tests, 129 passed, one Windows symlink-privilege skip**. Simulated reparse rejection passes. Following final version metadata, token-permission coverage and UTF-8 MCP byte bounds: **36 targeted workflow/integration/HTTP tests passed**. Python compile and JavaScript syntax checks passed. Tests use dummy credentials, temporary source and controlled transports; no live LLM or vendor mutation.

Browser acceptance: disabled daily schedule → Run once → completed scan / failed known-findings gate; import MCP text with cloud off; fetch fixture issue; reject publication after context change → reverify → exact destination preview → dummy draft → Open draft after reload. Snapshots remain unchanged. Captures: [automation](screenshots/stage2-automation.jpg), [preview](screenshots/stage2-draft-preview-fixture.jpg), [published diff](screenshots/stage2-published-fixture.jpg). The displayed `team/project` request is simulated, not a real GitHub artifact.

The real app was restarted and confirmed at `http://127.0.0.1:4783/`, version 0.2.0 with Automation available. Personal SQLite mode and the private Groq credential remain configured. No real connections, recurring schedules, public origin or paid routes were activated, and no credential value was inspected. [Real workspace](screenshots/stage2-workspace.jpg).

## External activation requirements

- Install an operator-owned GitHub App/GitLab project integration, configure credentials privately, grant only required permissions, route webhook-only HTTPS ingress and validate a real signed delivery/status in a test repository. Enable draft publication separately; review the real draft before merging.
- Paid upgrades require private credentials, billing/source consent and a daily limit. Complete cloud evaluations before claiming model quality.
- Shared deployment requires private owner bootstrap, trusted HTTPS, least-privilege PostgreSQL, validation against disposable actual PostgreSQL and its TLS chain, protected backups and offline dry-run/commit/verify migration.
- Authorize trusted MCP clients to access source-derived evidence. Enable desired app-local schedules explicitly. No client registration or recurring schedule was created automatically.

Remote sandboxes, reproductions, runtime performance measurement, full dataflow, dependency CVE/SBOM feeds, multi-repository/tenant controls and adversarial deployment testing remain Stage 3. Structural checks and model agreement do not prove production correctness. Setup: [integrations](INTEGRATIONS.md), [routing](MODEL_ROUTING.md), [team](TEAM.md), [workflows](WORKFLOWS.md).
