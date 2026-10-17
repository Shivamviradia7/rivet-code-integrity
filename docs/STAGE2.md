# Stage 2 implementation plan

Status: **implementation and local/fixture acceptance complete, Rivet 0.2.0**. See [the completion audit](STAGE2_AUDIT.md) for all requirements, evidence and operator-controlled activation. Delivery order below records the implemented design.

The complete Stage 2 scope remains: GitHub/GitLab integrations, frontier author/reviewer routing and evaluations, team authentication/RBAC and shared feedback, audit events and optional remote storage, CI gates, reviewable PR creation, issue/MCP context, and opt-in scheduled scans. No paid account or public deployment is required for the local product.

## Delivery order and evidence

1. Repository automation: separate webhook-only listener; authenticated, deduplicated deliveries; durable jobs; immutable PR/MR source snapshots; changed-file review using the existing engine; head-bound quality gates and status publication; integrations UI; offline CI CLI. Verify both providers against controlled HTTP fixtures and test hostile archives, replays, stale heads, restart recovery and no untrusted code execution.
2. Model upgrades: optional paid adapters behind explicit spending consent, independent author/reviewer configuration, evaluation fixtures and a reproducible measured report. Preserve the free default. Verify transport contracts separately from real provider credentials.
3. Team foundation: optional authenticated deployment with roles, sessions, shared feedback, actor-attributed audit events and PostgreSQL migration. Keep localhost personal mode available. Verify access boundaries and migration round trips; document external database provisioning separately.
4. Workflow completion: explicit publish of verified patches as draft PRs/MRs, bounded issue/MCP context, opt-in scheduled scans and final UI/browser acceptance. Verify publication using controlled remotes; never imply an uninstalled external app was installed.

## Repository automation design

The existing workbench remains on loopback. A second loopback listener accepts only `/hooks/github/{connection}` and `/hooks/gitlab/{connection}`; an operator may route those paths through a TLS reverse proxy when provisioning an app. The UI and mutation API are not routed through that listener. Default startup opens no new listener unless explicitly enabled.

Each connection pins a provider and repository identity and references server environment credentials. Webhook payloads never supply API hosts, credentials, filesystem paths, test commands or review policies. GitHub requests use HMAC-SHA256. GitLab requests use the configured secret token over TLS. Delivery IDs and content digests prevent duplicate jobs. The worker re-fetches authoritative PR/MR metadata, pins full commit SHAs and downloads bounded source archives from fixed vendor endpoints. It never checks out git hooks, installs dependencies, runs repository code or imports remote trust flags. Remote snapshots are read-only in the workbench; remediation publication is a separate owner-reviewed action on a new branch; see [workflows](WORKFLOWS.md).

Gate results distinguish blocking findings from incomplete analysis. A quota error, truncated inventory or parse failure cannot become a green status. Before publishing a status, re-fetch the PR/MR head and refuse stale results. Publication is opt-in. API errors and receipts retain fixed operational messages, never raw upstream bodies or authentication headers.

## Verified vendor contracts — 17 October 2026

- [GitHub webhook validation](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries): verify the raw body using `X-Hub-Signature-256` with a constant-time comparison.
- [GitHub App JWT](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-json-web-token-jwt-for-a-github-app) and [installation tokens](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app): RS256 JWT, short lifetime; restrict installation tokens to one repository and required permissions.
- [GitHub pull requests](https://docs.github.com/en/rest/pulls/pulls), [archives](https://docs.github.com/en/rest/repos/contents#download-a-repository-archive-zip) and [check runs](https://docs.github.com/en/rest/checks/runs): fetch PR metadata/files, download the pinned commit, publish a check attached to that commit. Contents read, pull requests read, checks write; contents/PR write only for optional remediation publication.
- [GitLab webhooks](https://docs.gitlab.com/user/project/integrations/webhooks/): validate `X-Gitlab-Token`, restrict ingress to TLS and configure only merge request events. Newer GitLab signing-token options are not assumed available on every installation.
- [GitLab merge requests](https://docs.gitlab.com/api/merge_requests/), [archives](https://docs.gitlab.com/api/repositories/#get-file-archive), and [commit statuses](https://docs.gitlab.com/api/commits/#set-commit-pipeline-status): pin diff refs, fetch source without execution, publish status against the exact head. GitLab.com is the initial supported host; arbitrary/self-hosted hosts require a separate allowlist design.

These are implementation contracts, not evidence of live installation. External activation requires an operator-owned app/project, permissions, credentials and an HTTPS webhook address. The local free workflow continues without those resources.
