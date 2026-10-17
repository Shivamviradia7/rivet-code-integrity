# Repository automation and CI

Stage 2 implements provider connections, webhook-only ingress, durable jobs, immutable snapshots, gates, status checks, verified-patch draft publication and a CI CLI. Local acceptance is complete; no live GitHub App/GitLab installation is claimed. See [the completion audit](STAGE2_AUDIT.md) and [publication/context workflows](WORKFLOWS.md).

## Use without external services

Start Rivet normally and choose **Integrations**. The new screen explains the pipeline, supports connection drafts, and lists authenticated deliveries and their gate receipts. There is no extra listener by default, no new cloud account and no charge. Existing local repositories and the configured free model continue working.

Run the same gate offline in any checked-out project:

```powershell
python rivet_ci.py C:\Projects\my-api --fail-on high --output rivet-report.json
python rivet_ci.py C:\Projects\my-api --base main --format sarif --output rivet.sarif
```

Exit codes: **0 passed**, **1 blocking findings**, **2 incomplete or configuration failure**. The default policy blocks open high/critical findings with confidence at least 80%. Inventory omissions, Python parse failures, failed runs or incomplete requested cloud review prevent a passing result. The gate measures the bounded analysis described in README.md; it does not certify a repository as secure. Unsupported/binary/generated/secret files remain excluded.

The CLI does not execute repository tests, install dependencies or automatically trust `.rivet.json`. Supply `--policy /trusted/policy.json` explicitly to import ignores, boundaries and standards. In CI, keep this policy outside untrusted PR changes or pin it to a protected base commit. `--cloud` explicitly permits redacted source to the configured provider and reads credentials from the process environment. It does not load the workbench's encrypted key store or `.env`; inject CI secrets through your CI service. Missing credentials produce exit 2. Never use privileged `pull_request_target` jobs to execute untrusted code.

Example job step after checking out both Rivet and the target source with a supported Python runtime:

```yaml
- name: Rivet quality gate
  run: python tools/rivet/rivet_ci.py . --fail-on high --format sarif --output rivet.sarif
```

Checkout, artifact retention and any SARIF upload are controlled by your CI configuration. Rivet does not upload the report automatically.

## Prepare a repository connection

1. Open **Integrations → New connection**. Enter `owner/project`, the numeric provider repository/project ID and the provider. GitLab.com is supported; self-hosted domains are not accepted.
2. Choose built-in policies or policies from a trusted local repository. Only ignores, boundaries and review standards are copied. Remote policy files, test commands and test trust are never imported.
3. Reference server environment variable names for the repository API token and webhook secret. Names must begin `RIVET_SCM_`. These fields accept names, not credential values. Save a draft before provisioning credentials if desired.
4. Keep cloud review, status publication, draft remediation publication and issue reads off until desired. Cloud review also requires provider consent. Fork review is separately opt-in; draft publication supports in-repository contributions only.
5. Configure credentials privately in the server environment or local ignored `.env`, then restart the server. The UI reports only whether each credential is configured. Do not paste values into chat, terminal command arguments or connection-name fields. `.env` is plaintext; use a private server account or environment secret manager when stronger isolation is needed. The existing Groq credential helper is separate and does not configure SCM tokens.
6. Enable the connection. The webhook secret must be at least 32 characters. The dialog displays its exact webhook path.

Default credential references:

```dotenv
RIVET_SCM_GITHUB_TOKEN=
RIVET_SCM_GITHUB_WEBHOOK_SECRET=
RIVET_SCM_GITLAB_TOKEN=
RIVET_SCM_GITLAB_WEBHOOK_SECRET=
```

Credentials are never returned to the browser or saved in connection records. A GitHub installation token supplied directly expires; refresh it outside Rivet or use the App JWT flow below. A fine-grained GitHub token can support a repository integration but is not itself a GitHub App installation.

## GitHub App

Create an operator-owned GitHub App with repository **Contents: read**, **Pull requests: read**, and **Checks: write** if publishing checks. Subscribe to **Pull request** events. Restrict installation to selected repositories. For draft remediation publication, separately approve **Contents: write** and **Pull requests: write** and enable that connection option. Explicit issue context needs **Issues: read** and its separate option. Installation tokens request only enabled permissions. Review-only operation needs no content/workflow writes.

For automatic short-lived installation tokens, set:

```dotenv
RIVET_SCM_GITHUB_APP_ID=
RIVET_SCM_GITHUB_PRIVATE_KEY_FILE=C:\private\github-app.pem
```

Enter the installation ID on the connection and leave its token environment variable unset. JWT signing uses the optional `cryptography` package (`python -m pip install cryptography` from PyPI); the default local app does not require it. Rivet signs an RS256 JWT with a short lifetime and requests an installation token restricted to that connection's repository ID and review/check permissions. The PEM stays in the operator's private file, never in browser state. Installation tokens are used only inside the worker process.

Set the App webhook secret to the same privately configured secret referenced by the connection. GitHub signatures are checked over the original body using HMAC-SHA256 and constant-time comparison. Ping events verify the listener without starting a review.

## GitLab project integration

Use a least-privilege project access token for repository/MR reads. Publishing commit status requires an appropriate write-capable API scope and role; keep publication off for a read-only token. Configure a project webhook with **Merge request events**, TLS certificate verification enabled, and the same private secret token referenced by the connection. The initial receiver validates `X-Gitlab-Token`. Newer GitLab HMAC signing-token options are not required by this implementation. A numeric project identity is pinned in addition to the display path.

## Isolated webhook ingress

Enable the second loopback listener explicitly:

```powershell
python app.py --webhook-port 4785
```

The workbench stays at port 4783. Route only the exact `/hooks/github/<connection-id>` and `/hooks/gitlab/<connection-id>` paths from a trusted TLS reverse proxy to `http://127.0.0.1:4785`. Do not expose port 4783 or proxy its API. The receiver serves no UI, repository content or settings endpoints and does not accept browser session tokens in place of webhook authentication. Never disable TLS verification on the provider. A public hostname/proxy must be provisioned by the operator; this change does not open a tunnel or publish the local machine.

Bodies are limited to 1 MB. Delivery IDs and payload hashes are retained for deduplication. Different delivery IDs for the same PR/MR head coalesce into one job. Only supported open/update review events for the pinned numeric repository identity are queued. Raw webhook payloads and authentication headers are not stored. GitHub API requests go only to api.github.com; archive redirects are restricted to codeload.github.com with authentication removed. GitLab requests go only to gitlab.com.

## Review and publication behavior

The worker re-fetches authoritative metadata, pins full head/base SHAs, enumerates changed files and downloads the head archive. It checks metadata again after the download. ZIP processing does not call `extractall`: unsafe paths, dot paths, links, binaries, non-source files and generated dependency directories are excluded; file count, compressed size, expanded size and source-byte limits are enforced. Snapshots are stored under the private data directory and appear as read-only repositories. No git hooks, dependency installation or repository tests run. Changes to a PR cannot introduce trusted commands through a snapshot.

Local inspection retains the bounded repository graph while findings/cloud review are scoped to changed files. Findings in changed files are not yet restricted to changed lines or baseline-new findings. Incomplete coverage is visible in the quality gate. A missing changed source file cannot yield a passing gate. Patches can be proposed, inspected, structurally verified and exported for remote snapshots. An owner may preview/publish a verified patch on a separate draft branch when enabled; see [workflow and recovery behavior](WORKFLOWS.md). Local apply/revert and test execution remain blocked. Remote runners and stronger validation belong to Stage 3.

Automatic status publication is opt-in on the connection. GitHub gets a check run on the exact SHA; GitLab gets a named commit status. Before sending, Rivet re-fetches both the head and base and withholds stale results. GitHub uses `neutral` for incomplete review; GitLab uses `failed`. Branch protection must require the appropriate successful check if you want enforcement. Output includes bounded finding titles/locations, not source snippets. Successful publication receipts suppress duplicate writes in the running service. An ambiguous network failure may have reached the provider: inspect the provider before explicitly retrying publication. This is not a distributed exactly-once transaction.

Queued work survives restart. An interrupted active job is marked interrupted and requires an explicit retry, which makes a fresh snapshot and preserves prior run receipts. A single worker serializes remote reviews; the existing free-provider request pacing also applies. Snapshots and receipts remain in local storage; retention controls are a later operational enhancement.

## Verification

`python -m unittest tests.test_integrations -v` exercises both vendors through disposable real loopback HTTP fixtures, authenticated ingress, deduplication, immutable snapshots, gate results, status payloads, stale-head/base rejection, archive boundaries, fork restrictions, restart recovery, secret-safe API errors and CLI exit codes. Fixtures use dummy credentials and make no live vendor calls. Real app registration, TLS ingress and token permissions still require an operator-owned installation and a live delivery before they can be called validated.
