# Remediation and automation workflows

Rivet 0.2 adds explicit draft PR/MR publication, selected issue/MCP context, read-only MCP evidence access and app-local scan schedules. Local operation remains free, with SQLite and the existing provider configuration. These workflows do not require a paid provider, public server or cloud database.

## Publish a verified remediation draft

1. Prepare a connection using [repository automation setup](INTEGRATIONS.md). Enable **Allow owner-reviewed draft remediation requests** only when its credentials have the required write permissions. GitHub Apps need **Contents: write** and **Pull requests: write**; GitLab needs a project token with a role/API scope permitting branch commits and merge request creation. Status checks are a separate opt-in. No workflow-write permission is requested.
2. Receive a PR/MR review and open its pinned findings. Generate a patch, inspect every file in Patch Studio, then **Verify**. Remote snapshots never run repository tests locally. A structural receipt describes static checks, not runtime correctness; cloud-only findings that require trusted tests cannot be published through this local-only verification path.
3. Choose **Draft PR/MR** as a workspace owner (or personal-mode operator). Review the repository, source commit, new branch, target branch, file hashes, verification level and description. The preview expires after 15 minutes and belongs to its initiating actor.
4. Choose **Create draft PR/MR**. Rivet creates `rivet/<patch-id>` with the reviewed changes and opens a draft against the original contribution's source branch. For example, a fix for `feature/login → main` proposes `rivet/patch_… → feature/login`, so merging the remediation updates the original PR. **Open draft** opens the provider's review page.

Publication requires a ready patch, passing verification, complete bounded source coverage, unchanged source/policy/context/reviewer settings, and the same open non-fork head/base. Rivet checks remote preimages, preserves executable file modes, parents the new commit on the reviewed head, and rechecks metadata/permissions before opening the draft. Fork publication is unsupported. Only existing regular source files are changed. Original branches and local snapshots are not updated; no merge, force push or branch deletion occurs.

Creating a branch or draft can trigger the repository's existing CI. Review repository automation before enabling publication. This action transmits the proposed source changes and draft description to the configured repository provider. Source and model judgment still require human review.

Publication receipts persist intermediate tree/commit IDs. A timeout/restart is recorded as **uncertain**: a remediation branch or draft may already exist. Inspect the provider, request a fresh preview, then explicitly retry. Rivet checks the existing branch's parent/content/tree or diff and reconciles an existing request before creating another. Unexpected changes are rejected without overwriting the branch. This is recovery logic, not an exactly-once distributed transaction. If the original contribution changed, rescan/regenerate; operator cleanup of abandoned branches remains manual.

## Add review context

Open **Automation → Review context**, select a repository and choose **Add context**. Workspace owners can maintain up to 12 sources per repository, each with at most 5,000 text characters. Everyone with workspace read access can inspect retained text. Remote snapshots share context through their pinned connection, just as they share feedback.

- **Workspace note:** a bounded API contract or design requirement.
- **GitHub / GitLab issue:** enable **Allow explicit issue context reads** on an enabled connection, select its repository and issue number, and check **Fetch the selected issue now**. GitHub Apps need **Issues: read**, requested on installation tokens only for this opt-in. GitLab uses its configured project API read access. Rivet fetches only that title/body, without comments, linked pages, attachments or arbitrary hosts. Remote snapshots must use their own connection. An issue is a saved snapshot, not a continuous subscription; fetch again to update it.
- **MCP resource result:** paste a bounded JSON `resources/read` result, check **Parse text as an MCP resources/read result**, and inspect the extracted text. Text contents are imported; URLs, embedded tool calls, blobs and remote tools are not executed.

Cloud inclusion is **off by default for each source**. Select **Include this source in cloud reasoning** only after reviewing it; the provider's separate source-sharing consent also applies. Included context is explicitly untrusted data in review, patch-author and reviewer prompts. At most 2,000 context text characters are included per request, at most 700 per source; truncation is recorded. Redaction is best effort, not a guarantee of anonymization. Keep credentials out of source context. Disabling cloud inclusion leaves it available as a local reference.

Any saved context revision invalidates patch verification. Reverify before applying or publishing. Prompt instructions constrain model behavior but do not prove immunity to prompt injection; external text never grants tools, test trust or publication authority.

## Read evidence from an MCP client

Configure a trusted client to launch the existing Python runtime with the script and private data directory as separate arguments:

```json
{
  "mcpServers": {
    "rivet": {
      "command": "python",
      "args": ["C:/path/to/Rivet/rivet_mcp.py", "--data-dir", "C:/path/to/Rivet/.data"]
    }
  }
}
```

Replace the example paths with your installation paths. The bridge supports **MCP 2025-11-25 over newline-delimited stdio**, not every future protocol revision. It exposes `rivet_repositories`, `rivet_run`, `rivet_patch` and `rivet://runs/<id>` / `rivet://patches/<id>` resources. Initialize first; resource lists paginate in batches of 50. Requests are bounded to 64 KB and evidence payloads to 128 KB. Diagnostics go to stderr, protocol responses to stdout.

This grants the client workspace evidence access under the server's OS account; it does **not** authenticate through browser team roles or isolate tenants. Configure it only in a client authorized to see this workspace's source-derived findings and diffs. It opens an existing database in read-only mode, avoids Engine startup/recovery mutations, and exposes no credential records, model calls, arbitrary filesystem resources, test execution, patch writes or publication tools. PostgreSQL uses the same private server configuration and a read-only transaction. Optional driver installation is described in [team setup](TEAM.md). Pattern-based redaction is best effort; evidence still contains code.

## Schedule scans

In **Automation → Scan schedules**, create a named schedule for a registered local checkout. Choose full scope or changes against a git ref, cadence, and optional cloud review. Recurrence and cloud review both default **off**. Save, inspect it, then enable recurrence when desired. **Run once** works while recurrence is off and does not enable it.

Schedules run only while the Rivet server process runs. Cadences range from 15 minutes to one week, with up to ten schedules. The first automatic run is due after the selected interval. Missed intervals coalesce into one run rather than backfilling; busy repositories are skipped until the next interval. Configuration and receipts survive restart. Disable a schedule through its edit dialog to stop future runs; an already running scan finishes.

Every receipt links to the actual scan, coverage and quality gate. A completed scan may have a failed gate because it found blocking issues. Cloud scans consume the configured provider's quota and, if explicitly enabled, paid request budget. Schedules never run tests, apply/revert patches, create commits or publish requests/statuses. Remote snapshots are event-driven through integrations and cannot be scheduled. These are app-local intervals, not operating-system jobs or Codex reminders.

## Verified contracts and limits

Implementation follows [GitHub trees](https://docs.github.com/en/rest/git/trees), [commits](https://docs.github.com/en/rest/git/commits), [refs](https://docs.github.com/en/rest/git/refs), [draft pull requests](https://docs.github.com/en/rest/pulls/pulls), [issue permissions](https://docs.github.com/en/rest/issues/issues), [GitLab batch commits](https://docs.gitlab.com/api/commits/), [merge requests](https://docs.gitlab.com/api/merge_requests/), and [MCP 2025-11-25 stdio](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports). These links document protocol contracts; they do not establish a live installation. See [validation evidence](VALIDATION.md) and the [Stage 2 audit](STAGE2_AUDIT.md) for tested behavior and external activation requirements.
