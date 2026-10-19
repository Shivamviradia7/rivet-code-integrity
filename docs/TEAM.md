# Team access and shared storage

Team mode is optional; normal `python app.py` retains the personal localhost experience. This implementation serves one shared workspace on one app host. All members with read access can inspect its registered repositories, source excerpts, patches and receipts. It does not provide per-repository tenant isolation, SSO or a remote test sandbox.

Stage 3 [repository groups](CROSS_REPOSITORY.md) add owner-versioned security/import/contract policies and architecture history over saved member evidence. They inherit this workspace access model: group membership grants no repository permissions and provides no confidentiality boundary. Only owners may revise policies, run retained group checks or accept previewed baselines through HTTP; viewers may inspect receipts. Use separate app/data/credential boundaries for repositories whose members must not share source access. Existing HTTPS origin, SCM allowlists, source consent and execution permissions remain independent.

## Provision accounts privately

Use a separate interactive server terminal yourself. Passwords are entered twice with hidden input, never as command arguments, in chat, in logs, or as reversible database values.

```powershell
python manage_team.py bootstrap your-username --name "Your name"
python manage_team.py member reviewer-name --name "Reviewer name" --role reviewer
python manage_team.py reset-password reviewer-name
python app.py --team
```

The helper refuses piped/echoing input. Passwords must contain 12–256 characters; use a unique long passphrase. The first account must be an owner. New accounts have no default password, and accounts cannot be created through an anonymous web endpoint. `reset-password` revokes existing sessions and preserves a disabled account's disabled state. Bootstrap refuses to overwrite existing accounts. Stop the server during operator-level provisioning/migration when possible.

The app now displays a sign-in screen when team mode is on. Sessions use random opaque cookies with HttpOnly and SameSite=Strict flags, an eight-hour absolute lifetime and a 30-minute idle limit, enforced on the server. Only token hashes are stored. Per-session CSRF tokens protect mutations. Password, role and disabled-state changes revoke sessions; logout removes the server record. Login throttling persists across restart. There is no password recovery by email; the server operator uses the hidden reset helper.

In **Settings → Team & access**, owners can view the member roster, change roles or disable accounts, and inspect recent audit events. At least one active owner must remain. Provisioning new credentials remains a private terminal operation. Each member can view their own role and sign out. UI restrictions improve clarity; the API independently enforces every route.

| Workspace role | Allowed actions |
| --- | --- |
| Viewer | Read source, findings, diffs, reports, run history and evaluation receipts. |
| Reviewer | Viewer actions plus scans, patch proposals, evaluation requests and shared dismissal/restore feedback. Configured cloud calls may consume quota or an owner-authorized paid request budget. |
| Maintainer | Reviewer actions plus verification, explicitly trusted tests, local apply/revert and retrying remote reviews. |
| Owner | All actions plus account access, repository registration/policies/baselines, credentials, billing consent, model routing, integration configuration and remote publication. |

Registered tests still require owner-established repository trust and per-verification selection. Team authentication does not contain test code: trusted tests can access the app host. Use only trusted repositories until isolated runners are available. Provider credentials remain server-side, and the existing hidden key helper uses the configured backend. The Windows same-account isolation limit in KEY_PRIVACY.md still applies.

## Shared feedback and audit

Feedback is shared in the workspace, with its author and reason retained. Local feedback stays scoped to a registered checkout. Remote PR/MR snapshots use the pinned integration connection as scope, so a new snapshot of the same repository can reuse feedback without merging unrelated repositories. Restoring a finding updates future reviews too.

Audit events record timestamps, actor identity/role, action and bounded identifiers/outcomes. Scans and evaluations retain the initiating actor across worker threads; integration workers use the service actor. Login failures omit credentials and store a bounded account hash. Credential changes record only provider/model/consent and whether a credential changed, never the credential. This is an application audit log; database administrators can modify it. It is not an immutable compliance ledger.

## HTTPS deployment

The app still binds to `127.0.0.1`. For a team deployment, terminate TLS at a trusted reverse proxy and set an exact canonical HTTPS origin:

```powershell
python app.py --team --public-origin https://rivet.example.com
```

Or configure `RIVET_TEAM_MODE=true` and `RIVET_PUBLIC_ORIGIN` privately in the server environment. A public origin is refused without team authentication. Cookies use the `__Host-` prefix with Secure and the app sends HSTS; unprefixed session cookies are rejected in this mode. Host and Origin must match the configured origin (or loopback for local operation); arbitrary forwarded headers never grant access. Enforce TLS at the proxy, proxy only the intended service paths, and keep direct app-host ports private. Use the separate webhook-only listener documented in INTEGRATIONS.md for vendor callbacks. This implementation does not publish a hostname, open a tunnel or install a proxy.

Local team testing on HTTP loopback uses HttpOnly/SameSite cookies without Secure. Do not deploy a remote plain-HTTP variant. Review deployment capacity, backups, TLS, account lifecycle and trusted-test risks before exposing it to a real team.

## Optional PostgreSQL backend

SQLite remains the zero-dependency default. Install the optional driver only on an app server that needs shared storage:

```powershell
python -m pip install -r requirements-stage2.txt
```

Set `RIVET_DATABASE_URL` privately in the server environment to your PostgreSQL connection string. Remote hosts require `sslmode=verify-full` and a trusted root certificate; do not use disabled verification. Use a least-privilege database role with the ability to create/use the `rivet_records` table in its database. The app never returns the DSN to the browser or prints it. No database account, cloud service or paid plan is provisioned automatically. SQLite stays active when the variable is absent; an invalid configured database fails startup rather than silently falling back.

The PostgreSQL backend stores the same JSON records, password hashes, feedback, receipts and audit events as SQLite. Multi-record updates use transactions; the backend takes a workspace advisory transaction lock for atomic read-modify-write operations. One app service owns this workspace and its local checkouts/job worker. Do not point multiple app servers with different filesystems at the same database. Database sharing does not move local source, grant access to remote test runners or make Windows DPAPI portable.

## Offline verified migration

Stop source and target app services and make a protected backup first. Run a rollback-only dry run into an empty target, then commit and verify. Credentials enter through environment variables, not command arguments.

```powershell
python migrate_storage.py --source-dir C:\private\old-data --target-dir C:\private\new-data --target-db-env RIVET_DATABASE_URL
python migrate_storage.py --source-dir C:\private\old-data --target-dir C:\private\new-data --target-db-env RIVET_DATABASE_URL --commit
python migrate_storage.py --source-dir C:\private\old-data --target-dir C:\private\new-data --target-db-env RIVET_DATABASE_URL --verify-only
```

For PostgreSQL → SQLite, use `--source-db-env` and omit `--target-db-env`. For SQLite → SQLite, omit both. Use distinct stores; targets must be empty for migration. Default dry run initializes an empty target schema but rolls back all record writes. Commit verifies record counts/digests in a transaction before retaining data. Verification-only compares an existing target without copying records. Source records remain intact. CLI output contains a count/outcome receipt, not source, passwords, DSNs or individual credential hashes.

Active sessions, login throttle records, DPAPI provider-key ciphertext and prior migration receipts are excluded. Users sign in again; configure provider credentials privately on the destination host with the existing key helper. Password hashes and audit history are retained as sensitive application data. Checkout and remote-snapshot paths remain absolute references to the app host. If moving hosts, securely move/re-register repositories and preserve needed patch backups; this migration does not copy the filesystem. Operate on the same filesystem layout for a database-only move.

## Validation and limits

Tests exercise real authenticated HTTP boundaries, viewer/reviewer/maintainer/owner permissions, CSRF, logout, idle/absolute expiry, revocation, throttling, last-owner protection, actor propagation and stable shared feedback. SQLite migration tests include dry run, commit, reverse copy, mismatch and rollback injection. Optional PostgreSQL tests use the real psycopg driver, JSONB and SQL transactions. During development they ran against a disposable PostgreSQL-compatible [PGlite socket fixture](https://pglite.dev/docs/pglite-socket), not a provisioned cloud PostgreSQL service. PGlite has a single-connection multiplexer and no TLS; this validates the adapter/SQL path, not production Postgres concurrency or live TLS certificates. Run `tests.test_postgres` against an empty disposable PostgreSQL instance in your deployment environment before production migration.

Security design references and assumptions are recorded in TEAM_DESIGN.md. SSO/MFA, per-repository grants, multi-tenant isolation, distributed workers and tamper-evident auditing remain future scope.
