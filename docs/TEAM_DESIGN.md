# Team foundation implementation contract

Stage 2 team mode is opt-in. Personal mode remains a loopback-only single-user workbench. Team mode is one shared workspace with owner, maintainer, reviewer and viewer roles; it is not multi-tenant SaaS. Registered repositories, provider configurations and feedback belong to that workspace. Repository-specific grants, SSO and remote execution remain outside this slice.

## Access and sessions

Server-side route authorization is mandatory, independent of hidden UI controls. Viewers read results; reviewers may scan, propose patches and save triage feedback; maintainers additionally verify/apply/revert; owners administer users, repository registration/policies, integrations and provider credentials/billing. Repository tests still need owner-established trust and per-verification selection. Async events preserve the initiating actor. Background integration work is attributed to the service.

Accounts are provisioned by an operator through a hidden terminal helper; the first owner cannot be created remotely. Passwords are never returned, logged or stored reversibly. Use stdlib PBKDF2-HMAC-SHA256 with 600,000 iterations, random per-user salts, bounded inputs and constant-time comparison. There are no default credentials. Login failure responses do not enumerate accounts. Persisted account/IP-attempt throttles bound guesses. Password/role/disabled-state changes invalidate sessions. The last active owner cannot be removed or demoted.

Opaque random session tokens live only in HttpOnly SameSite=Strict cookies; only their hashes are stored. Sessions have absolute and idle expiration and per-session CSRF protection. Logout revokes the server record. Public team deployment requires an explicitly configured HTTPS origin, secure cookies and a trusted TLS reverse proxy to the loopback service; forwarded headers do not override identity/origin policy. The public origin requires team authentication. Local team testing can use loopback HTTP cookies without the Secure flag. No public host/tunnel is provisioned by this implementation.

## Storage

SQLite remains the default. PostgreSQL is an optional configured backend via psycopg 3. Both expose the same JSON-record contract, transaction semantics, audit attribution and logical export/import. Writes spanning multiple records use a reusable atomic context; PostgreSQL uses a workspace advisory transaction lock. One app service owns workspace-local checkouts and jobs. Remote database support does not turn local source paths, DPAPI credentials or test copies into a distributed service.

Migration is an explicit offline operation to an empty target. It is transactional and verifies record counts/digests. Session records and provider-key ciphertext are excluded: sessions must be re-established, and DPAPI credentials must be configured privately on the destination host. Auth password hashes are retained as sensitive application data. Migration output never prints DSNs, credentials, hashes or source. A dry run/verification mode is provided before committing target changes; source is preserved. Production PostgreSQL requires TLS hostname verification and a least-privilege database role. No cloud account or database is created automatically.

## Shared feedback and audit

Feedback is attributed to its author and shared within the workspace. Remote reviews use the pinned connection identity as feedback scope, so new immutable PR/MR snapshots retain dismissal context. Existing local feedback remains backward-compatible. Audit entries record actor, action, timestamp and bounded identifiers/outcomes without request bodies, passwords, session tokens or provider credentials. This is an application audit trail, not a tamper-proof ledger against database administrators.

## Sources checked 17 October 2026

- [OWASP password storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html): adaptive one-way password storage and PBKDF2-HMAC-SHA256 guidance. Argon2id is preferred when an appropriate dependency/runtime is available; the local default uses the documented stdlib-compatible PBKDF2 option.
- [OWASP session management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html): cookie protection, server-side idle/absolute expiry and CSRF defense in depth.
- [Psycopg transactions](https://www.psycopg.org/psycopg3/docs/basic/transactions.html), [PostgreSQL advisory locks](https://www.postgresql.org/docs/current/explicit-locking.html#ADVISORY-LOCKS) and [TLS verification](https://www.postgresql.org/docs/current/libpq-ssl.html): transaction boundaries and verified connections for the optional shared backend.

Acceptance requires real HTTP role/session tests, shared feedback across scans, actor-attributed background work, migration rollback/digest checks, and PostgreSQL integration evidence separate from any cloud provisioning claim.
