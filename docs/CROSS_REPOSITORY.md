# Cross-repository policies

Bounded group-policy milestone accepted: 19 October 2026. Full Stage 3 remains in progress.

The [OpenAPI 3.1.2 specification](https://spec.openapis.org/oas/v3.1.2.html) describes HTTP operations, schemas and references. A matching operation name or file hash cannot prove runtime compatibility, and external references must not trigger implicit network access. The [AsyncAPI document structure](https://www.asyncapi.com/docs/concepts/asyncapi-document/structure) similarly separates channels and message formats. Rivet's first contract mode therefore compares explicitly declared, inventoried provider/consumer artifact bytes, without resolving references, calling services or interpreting schema semantics. It is a deliberate exact-artifact policy; semantic API compatibility remains separate work.

[SLSA provenance](https://slsa.dev/spec/v1.1/provenance) distinguishes artifacts, inputs and the builder that produced them. Rivet will retain source/graph hashes, run IDs, policy revision, actor, baseline and implementation identity for local policy checks. These records are application audit evidence, not signed attestations, SLSA compliance or tamper resistance against a database administrator.

Owners create bounded groups of already registered repositories. Immutable policy revisions retain parent/reason/actor and reject stale edits. Policies set a central security threshold and explicit blocked rules, per-member import boundaries, optional new-edge enforcement against an accepted versioned baseline, artifact contracts and evidence freshness. Group membership grants no source or account access and sends no source to a model/provider. Team mode remains one shared workspace; it does not provide per-repository confidentiality.

Checks use complete saved local analysis evidence from each member, including all inventoried files even when the visible review is change-scoped. Central security checks use raw deterministic candidates, so ordinary finding dismissals cannot silently waive owner policy. Missing/expired/partial evidence and missing contract files are incomplete. Matching bytes establish only the declared artifact policy. A check is about saved snapshots, not current unscanned disk or a deployed service.

Enforcement is opt-in. Enforced policies participate in scan/CI gates and patched-source verification; live revision, baseline, member scan and connection-policy changes invalidate apply/publication evidence. Remote PR/MR snapshots inherit membership through the connection's current policy repository, without modifying peer snapshots. Source/connection host allowlists and execution permissions remain independent.

Acceptance covers positive and negative membership/path/budget cases, immutable revisions, atomic audit rollback, freshness, missing/changed artifacts, changed peers, import drift/baseline history, feedback bypass resistance, patch and publication guards, owner/CSRF controls and actual browser create/check/reload/history workflows. Full Stage 3 still requires richer semantic contracts, the other pillars and a completion audit.

## Workflow and policy semantics

Open **Repository groups → New group**, select existing policy repositories and set a revision reason. Observe mode retains checks without enforcing them. Enable enforcement only after reviewing membership, freshness, contracts and the strict security threshold: all required checks must pass, including peers. Ordinary finding feedback cannot waive these raw deterministic candidates. Resolve peer failures, revise policy explicitly, or export a proposal for manual handling if the group remains blocked.

Contracts use member IDs shown in the editor:

```json
[{"name":"Catalog schema","provider":{"repoId":"repo_provider","path":"schema.json"},"consumers":[{"repoId":"repo_consumer","path":"schema.json"}]}]
```

Only existing inventoried UTF-8 source/config paths are eligible. Provider and consumer must be distinct endpoints in this group. The comparison uses source-byte SHA-256, including formatting and line endings. No schema validation, external reference resolution, generated client inference or network consumer discovery is implied. Missing files remain incomplete. The example in [contract-lab](../examples/contract-lab/README.md) has two matching schema files and one resolved import edge.

**Run group check** retains each result and its policy/input identity. A changed revision, accepted baseline, member scan or implementation makes old checks historical; evidence also expires. **Accept architecture** shows the exact member input hashes and resolved edges first. Acceptance binds that preview and rejects a changed scan or revision; prior baselines remain immutable. New-edge policies require a baseline with the current membership. Accepting edges does not waive security or contract failures.

Bounds: 30 workspace groups, 20 members per group, 30 boundaries, 20 contracts with up to 20 consumers each, 40 exact blocked rule IDs, 16-KB policy JSON and 1–168-hour freshness. Saved policy evidence retains at most 2,000 candidates and 4,000 import edges; truncation is incomplete. Each check permits 100,000 edge comparisons and a cooperative three-second interpretation budget; exhaustion remains incomplete. Per-check detail retains at most 20 violating locations. Existing source inventory/grammar budgets still apply. These are application bounds, not OS isolation.

## Operator CI and enterprise deployment

The app's integration and schedule gates include enforced group results from the saved scan. Patch verification evaluates the complete proposed inventory against peer saved evidence. Group identity is bound into apply/draft-publication guards. Publishing an SCM status requires the retained group inputs to remain current. Remote snapshots use their connection's current policy repository as the member being proposed; peer snapshots are not replaced. Neither group operations nor CI activate an SCM connection, model route or execution command.

For an operator-owned SQLite installation, the separate CI command reads saved scan evidence, writes a check/audit receipt and exits 0/1/2 for passed/failed/incomplete:

```powershell
python rivet_groups_ci.py group_ID --data-dir C:\private\rivet-data --output group-receipt.json
```

This command requires direct database filesystem access, is not a remote user authentication mechanism, and never loads `.env`, provider keys, source modules or network endpoints. Its output is about saved scans within their age budget; run member analyses first. The ordinary ephemeral `rivet_ci.py` cannot inherit a separate workspace's groups automatically. Use this explicit workspace gate or the app's integration workflow. The operator CLI currently targets SQLite; the app's shared PostgreSQL backend uses the same group records/transactions.

Use [team deployment](TEAM.md) for a single app service behind the configured HTTPS origin, authenticated workspace accounts and least-privilege shared database access. Viewers may inspect workspace group evidence; only owners may change policies, run retained group checks or accept baselines through HTTP. CSRF and same-origin checks apply. All repositories remain visible to authorized workspace members; use separate app/data/credential boundaries for repositories that must be confidential from each other. Group membership is not a repository ACL or permission grant. Existing SCM public-host allowlists, source-sharing consent, remote execution trust and DPAPI host boundaries remain independent.

Back up group/revision/baseline/check/evidence and audit records with the protected database. Migration preserves these records and absolute repository references; re-register/re-scan when moving checkouts or hosts. Audit/provenance records can be altered by a database administrator; no signed attestation, SSO/SCIM, multi-tenant isolation or compliance certification is provided. Semantic OpenAPI/AsyncAPI compatibility and deployment reachability remain separate extensions, alongside the other Stage 3 requirements.

## Acceptance evidence

Full suite with installed native grammars, optional integration dependencies and disposable loopback SQL: **245 tests, 244 passed, one Windows symlink-privilege skip**, 249.361 seconds. Eighteen new group tests cover complete/failing/partial/expired inputs, model changes, immutable/stale revisions, malformed paths/membership, raw candidates outside changed review scope, feedback bypass resistance, exact artifacts, boundaries/drift, baseline-preview races/history, atomic audit failures, policy changes during verification, stale peer/apply guards, remote snapshot mapping, CI, actual HTTP/CSRF and interpretation budgets. A new simulated publication test refuses old remote patch/status publication after a group policy is added, without vendor writes. A real-driver JSONB test exercises group evidence/revisions and audit rollback against the disposable SQL fixture. Four base-interpreter checks pass with no optional grammars. Compile and JavaScript syntax checks pass.

Actual workbench: registered and locally scanned the authored provider (three files, one resolved edge) and consumer (two files, no import edges), with cloud review explicitly off. Saved an enforced exact-artifact/new-edge policy. Missing baseline produced incomplete; reviewed the exact snapshot/edge preview and accepted a versioned baseline; the next check passed. Revision two deliberately forbade main.py → domain/* and failed with the actual retained main.py → domain/catalog.py edge. Revision three ended that deliberate fixture-only failure exercise, preserving its failed receipt and revision. The exact-artifact/new-edge policy remains enforced and passes. Reload preserved three revisions, the accepted baseline, input identities and previous receipts. The operator CI command also retained a passed check on those same saved snapshots. No source executed, key value was inspected, model/OSV call made, or paid adapter activated.

Evidence: [baseline preview](screenshots/stage3-group-baseline-preview.jpg), [matching artifact check](screenshots/stage3-group-passed.jpg), [deliberate policy failure](screenshots/stage3-group-boundary-failed.jpg), [persisted workspace](screenshots/stage3-group-workspace.jpg). These are local static policy observations, not deployed-service or full semantic contract verification.
