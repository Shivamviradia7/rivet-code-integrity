# Isolated runner prototype

Stage 3 foundation: an explicit CLI client, Patch Studio baseline/patched test orchestration and a dedicated Linux rootless-Docker worker. Live container isolation has not been validated on this Windows development host, which has no Docker installation. Do not treat protocol fixtures as sandbox proof. The Stage 3 remote-runner completion gate remains unchecked.

No local models, local Docker install, paid API or cloud service is required for the existing workbench. Remote execution needs an operator-provisioned Linux host; its infrastructure may have costs. Nothing provisions or starts one automatically.

## Worker setup on an authorized dedicated host

Use rootless Docker with cgroup v2 and seccomp. Verify that the host delegates CPU, memory and PID controllers to the rootless daemon. Rootless mode alone does not establish resource limits. Do not share this worker with unrelated tenants or place secrets in its runtime image.

Build from the project root on that host:

```sh
docker build -f runner/Dockerfile -t rivet-runner:local .
docker image inspect --format '{{.Id}}' rivet-runner:local
```

The build context allowlist contains only the Python runtime modules and fixed container entrypoint; `.env`, local databases, credentials and checkouts are excluded. The sample Dockerfile uses the official Python runtime; pin its base image digest for a reproducible deployment. No per-job package installation or image pull occurs.

Configure a strong `RIVET_RUNNER_TOKEN` privately in the worker service environment, using the host's secret manager or hidden interactive entry. It must contain at least 32 non-whitespace characters. Do not put it into process arguments, source, chat or container environment. Select the rootless local socket with `RIVET_SANDBOX_DOCKER_HOST=unix:///run/user/<uid>/docker.sock` if needed. The socket path is configuration, not a token.

Start the control service with the immutable local image ID returned above:

```sh
python rivet_runner.py --image sha256:<full-image-id> --port 4790
```

It binds only to loopback. Provision an HTTPS reverse proxy for `/v1/capabilities` and `/v1/jobs`, keep token authentication enabled, impose ingress/rate/body/time limits and disable request-body logging. Never expose the Docker socket or mount it into jobs. Do not expose the workbench itself through this worker. No public hostname or tunnel is created by these instructions.

## Explicit client invocation

Privately configure the same token and the exact HTTPS origin in `RIVET_RUNNER_TOKEN` and `RIVET_RUNNER_URL` in the client process environment. The standalone client intentionally does not load the workbench's `.env` or encrypted provider credentials. It only uses the runner token. For a reviewed checkout:

```sh
python rivet_remote.py /path/to/checkout --command-json '["{python}","-m","unittest","discover","-s","tests"]' --allow-source-sharing --output runner-receipt.json
```

The explicit flag sends the complete bounded source inventory to that private runner, without LLM involvement. Review it for hardcoded secrets first: files are sent exactly for execution, not modified by source redaction. Credentials files/generated trees/links are excluded by inventory, but redaction/exclusion cannot guarantee all source is non-sensitive. Receipt logs can also contain code and must be protected.

Exit 0 means the submitted command passed, 1 means it failed, and 2 means incomplete/configuration error. This CLI creates one isolated command receipt, not a proof of correct remediation. There is no automatic retry and no fallback to host execution.

## Workbench workflow

1. Privately configure `RIVET_RUNNER_URL`, `RIVET_RUNNER_TOKEN` and `RIVET_RUNNER_IMAGE` in the app server environment (or its private `.env`), then restart. The image must be the complete immutable sha256 reference reviewed by the operator. The browser never receives the token or its hash. Existing local workflows remain available with these unset.
2. As an owner, open **Settings → Remote runner → Check worker health**. This runs a fixed assertion in a fresh worker container without transmitting repository source. A mismatched image refuses health acceptance.
3. In **Settings → Repository → Isolated remote tests**, enter a separate reviewed command argument array and explicitly permit it. Local test trust is independent and can stay off. Commands from source files are never imported as execution permission. An integration's owner-selected policy repository supplies the current command and permission for its immutable PR/MR snapshots; disabling the connection or revoking the policy invalidates its remote receipts.
4. In a patch's **Verification**, select **Remote**, select the test comparison, and explicitly consent to sending the complete bounded source inventory to that configured origin. Consent clears after every attempt and when changing findings/repositories. Source is sent exactly, without LLM redaction, so review hardcoded secrets first.
5. Verify. The same command runs in two new jobs, with distinct request IDs and source bundle hashes. A failed baseline blocks verification; a patched failure is a regression. Incomplete protocol/image/cleanup evidence blocks the patch, stops further submission and never falls back locally. Inspect the origin, image, per-job identity, worker-reported limits and cleanup in the receipt.

The image pin is checked before source transmission and bound across both jobs. Apply and PR/MR publication recheck the execution policy, connection permission, origin and image pin. Configuration or permission changes during verification fail the receipt. A trusted worker's metadata is not cryptographic attestation. A valid exit code also does not establish test adequacy or honesty.

This remote path currently supports regression commands only. Benchmark and reproduction execution on the runner is explicitly unavailable; selecting a remote runner with either option is rejected. Those local features retain their separate trust/approval requirements. No runner source is executed by the workbench host as a fallback.

## Enforced contract

The `rivet-sandbox/1` protocol binds a random request ID, canonical complete-bundle hash, pinned image and cleanup result. Source is limited to 400 supported UTF-8 files, 96 KB each, 2 MB total and a 4 MB encoded request. Paths are validated independently on client, worker and container entrypoint. Commands are bounded arrays with no host shell. The client requires HTTPS, refuses redirects, authenticates by header and emits fixed upstream errors.

Every job creates a fresh container with no network, no host source/credential/socket mounts, a read-only root, UID 65532, no effective capabilities, no-new-privileges and seccomp. Hard limits: one CPU, 256 MiB memory with no additional swap, 64 PIDs, 32 MiB `/work` and 16 MiB `/tmp` tmpfs, 128 file descriptors and 8 MiB maximum regular file. Source arrives on stdin and exists in the disposable tmpfs. Image volumes and credential-like baked environment variables are rejected; runtime images must still be independently reviewed.

Before executing source, the fixed entrypoint reads actual UID/PID/seccomp/capability/no-new-privileges, read-only root, interfaces and cgroup CPU/memory/PID limits. Missing evidence refuses execution. Only loopback may exist in the job network namespace. Tests have a 45-second limit, bounded streamed output and no inherited host/provider/SCM environment. Container startup/inspection/cleanup have separate bounded controller timeouts; the client may time out while cleanup is still in progress, so inspect worker health before retrying.

The controller inspects container exit/OOM/running state and removes the created container. Cleanup failure quarantines admission. Labelled unfinished containers also block admission after service restart; an operator must investigate and remove them deliberately. No arbitrary prior container is automatically deleted. Logs are not retained by Docker's logging driver.

These controls protect an authorized dedicated worker according to the implemented contract; containers share the host kernel and are not hostile multi-tenant microVM isolation. The configured worker/TLS endpoint and its operator are trusted. Self-reported metadata is not cryptographic attestation, and passing an arbitrary command is not proof that tests are adequate or honest.

## Evidence still required

Authenticated real loopback HTTP fixtures cover protocol/authentication, opt-in sharing, path/byte budgets, exact result binding, secret-safe errors/output and absence of a host fallback. Workbench tests cover baseline/regression classification, image mismatch before source submission, consent, live policy revocation, immutable-snapshot policy resolution, stale apply and no local test execution. Docker command-contract fixtures cover immutable images, no mounts, resource flags, enforcement metadata, failure cleanup and quarantine. These tests do **not** run Docker or prove kernel enforcement. A live rootless Linux deployment must demonstrate network denial, CPU/memory/PID limits, no secret/host-file access, timeout/OOM handling and deletion before this pillar is complete. Browser evidence is recorded in VALIDATION.md.
