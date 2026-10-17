# Differential tests and runtime measurements

Stage 3 development adds evidence from the original and proposed source. These local tools require no API or paid service. They run only when explicitly selected during patch verification. Remote snapshots continue to reject local execution; remote isolation is a separate pending Stage 3 milestone.

## Regression workflow

Configure an owner-reviewed command in **Settings → Repository → Trusted regression tests**, for example `["{python}","-m","unittest","discover","-s","tests"]`. Trust it only for source you intend to execute on this host. Repository files and model output never automatically set execution trust.

In Patch Studio choose **Verification → Compare baseline and patched tests → Run verification**. Rivet copies the same bounded source snapshot into separate temporary directories, runs the identical command on baseline and proposed source, and retains both outcomes, commands, logs, durations and snapshot hashes. Side effects in the first directory are not reused in the other.

- Both commands succeed: the differential gate passes.
- Baseline succeeds and patched fails: a regression blocks the patch.
- Baseline fails, even if patched succeeds: verification is inconclusive and blocks apply. Repair the existing harness/environment or examine the failure first. A failing baseline is not automatically an exploit reproduction.
- No execution selected: static checks can still produce a structural receipt, without claiming runtime validation.

The verifier compares command outcomes, not individual test discovery equivalence. Tests can be inadequate or modified by a patch; inspect their diff and coverage. Both passing does not establish correctness for untested behavior. Existing old receipts must be reverified under the new execution-policy fingerprint before apply/publication.

## Explicit runtime benchmarks

Configure **Runtime benchmark** separately in Repository Settings. Supply an argument array, explicitly trust it, choose three or five paired iterations, whether lower/higher is better, and a regression tolerance from 0–50%. Saving this configuration does not run it.

The benchmark command must print exactly one JSON object, with a stable metric/unit and a positive finite numeric value:

```json
{"metric":"search-latency","unit":"ms","value":12.5}
```

Build the command to measure the actual operation using a monotonic clock, representative inputs and internal warmup/repetitions. For throughput, set **Higher value**. Emit no extra logging to stdout/stderr: combined output is the measurement protocol. Do not use a hardcoded metric to claim an improvement. The small [catalog fixture](../examples/catalog-benchmark/README.md) demonstrates actual clock measurements and dependency-free contract tests.

During verification, select differential tests first, then **Measure baseline and patched performance**. Both test commands must pass before benchmarks start. Every sample gets a fresh copy; execution order alternates baseline/patched and patched/baseline to reduce ordering bias. Receipts retain every numeric observation, command, output, duration, median and percent change.

The median change is `(patched / baseline - 1) × 100`. A worsening change above the configured directional tolerance blocks apply. Relative median absolute deviation above 20% on either side produces a **noisy** result and also blocks the performance gate. Missing/malformed output, changed metric/unit, timeout or output limits produce incomplete evidence. Noise checks are a heuristic, not a statistical confidence interval. No significant improvement is inferred merely because the regression budget passes.

The UI displays sampled medians and raw measurements beside the baseline/patched regression outcomes. These measurements describe this command/input/host. Shared-host noise, CPU scaling, external services, process startup and unrealistic fixtures can affect results; no production/general speedup is claimed.

## Execution and privacy boundaries

No shell or dependency installation is used. Only inventoried UTF-8 source/config is copied; missing binary fixtures/dependencies can make tests fail. The child environment includes a small OS/runtime allowlist and omits inherited provider keys/home variables; stdin is disabled. Output is drained into bounded memory, stops the command at 64 KB, and retains at most 16 KB of redacted text. Tests have 45 seconds per leg. Benchmarks have 15 seconds per command and 120 seconds total for paired samples, plus bounded cleanup time. Exit, timeout, truncation and cleanup metadata stay in receipts.

**A temporary local copy is not an OS sandbox.** Trusted code can access the host, read files through its OS account, use network and spawn processes. Environment filtering is not secret isolation from arbitrary trusted code. Process-tree cleanup is attempted; an uncooperative descendant can defeat local cleanup, especially after a Windows parent exits. Incomplete cleanup blocks verification. Local execution imposes no hard CPU/memory/network or filesystem boundary; do not use it for hostile remote source or unreviewed generated tests. That belongs to the forthcoming isolated remote worker.

Source/context/reviewer/execution policy hashes bind receipts. Changing benchmark trust, command, sampling, direction or tolerance invalidates prior apply/publication. A policy change while verification runs blocks the receipt. No API credentials are returned by these controls, and no cloud call occurs for local tests/benchmarks.

## Acceptance

Automated tests run actual Python subprocesses against temporary sources and exercise baseline failures, new regressions, side-effect separation, environment/log/time budgets, directional benchmark gates, malformed/noisy measurements, metric drift, total deadlines and policy invalidation. Controlled numeric metric fixtures test the comparison protocol; only the catalog browser workload is evidence of an actual measured operation. The full Stage 3 status remains in [the plan](STAGE3.md) and [checklist](../CHECKLIST.md).
