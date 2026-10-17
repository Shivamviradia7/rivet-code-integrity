# Reviewed bug reproductions

Patch Studio now retains a separate Python assertion probe for a proposed fix. It can be manually authored or drafted by the configured cloud **author** route. Drafting uses normal source consent, model quotas and any explicitly enabled paid-request cap. It never runs the generated code or grants execution trust.

## Workflow

1. Generate and inspect the source patch. Open **Verification → Author reproduction**.
2. Enter what the probe observes, the expected original assertion failure and its complete Python source. Alternatively, explicitly select **Draft with AI**. AI drafts are bounded excerpts (up to two edited files, with truncation recorded); inspect imports, mocks, assertions and missing context carefully.
3. Save the draft. Review the complete saved revision and its hash. Saving any edit clears prior approval. **Save draft** does not execute it.
4. An owner can acknowledge that this exact saved code may execute locally, then choose **Approve saved probe**. Unsaved edits, stale hashes/revisions, changed source/context and remote snapshots are refused. Approval itself executes nothing.
5. Select **Compare baseline and patched tests**, then **Run the approved fail-before/pass-after probe**, then verify. The existing trusted compatibility tests must pass on both copies before the probe runs.

The probe is executed in fresh copies under a fixed harness. An `AssertionError` must occur before the patch, followed by normal completion after the patch. A missing import, arbitrary exception, `sys.exit`, invalid output, timeout, baseline success or continued assertion failure is not accepted as evidence of a fixed bug. The same approved probe is used on both sides. It does not replace compatibility tests or the existing cloud-only finding gate.

Example for the bundled simulated transport (no actual request):

```python
from api.integrations import fetch_account
result = fetch_account("fixture")
assert result["options"].get("verify", True) is not False, "TLS remains disabled"
```

This observes a transport option; it does not demonstrate exploitation of a live network service. Labels and receipts deliberately retain that distinction. Manual and AI probes must emit no output, and stay under 20 KB with an explicit `assert`. Syntax validation never implies code is safe to execute. Generated JavaScript/runtime probes and remote orchestration are not supplied by this Python-only local probe workflow.

## Boundaries

Local execution is for code the owner has actually reviewed and trusted. A disposable source directory and stripped child environment do not prevent host file/network access under the OS account. Never approve unreviewed generated code or hostile remote source. The forthcoming isolated-worker orchestration is separate; see [remote prototype](REMOTE_RUNNER.md).

Probe executions have a 15-second limit each, streamed output bounds and retained execution metadata. The receipt binds exact probe/approval, original source, patch, policy, context and reviewer settings. Changing a selected probe or its approval blocks apply/publication until reverified. Source checkouts remain unchanged during verification. A reviewed assertion proves only its observation, not exploitability, coverage of all behavior or production correctness.

Audit events retain draft/approval actor and revision. AI output, imports and source comments never authorize tools, approve a probe, configure a test command or publish a fix. No API key is returned to the editor.

## Acceptance

Actual temporary-process tests cover fail-before/pass-after, missing/bad assertions, ordinary errors, output protocol failure, stale revisions/context, approval requirements, edits invalidating receipts, remote local-execution refusal and compatibility gating. AI drafting is tested with dummy structured output; live model generation is reported separately in VALIDATION.md. Browser acceptance uses a copied sample and confirms draft → explicit approval → compatibility tests → observed assertion failure/success, with no source apply.
