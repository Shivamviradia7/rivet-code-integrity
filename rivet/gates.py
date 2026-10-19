"""One quality-gate contract for CI and remote review. Incomplete is never green."""
from .inspection import RANK


def quality_gate(run, findings, threshold="high", min_confidence=0.8):
    if threshold not in RANK or not 0 <= min_confidence <= 1:
        raise ValueError("Invalid quality gate policy")
    coverage = run.get("coverage", {})
    incomplete = []
    if run.get("status") != "completed":
        incomplete.append("Analysis did not complete")
    if coverage.get("skipped"):
        incomplete.append("Source inventory omitted files")
    if coverage.get("parseErrors"):
        incomplete.append("Source contains syntax/parser errors")
    if coverage.get("dataflow",{}).get("budgetExceeded"):
        incomplete.append("Requested bounded dataflow analysis exceeded its budget")
    if coverage.get("jsDataflow",{}).get("budgetExceeded"):
        incomplete.append("Native JS/TS dataflow is incomplete or exceeded its budget")
    if run.get("cloudRequested") and run.get("cloudStatus") != "completed":
        incomplete.append("Requested cloud review did not cover the complete scope")
    if coverage.get("scopeOmitted"):
        incomplete.append("Changed source was omitted from inventory")
    dependency_gate=coverage.get("advisories",{}).get("state")
    group_gate=coverage.get("groupPolicies",{}).get("state")
    if group_gate=="incomplete":
        incomplete.append("Enforced group policy has missing, partial or expired member evidence")
    if dependency_gate in {"incomplete","running"}:
        incomplete.append("Requested dependency review has incomplete inventory, selection or advisory coverage")
    blocking = [{k: f[k] for k in ("id", "path", "line", "rule", "severity", "title") if k in f}
                for f in findings if f.get("status") == "open" and RANK.get(f.get("severity"), 99) <= RANK[threshold]
                and f.get("confidence", 0) >= min_confidence]
    return {"state": "incomplete" if incomplete else "failed" if blocking or dependency_gate=="failed" or group_gate=="failed" else "passed", "threshold": threshold,
            "minConfidence": min_confidence, "blocking": blocking, "reasons": incomplete,
            "dependencyReview":coverage.get("advisories"),
            "groupPolicies":coverage.get("groupPolicies"),
            "summary": "; ".join(incomplete) if incomplete else f"{len(blocking)} blocking findings at {threshold} severity or above"+("; dependency advisories require review" if dependency_gate=="failed" else "")+("; enforced group policy failed" if group_gate=="failed" else "")}
