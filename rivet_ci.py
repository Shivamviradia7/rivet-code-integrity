#!/usr/bin/env python3
"""Dependency-free CI gate. Exit 0 passed, 1 findings, 2 incomplete/error."""
import argparse
import json
import sys
import tempfile
from pathlib import Path

from rivet.engine import Engine
from rivet.gates import quality_gate
from rivet.storage import Store

ROOT = Path(__file__).resolve().parent


def main(argv=None):
    parser = argparse.ArgumentParser(description="Rivet CI: inspect source without executing repository code")
    parser.add_argument("path", help="Checked-out project directory")
    parser.add_argument("--base", help="Review changes against an existing git ref")
    parser.add_argument("--cloud", action="store_true", help="Explicitly permit redacted source sharing using environment provider credentials")
    parser.add_argument("--policy", help="Explicit trusted JSON policy file; checkout policies are not imported automatically")
    parser.add_argument("--fail-on", choices=["critical", "high", "medium", "low"], default="high")
    parser.add_argument("--min-confidence", type=float, default=0.8)
    parser.add_argument("--format", choices=["json", "sarif"], default="json")
    parser.add_argument("--output", help="Save the report as an artifact; gate summary still goes to stdout")
    args = parser.parse_args(argv)
    try:
        with tempfile.TemporaryDirectory(prefix="rivet-ci-") as work:
            engine = Engine(Store(Path(work)/"db"), ROOT)
            repo = engine.add_repo({"path": str(Path(args.path).resolve())}, import_policy=False)
            if args.policy:
                path = Path(args.policy)
                if path.stat().st_size > 16_000:
                    raise ValueError("Policy exceeds 16 KB")
                policy = json.loads(path.read_text(encoding="utf-8"))
                engine.save_repo(repo["id"], {k: policy[k] for k in ["ignores", "boundaries", "instructions"] if k in policy})
            if args.cloud:
                cfg = engine.provider.config()
                engine.provider.save({**cfg, "cloudEnabled": True})
            run = engine.start_scan(repo["id"], "changes" if args.base else "full", args.base or "HEAD", args.cloud, synchronous=True)
            gate = quality_gate(run, engine.findings(run["id"]), args.fail_on, args.min_confidence)
            report = engine.report(run["id"], args.format == "sarif")
            if args.format == "sarif":
                report["runs"][0].setdefault("properties", {})["qualityGate"] = gate
            else:
                report["qualityGate"] = gate
            raw = json.dumps(report, ensure_ascii=False, indent=2)
            if args.output:
                Path(args.output).write_text(raw + "\n", encoding="utf-8")
                print(json.dumps(gate, ensure_ascii=False))
            else:
                print(raw)
            return {"passed": 0, "failed": 1, "incomplete": 2}[gate["state"]]
    except (ValueError, OSError):
        # Avoid forwarding arbitrary paths, source or environment material in CI logs.
        print(json.dumps({"qualityGate": {"state": "incomplete", "summary": "Scan configuration or source access failed; check arguments and permissions"}}))
        return 2


if __name__ == "__main__":
    sys.exit(main())
