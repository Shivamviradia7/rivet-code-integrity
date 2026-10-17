#!/usr/bin/env python3
"""Measure the bundled review cases. Local mode is free and makes no API calls."""
import argparse
import json
import sys
import tempfile
from pathlib import Path

from rivet.engine import Engine
from rivet.storage import Store


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cloud", action="store_true", help="Opt in to redacted fixture source sharing using environment credentials")
    parser.add_argument("--limit", type=int, default=28)
    parser.add_argument("--output", help="Save a JSON evaluation receipt")
    args = parser.parse_args(argv)
    with tempfile.TemporaryDirectory(prefix="rivet-eval-") as work:
        engine = Engine(Store(work), Path(__file__).resolve().parent)
        if args.cloud:
            engine.provider.save({**engine.provider.config(), "cloudEnabled": True})
        try:
            result = engine.evaluations.start(args.cloud, args.limit, synchronous=True)
        except ValueError:
            print("Invalid evaluation request", file=sys.stderr)
            return 2
        raw = json.dumps(result, ensure_ascii=False, indent=2)
        if args.output:
            Path(args.output).write_text(raw+"\n", encoding="utf-8")
        print(raw)
        return 0 if result["complete"] and not sum(result["metrics"][k] for k in ["falsePositive", "falseNegative"]) else 1 if result["complete"] else 2


if __name__ == "__main__":
    sys.exit(main())
