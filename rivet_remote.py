#!/usr/bin/env python3
"""Explicit remote command prototype. Workbench orchestration is a separate Stage 3 gate."""
import argparse
import json
import sys
from pathlib import Path

from rivet.inspection import inventory
from rivet.sandbox import Client


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository")
    parser.add_argument("--command-json",required=True)
    parser.add_argument("--allow-source-sharing",action="store_true",help="Send the complete bounded source inventory to the privately configured runner")
    parser.add_argument("--output",help="Write an evidence receipt, which can contain source-derived test logs")
    args=parser.parse_args()
    try:
        if not args.allow_source_sharing:raise ValueError("Explicit --allow-source-sharing is required")
        files,coverage=inventory(args.repository)
        if coverage["skipped"]:raise ValueError("Source inventory is incomplete; resolve omissions before remote execution")
        result=Client().run(files,json.loads(args.command_json),source_consent=True)
        raw=json.dumps(result,indent=2)
        if args.output:Path(args.output).write_text(raw,encoding="utf-8")
        else:print(raw)
        return 0 if result["execution"]["status"]=="passed" else 1
    except (ValueError,OSError):
        print("Remote execution incomplete: check explicit consent, inventory, HTTPS runner configuration and isolation health.",file=sys.stderr)
        return 2


if __name__=="__main__":raise SystemExit(main())
