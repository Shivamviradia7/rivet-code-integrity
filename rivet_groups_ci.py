#!/usr/bin/env python3
"""Operator-only SQLite group gate over saved scans. No source execution or cloud calls."""
import argparse
import json
import sys
from pathlib import Path
from types import SimpleNamespace

from rivet.groups import Groups
from rivet.storage import Store


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("group",help="Exact group ID from the workbench")
    parser.add_argument("--data-dir",required=True,help="Explicit operator-accessible Rivet SQLite directory")
    parser.add_argument("--output",help="Save the full retained receipt to this JSON artifact")
    args=parser.parse_args(argv)
    try:
        directory=Path(args.data_dir).resolve()
        if not (directory/"rivet.sqlite3").is_file():raise ValueError("Existing SQLite store required")
        store=Store(directory)
        def repository(identifier):
            result=store.get("repos",identifier)
            if not result:raise ValueError("Member repository missing")
            return result
        groups=Groups(SimpleNamespace(store=store,repository=repository))
        with store.as_actor({"id":"operator-ci","name":"Operator group CI","role":"service"}):
            receipt=groups.check(args.group)
        if args.output:Path(args.output).write_text(json.dumps(receipt,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
        print(json.dumps({"id":receipt["id"],"state":receipt["state"],"inputHash":receipt["inputHash"],"limit":receipt["limit"]}))
        return {"passed":0,"failed":1,"incomplete":2}[receipt["state"]]
    except (ValueError,OSError):
        print(json.dumps({"state":"incomplete","error":"Group configuration or stored evidence could not be checked"}))
        return 2


if __name__=="__main__":sys.exit(main())
