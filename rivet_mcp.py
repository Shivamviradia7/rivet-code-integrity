#!/usr/bin/env python3
"""Read-only MCP stdio bridge for an operator-authorized Rivet workspace."""
import argparse
import os
import sys
from pathlib import Path

from rivet.mcp import serve
from rivet.providers import load_env
from rivet.storage import open_read_store


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir",help="Workspace data directory; grants this MCP client read access to its evidence")
    args=parser.parse_args()
    root=Path(__file__).resolve().parent
    load_env(root/".env")
    try:
        store=open_read_store(args.data_dir or os.getenv("RIVET_DATA_DIR") or root/".data",os.getenv("RIVET_DATABASE_URL"))
        serve(store,sys.stdin,sys.stdout)
        return 0
    except Exception:
        print("Rivet MCP could not access the configured workspace.",file=sys.stderr)
        return 1


if __name__=="__main__":sys.exit(main())
