#!/usr/bin/env python3
"""Offline verified migration. DSNs enter through server environment variables only."""
import argparse
import json
import os
import re
import sys

from rivet.migration import migrate
from rivet.storage import open_store


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-dir",required=True)
    parser.add_argument("--target-dir",required=True)
    parser.add_argument("--source-db-env",help="Name of an environment variable holding the source PostgreSQL DSN")
    parser.add_argument("--target-db-env",help="Name of an environment variable holding the target PostgreSQL DSN")
    parser.add_argument("--commit",action="store_true",help="Persist target records after verification; default is a rollback-only dry run")
    parser.add_argument("--verify-only",action="store_true",help="Compare an already migrated target without writing records")
    args=parser.parse_args(argv)
    try:
        def dsn(name):
            if not name:return None
            if not re.fullmatch(r"RIVET_[A-Z0-9_]{1,80}",name) or not os.getenv(name):
                raise ValueError("Configured migration database variable is missing or invalid")
            return os.environ[name]
        if args.commit and args.verify_only:
            raise ValueError("Choose commit or verify-only")
        source=open_store(args.source_dir,dsn(args.source_db_env))
        target=open_store(args.target_dir,dsn(args.target_db_env))
        result=migrate(source,target,args.commit,args.verify_only)
        print(json.dumps(result,indent=2))
        return 0
    except Exception:
        # Driver errors can include connection strings or SQL source; never echo them.
        print("Migration failed. Source preserved; check distinct stores, empty target, connectivity and permissions.",file=sys.stderr)
        return 2


if __name__=="__main__":
    sys.exit(main())
