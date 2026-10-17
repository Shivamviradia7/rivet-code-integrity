#!/usr/bin/env python3
"""Operator-only account provisioning. Passwords enter hidden prompts, never arguments."""
import argparse
import getpass
import os
import sys
import warnings
from pathlib import Path

from rivet.auth import Auth, ROLES, username
from rivet.providers import load_env
from rivet.storage import open_store
from rivet.inspection import digest

ROOT = Path(__file__).resolve().parent


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=["bootstrap","member","reset-password"])
    parser.add_argument("username")
    parser.add_argument("--name",help="Display name; defaults to username")
    parser.add_argument("--role",choices=ROLES,default="viewer")
    parser.add_argument("--data-dir")
    args=parser.parse_args(argv)
    if not sys.stdin.isatty():
        parser.error("Use an interactive server terminal. Piped password input is refused.")
    password=confirmation=None
    try:
        login=username(args.username)
        load_env(ROOT/".env")
        store=open_store(args.data_dir or os.getenv("RIVET_DATA_DIR") or ROOT/".data",os.getenv("RIVET_DATABASE_URL"))
        auth=Auth(store)
        existing=store.get("members","member_"+digest(login)[:24])
        if args.action=="bootstrap" and store.all("members"):
            raise ValueError("Workspace already has accounts; use member or reset-password")
        if args.action=="member" and existing:
            raise ValueError("Member already exists; use reset-password")
        if args.action=="reset-password" and not existing:
            raise ValueError("Member not found")
        print("Enter a password privately (12–256 characters). Input is hidden.",flush=True)
        with warnings.catch_warnings():
            warnings.simplefilter("error",getpass.GetPassWarning)
            password=getpass.getpass("Password: ")
            confirmation=getpass.getpass("Re-enter password: ")
        if password!=confirmation:
            raise ValueError("Passwords did not match; nothing was saved")
        role="owner" if args.action=="bootstrap" else existing["role"] if existing else args.role
        name=existing["name"] if existing else args.name or login
        with store.as_actor({"id":"operator","name":"Server operator","role":"owner"}):
            auth.provision(login,name,password,role,bootstrap=args.action=="bootstrap")
        print("Account saved with a one-way password hash. Prior sessions for this account were revoked.")
        return 0
    except (EOFError,KeyboardInterrupt,getpass.GetPassWarning):
        print("Secure input unavailable or cancelled; no password was saved.",file=sys.stderr)
        return 1
    except ValueError as exc:
        print(str(exc),file=sys.stderr)
        return 1
    except Exception:
        print("Account setup failed; check private server configuration.",file=sys.stderr)
        return 1
    finally:
        password=confirmation=None


if __name__=="__main__":
    sys.exit(main())
