"""User-operated hidden-input key setup. No network, key arguments or plaintext files."""
import argparse
import getpass
import os
import sys
import warnings
from pathlib import Path

from rivet.providers import CATALOG, load_env, protect_key
from rivet.storage import open_store

ROOT = Path(__file__).resolve().parent


def main(argv=None):
    parser = argparse.ArgumentParser(description="Save a Rivet API key using hidden terminal input and Windows encryption")
    parser.add_argument("--provider", choices=CATALOG, default="groq")
    parser.add_argument("--data-dir", help="Use the same data directory as Rivet")
    args = parser.parse_args(argv)
    if os.name != "nt":
        parser.error("This helper requires Windows DPAPI. No key was requested or saved.")
    if not sys.stdin.isatty():
        parser.error("Open a separate interactive PowerShell window and run this command there. Piped input is refused.")
    key = confirmation = None
    try:
        print("Enter the key privately. Input is hidden; no API request will be made.", flush=True)
        print("No characters or dots will appear. Paste the key and press Enter at each of the two prompts.", flush=True)
        with warnings.catch_warnings():
            # Refuse getpass's echoing fallback on terminals without secure input.
            warnings.simplefilter("error", getpass.GetPassWarning)
            key = getpass.getpass(f"{CATALOG[args.provider]['name']} API key (hidden): ")
            confirmation = getpass.getpass("Re-enter API key (hidden): ")
        if key != confirmation:
            print("Keys did not match. Nothing was saved.", file=sys.stderr)
            return 1
        load_env(ROOT / ".env")
        directory = args.data_dir or os.getenv("RIVET_DATA_DIR") or ROOT / ".data"
        protect_key(open_store(directory, os.getenv("RIVET_DATABASE_URL")), args.provider, key)
        print("Encrypted key saved for your Windows account. No plaintext file was created.")
        print("Start Rivet, choose the provider in Settings, leave the key field blank, then save and test.")
        return 0
    except (EOFError, KeyboardInterrupt, getpass.GetPassWarning):
        print("Secure input unavailable or cancelled. Nothing was saved.", file=sys.stderr)
        return 1
    except Exception:
        # Never echo exceptions from credential handling or input back to the terminal.
        print("Could not save the key securely. No plaintext fallback was used.", file=sys.stderr)
        return 1
    finally:
        # Python cannot guarantee zeroization of immutable strings or OS clipboard data.
        key = confirmation = None


if __name__ == "__main__":
    raise SystemExit(main())
