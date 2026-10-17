"""Offline logical migration. Never export credentials or active sessions."""
import json

from .inspection import digest
from .storage import now, uid

EXCLUDED = {"secrets", "sessions", "login_attempts", "migration_receipts"}


def logical_records(store):
    return sorted((r for r in store.export_records() if r["kind"] not in EXCLUDED), key=lambda r:(r["kind"],r["id"]))


def fingerprint(records):
    return digest(json.dumps(records,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False))


class DryRunRollback(Exception):
    pass


def migrate(source,target,commit=False,verify_only=False):
    if source is target or source.backend==target.backend=="sqlite" and source.path==target.path:
        raise ValueError("Migration source and target must differ")
    if source.backend==target.backend=="postgresql" and source._dsn==target._dsn:
        raise ValueError("Migration source and target must differ")
    with source.atomic():
        records=logical_records(source)
        checksum=fingerprint(records)
        receipt={"id":uid("migration"),"at":now(),"records":len(records),"sourceBackend":source.backend,
                 "targetBackend":target.backend,"verified":False,"committed":False,"excludedKinds":sorted(EXCLUDED)}
        try:
            with target.atomic():
                if verify_only:
                    if fingerprint(logical_records(target))!=checksum:
                        raise ValueError("Target record verification does not match the source")
                else:
                    if target.export_records():
                        raise ValueError("Migration target must be empty; existing records are never overwritten")
                    for row in records:
                        target.put(row["kind"],row["data"])
                    if fingerprint(logical_records(target))!=checksum:
                        raise ValueError("Migration digest verification failed; target changes rolled back")
                receipt["verified"]=True
                if not commit and not verify_only:
                    raise DryRunRollback()
                if commit and not verify_only:
                    receipt["committed"]=True
                    target.put("migration_receipts",receipt)
        except DryRunRollback:
            pass
        return receipt
