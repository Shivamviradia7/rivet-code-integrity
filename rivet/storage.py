import json
import os
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path

ACTOR = ContextVar("rivet_actor", default={"id": "service", "name": "Rivet service", "role": "service"})


def uid(prefix):
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class Store:
    """Small transactional JSON record store on SQLite. No in-memory source of truth."""

    def __init__(self, directory):
        self.directory = Path(directory).resolve()
        self.directory.mkdir(parents=True, exist_ok=True)
        self.path = self.directory / "rivet.sqlite3"
        self.lock = threading.RLock()
        self.local = threading.local()
        self.backend, self.table, self.parameter, self.value_parameter, self.order = "sqlite", "records", "?", "?", "rowid"
        with self.connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("CREATE TABLE IF NOT EXISTS records (kind TEXT, id TEXT, data TEXT NOT NULL, PRIMARY KEY(kind,id))")
        try:
            os.chmod(self.directory, 0o700)
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    @contextmanager
    def connect(self):
        if getattr(self.local, "db", None) is not None:
            yield self.local.db
            return
        db = self.open_connection()
        try:
            yield db
            db.commit()
        except Exception as exc:
            db.rollback()
            if self.backend == "postgresql" and isinstance(exc, self.driver.Error):
                raise ValueError("Shared database operation failed; check server configuration and permissions") from None
            raise
        finally:
            db.close()

    def open_connection(self):
        return sqlite3.connect(self.path, timeout=15)

    @contextmanager
    def atomic(self):
        """Reuse one transaction across nested store operations."""
        with self.lock:
            if getattr(self.local, "db", None) is not None:
                yield
                return
            db = self.open_connection()
            self.local.db = db
            try:
                if self.backend == "sqlite":
                    db.execute("BEGIN IMMEDIATE")
                else:
                    db.execute("SELECT pg_advisory_xact_lock(1778241961)")
                yield
                db.commit()
            except Exception as exc:
                db.rollback()
                if self.backend == "postgresql" and isinstance(exc, self.driver.Error):
                    raise ValueError("Shared database transaction failed; check server configuration and permissions") from None
                raise
            finally:
                self.local.db = None
                db.close()

    @property
    def actor(self):
        return dict(ACTOR.get())

    @contextmanager
    def as_actor(self, actor):
        token = ACTOR.set({k: actor.get(k, "") for k in ["id", "name", "role"]})
        try:
            yield
        finally:
            ACTOR.reset(token)

    @staticmethod
    def decode(value):
        return json.loads(value) if isinstance(value, str) else value

    def put(self, kind, record):
        with self.lock, self.connect() as db:
            p, v = self.parameter, self.value_parameter
            db.execute(f"INSERT INTO {self.table}(kind,id,data) VALUES({p},{p},{v}) ON CONFLICT(kind,id) DO UPDATE SET data=excluded.data",
                       (kind, record["id"], json.dumps(record, ensure_ascii=False)))
        return record

    def insert(self, kind, record):
        """Atomically claim an id without replacing a prior delivery or job."""
        with self.lock, self.connect() as db:
            p, v = self.parameter, self.value_parameter
            return db.execute(f"INSERT INTO {self.table}(kind,id,data) VALUES({p},{p},{v}) ON CONFLICT(kind,id) DO NOTHING",
                              (kind, record["id"], json.dumps(record, ensure_ascii=False))).rowcount == 1

    def get(self, kind, identifier, default=None):
        with self.lock, self.connect() as db:
            p = self.parameter
            row = db.execute(f"SELECT data FROM {self.table} WHERE kind={p} AND id={p}", (kind, identifier)).fetchone()
        return self.decode(row[0]) if row else default

    def all(self, kind):
        with self.lock, self.connect() as db:
            rows = db.execute(f"SELECT data FROM {self.table} WHERE kind={self.parameter} ORDER BY {self.order} DESC", (kind,)).fetchall()
        return [self.decode(row[0]) for row in rows]

    def delete(self, kind, identifier):
        with self.lock, self.connect() as db:
            p = self.parameter
            db.execute(f"DELETE FROM {self.table} WHERE kind={p} AND id={p}", (kind, identifier))

    def update(self, kind, identifier, **changes):
        with self.atomic():
            record = self.get(kind, identifier)
            if record is None:
                raise ValueError("Record not found")
            record.update(changes)
            return self.put(kind, record)

    def event(self, action, **details):
        return self.put("events", {"id": uid("evt"), "at": now(), "action": action, **details, "actor": self.actor})

    def export_records(self):
        with self.lock, self.connect() as db:
            rows = db.execute(f"SELECT kind,id,data FROM {self.table} ORDER BY {self.order}").fetchall()
        return [{"kind": r[0], "id": r[1], "data": self.decode(r[2])} for r in rows]


class PostgresStore(Store):
    """Optional remote record backend; filesystem source remains on the app host."""
    def __init__(self, directory, dsn, initialize=True):
        try:
            import psycopg
            from psycopg.conninfo import conninfo_to_dict
        except ImportError:
            raise ValueError("PostgreSQL requires the optional psycopg package") from None
        try:
            options = conninfo_to_dict(dsn)
        except Exception:
            raise ValueError("Invalid database connection configuration") from None
        hosts = options.get("host", "").split(",") + (options["hostaddr"].split(",") if options.get("hostaddr") else [])
        if not hosts or any(h not in {"localhost", "127.0.0.1", "::1"} for h in hosts):
            if options.get("sslmode") != "verify-full":
                raise ValueError("Remote PostgreSQL requires sslmode=verify-full")
        self.directory = Path(directory).resolve()
        if initialize:self.directory.mkdir(parents=True, exist_ok=True)
        self.lock, self.local = threading.RLock(), threading.local()
        self.backend, self.table, self.parameter, self.value_parameter, self.order = "postgresql", "rivet_records", "%s", "%s::jsonb", "sequence"
        self.driver, self._dsn = psycopg, dsn
        self.path = None
        if not initialize:return
        try:
            with self.connect() as db:
                db.execute("CREATE TABLE IF NOT EXISTS rivet_records (kind TEXT NOT NULL,id TEXT NOT NULL,data JSONB NOT NULL,sequence BIGSERIAL,PRIMARY KEY(kind,id))")
        except Exception:
            raise ValueError("PostgreSQL initialization failed; check connectivity and database permissions") from None

    def open_connection(self):
        try:
            return self.driver.connect(self._dsn, connect_timeout=5, application_name="Rivet")
        except Exception:
            raise ValueError("PostgreSQL connection failed; check private server configuration") from None


def open_store(directory, dsn=None):
    return PostgresStore(directory, dsn) if dsn else Store(directory)


class ReadOnly:
    def put(self,*args,**kwargs):raise ValueError("Read-only workspace store")
    insert=delete=update=event=put


class ReadOnlyStore(ReadOnly,Store):
    def __init__(self,directory):
        self.directory=Path(directory).resolve();self.path=self.directory/"rivet.sqlite3"
        if not self.path.is_file():raise ValueError("Start Rivet before reading its workspace")
        self.lock,self.local=threading.RLock(),threading.local()
        self.backend,self.table,self.parameter,self.value_parameter,self.order="sqlite","records","?","?","rowid"
    def open_connection(self):
        from urllib.parse import quote
        db=sqlite3.connect("file:"+quote(self.path.as_posix(),safe="/:")+"?mode=ro",uri=True,timeout=15)
        db.execute("PRAGMA query_only=ON")
        return db


class ReadOnlyPostgresStore(ReadOnly,PostgresStore):
    def __init__(self,directory,dsn):super().__init__(directory,dsn,initialize=False)
    def open_connection(self):
        db=super().open_connection()
        db.execute("SET TRANSACTION READ ONLY")
        return db


def open_read_store(directory,dsn=None):
    return ReadOnlyPostgresStore(directory,dsn) if dsn else ReadOnlyStore(directory)
