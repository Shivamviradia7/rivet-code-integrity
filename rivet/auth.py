"""Optional single-workspace authentication. No default or reversible passwords."""
import hashlib
import hmac
import re
import secrets
import threading
import time
from http.cookies import SimpleCookie, CookieError

from .inspection import digest
from .storage import now, uid

ROLES = {"viewer": 0, "reviewer": 1, "maintainer": 2, "owner": 3}
ITERATIONS = 600_000
ABSOLUTE_SECONDS, IDLE_SECONDS = 8 * 3600, 30 * 60


def username(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-z0-9][a-z0-9._@+\-]{2,79}", value.strip().casefold()):
        raise ValueError("Username must be 3–80 simple letters, numbers or . _ @ + -")
    return value.strip().casefold()


def password_record(password):
    if not isinstance(password, str) or not 12 <= len(password) <= 256:
        raise ValueError("Use a password with 12–256 characters")
    salt = secrets.token_bytes(24)
    return {"algorithm": "pbkdf2-sha256", "iterations": ITERATIONS, "salt": salt.hex(),
            "hash": hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS).hex()}


def verify_password(password, record):
    valid_input = isinstance(password, str) and 12 <= len(password) <= 256
    if not valid_input:
        password = "invalid-password-input"
    try:
        if record.get("algorithm") != "pbkdf2-sha256" or not 600_000 <= record["iterations"] <= 2_000_000:
            return False
        value = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(record["salt"]), record["iterations"]).hex()
        return valid_input and hmac.compare_digest(value, record["hash"])
    except (ValueError, KeyError, TypeError):
        return False


def public_member(user):
    return {k: user[k] for k in ["id", "username", "name", "role", "disabled", "createdAt", "updatedAt"]}


def permission(method, parts):
    if method == "GET":
        return "owner" if parts[:2] == ["api", "team"] else "maintainer" if parts[:2] == ["api", "audit"] else "viewer"
    if parts in [["api", "auth", "logout"]]:
        return "viewer"
    if parts == ["api", "evaluations"]:
        return "reviewer"
    if len(parts) == 4 and parts[:2] == ["api", "repositories"] and parts[3] == "scan":
        return "reviewer"
    if len(parts) == 4 and parts[:2] == ["api", "findings"] and parts[3] in {"feedback", "patch"}:
        return "reviewer"
    if len(parts) == 4 and parts[:2] == ["api", "patches"] and parts[3] in {"verify", "apply", "revert"}:
        return "maintainer"
    if len(parts) == 4 and parts[:2] == ["api", "review-jobs"]:
        return "maintainer" if parts[3] == "retry" else "owner"
    return "owner"


class Auth:
    def __init__(self, store, enabled=False):
        self.store, self.enabled = store, enabled
        self.login_lock = threading.BoundedSemaphore(2)
        self.dummy_password = password_record(secrets.token_urlsafe(24)) if enabled else None

    def provision(self, raw_username, name, password, role="viewer", bootstrap=False):
        login = username(raw_username)
        if role not in ROLES or not isinstance(name, str) or not 1 <= len(name.strip()) <= 80 or any(ord(c) < 32 for c in name):
            raise ValueError("Enter a display name and a supported workspace role")
        encoded = password_record(password)
        identifier = "member_" + digest(login)[:24]
        with self.store.atomic():
            users = self.store.all("members")
            existing = self.store.get("members", identifier)
            if bootstrap and users:
                raise ValueError("An owner is already provisioned; use the normal member command")
            if not users and role != "owner":
                raise ValueError("The first account must be an owner")
            if existing:
                self.check_last_owner(existing, role, False)
            user = {"id": identifier, "username": login, "name": name.strip(), "role": role, "disabled": existing["disabled"] if existing else False,
                    "password": encoded, "revision": uid("identity"), "createdAt": existing["createdAt"] if existing else now(), "updatedAt": now()}
            self.store.put("members", user)
            self.revoke(identifier)
            self.store.event("member.provisioned", memberId=identifier, role=role)
            return public_member(user)

    def check_last_owner(self, user, role, disabled):
        if user["role"] == "owner" and not user["disabled"] and (role != "owner" or disabled):
            owners = [u for u in self.store.all("members") if u["role"] == "owner" and not u["disabled"] and u["id"] != user["id"]]
            if not owners:
                raise ValueError("Keep at least one active workspace owner")

    def change_member(self, identifier, data):
        with self.store.atomic():
            user = self.store.get("members", identifier)
            if not user:
                raise ValueError("Member not found")
            role, disabled = data.get("role", user["role"]), data.get("disabled", user["disabled"])
            if role not in ROLES or type(disabled) is not bool:
                raise ValueError("Invalid role or disabled state")
            self.check_last_owner(user, role, disabled)
            user.update(role=role, disabled=disabled, revision=uid("identity"), updatedAt=now())
            self.store.put("members", user)
            self.revoke(identifier)
            self.store.event("member.access_changed", memberId=identifier, role=role, disabled=disabled)
            return public_member(user)

    def revoke(self, identifier):
        for record in self.store.all("sessions"):
            if record["userId"] == identifier:
                self.store.delete("sessions", record["id"])

    def login(self, raw_username, password, remote_ip):
        if not self.enabled:
            raise ValueError("Team authentication is not enabled")
        try:
            login = username(raw_username)
        except ValueError:
            login = "invalid-user"
        stamp = int(time.time())
        keys = ["account_"+digest(login), "origin_"+digest(remote_ip)]
        with self.store.atomic():
            for key in keys:
                item = self.store.get("login_attempts", key, {"id":key,"window":stamp,"attempts":0})
                if stamp-item["window"] >= 900:
                    item.update(window=stamp, attempts=0)
                if item["attempts"] >= (8 if key.startswith("account") else 40):
                    raise ValueError("Sign-in unavailable; check credentials or wait before retrying")
            for key in keys:
                item = self.store.get("login_attempts", key, {"id":key,"window":stamp,"attempts":0})
                if stamp-item["window"] >= 900:
                    item.update(window=stamp, attempts=0)
                self.store.put("login_attempts", {**item,"attempts":item["attempts"]+1})
        if not self.login_lock.acquire(blocking=False):
            raise ValueError("Sign-in unavailable; check credentials or wait before retrying")
        try:
            user = self.store.get("members", "member_"+digest(login)[:24])
            matches = verify_password(password, user["password"] if user else self.dummy_password)
        finally:
            self.login_lock.release()
        with self.store.atomic():
            current = self.store.get("members", user["id"]) if user else None
            if not matches or not current or current["disabled"] or current["revision"] != user["revision"]:
                self.store.event("auth.login_failed", accountHash=digest(login)[:16])
                failed = True
            else:
                failed = False
                self.store.delete("login_attempts", keys[0])
                token = secrets.token_urlsafe(40)
                self.store.put("sessions", {"id":digest(token),"userId":user["id"],"revision":user["revision"],
                    "created":stamp,"lastSeen":stamp,"expires":stamp+ABSOLUTE_SECONDS})
                with self.store.as_actor(public_member(current)):
                    self.store.event("auth.login")
        if failed:
            raise ValueError("Sign-in unavailable; check credentials or wait before retrying")
        return token, public_member(current)

    def resolve(self, cookie, cookie_name="rivet_session"):
        if not self.enabled:
            return {"user":{"id":"local","name":"Local owner","role":"owner"},"sessionId":None,"csrf":None}
        try:
            cookies = SimpleCookie()
            cookies.load(cookie or "")
            token = cookies[cookie_name].value
            if not re.fullmatch(r"[A-Za-z0-9_-]{40,100}", token):
                return None
        except (CookieError, KeyError):
            return None
        stamp = int(time.time())
        with self.store.atomic():
            record = self.store.get("sessions", digest(token))
            if not record:
                return None
            user = self.store.get("members", record["userId"])
            if not user or user["disabled"] or user["revision"] != record["revision"] or stamp >= record["expires"] or stamp-record["lastSeen"] >= IDLE_SECONDS:
                self.store.delete("sessions", record["id"])
                return None
            if stamp > record["lastSeen"]:
                self.store.update("sessions", record["id"], lastSeen=stamp)
            return {"user":public_member(user),"sessionId":record["id"],"csrf":digest("csrf:"+token)}

    def logout(self, identity):
        if identity.get("sessionId"):
            self.store.delete("sessions", identity["sessionId"])
            self.store.event("auth.logout")

    def public(self, identity=None):
        return {"enabled":self.enabled,"needsSetup":self.enabled and not self.store.all("members"),
                "user":identity["user"] if identity else None,"roles":ROLES}

    def team(self):
        return {"members":[public_member(u) for u in self.store.all("members")],
                "events":self.store.all("events")[:100],"storage":self.store.backend}
