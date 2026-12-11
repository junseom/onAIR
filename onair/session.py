"""Login sessions for the chat front end: who is at the keyboard, proved by a password.

The gate takes the member's identity from the session and from nothing the
planner emits (see gate.py), so that identity has to be more than a claim. A
member logs in with a password and gets a session token; the chat presents the
token on every turn, and member_of() answers with the identity the gate then
enforces. This is row 2 of the threat model, the lab member at the chat: they
are held to the permissions of the member they logged in as.

AccountStore keeps one scrypt hash per member, each with a salt of its own, in
a JSON file that only its owner can read. A record carries the scrypt
parameters it was made with, so the defaults can be raised later without
locking anyone out.

Sessions checks logins and hands out the tokens. Three limits apply:
  - an id that fails max_failures times in a row is refused for
    lockout_seconds, whether or not it names a real member, so guessing is slow
    and a lockout does not show which ids exist;
  - a session ends after idle_seconds without use;
  - a session ends lifetime_seconds after the login, however busy it has been.
An unknown id and a wrong password get the same answer and cost the same work
(one scrypt computation), so neither the message nor the time taken tells them
apart. Tokens are looked up by their SHA-256 digest, so the comparison does not
show how much of a guessed token was right.

Every login, failed login, lockout, logout and expiry is reported to the audit
log. No password or token goes there, nor a hash of either. A failed attempt is
logged under the id that was typed, cut short and with unusual characters
replaced, because that text comes from whoever is at the keyboard.

Nothing here prints or reads the terminal (the command line asks for the
password), and nothing here reads the lab data: the caller may pass the ids of
the lab's members, and then an account outside that set cannot log in. Sessions
and failure counts live in memory and end with the process.
"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import tempfile
import time
from collections.abc import Callable, Collection
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

MIN_PASSWORD_CHARS = 10
SALT_BYTES = 16
HASH_BYTES = 32
MEMBER_LOG_CHARS = 32  # how much of a typed member id reaches the audit log

WRONG_CREDENTIALS = "wrong member id or password"  # one message for both, on purpose
LOCKED_OUT = "too many failed attempts; try again later"

_UNSAFE_IN_LOG = re.compile(r"[^A-Za-z0-9_.@-]")

Record = dict[str, Any]


class AuthError(Exception):
    """A login or a session token was refused; the message is fit to show to the person."""


class AuthLog(Protocol):
    """What this module asks of the audit log: the log_auth writer of audit.AuditLog."""

    def log_auth(self, member: str, event: str, detail: str = "") -> None: ...


def _hash_password(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    """The scrypt hash of the password under the given salt and cost parameters.

    OpenSSL refuses scrypt above 32 MiB unless told otherwise, and n=2**15 with r=8 needs
    slightly more, so the call states a ceiling: twice what these parameters need.
    """
    memory_needed = 128 * r * (n + p + 2)
    # "surrogatepass": any string the terminal can produce is hashed, never an encoding error
    return hashlib.scrypt(password.encode("utf-8", "surrogatepass"), salt=salt, n=n, r=r, p=p,
                          maxmem=2 * memory_needed, dklen=HASH_BYTES)


def _matches(password: str, record: Record) -> bool:
    """Hash the password the way the record was made; compare without showing where they differ."""
    derived = _hash_password(password, bytes.fromhex(record["salt"]),
                             record["n"], record["r"], record["p"])
    return hmac.compare_digest(derived, bytes.fromhex(record["hash"]))


def _token_key(token: str) -> str:
    """SHA-256 of a token: what the table of live sessions is keyed by, never the token itself."""
    return hashlib.sha256(token.encode("utf-8", "surrogatepass")).hexdigest()


def _loggable(typed: str) -> str:
    """A typed member id made safe to log: cut to 32 characters, unusual ones shown as "?"."""
    return _UNSAFE_IN_LOG.sub("?", typed[:MEMBER_LOG_CHARS])


# ----- accounts ----------------------------------------------------------------
class AccountStore:
    """The members' password hashes, in a JSON file that only its owner can read."""

    def __init__(self, path: str | Path, scrypt_n: int = 2**15, scrypt_r: int = 8,
                 scrypt_p: int = 1):
        self.path = Path(path)
        self.scrypt_n, self.scrypt_r, self.scrypt_p = scrypt_n, scrypt_r, scrypt_p
        # verify() hashes against this record when asked about a member it does not know
        self._dummy: Record = {
            "salt": secrets.token_hex(SALT_BYTES), "hash": "00" * HASH_BYTES,
            "n": scrypt_n, "r": scrypt_r, "p": scrypt_p,
        }

    def _load(self) -> dict[str, Record]:
        """Every account on file; a store that was never written to holds none."""
        try:
            text = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return {}
        accounts = json.loads(text)
        if not isinstance(accounts, dict):
            raise ValueError(f"{self.path} is not an account store")
        return accounts

    def _save(self, accounts: dict[str, Record]) -> None:
        """Write the whole store to a private temporary file, then swap it into place."""
        directory = self.path.parent
        if not directory.exists():
            directory.mkdir(parents=True, mode=0o700)
        # mkstemp creates the file with mode 0600, and os.replace keeps that mode
        descriptor, temp_name = tempfile.mkstemp(dir=directory, prefix=self.path.name + ".",
                                                 suffix=".tmp")
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as temp_file:
                json.dump(accounts, temp_file, ensure_ascii=False, indent=2, sort_keys=True)
                temp_file.write("\n")
                temp_file.flush()
                os.fsync(temp_file.fileno())
            os.replace(temp_name, self.path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(temp_name)
            raise

    def _new_record(self, password: str) -> Record:
        """A record for the password: a fresh salt, and the store's current cost parameters."""
        salt = secrets.token_bytes(SALT_BYTES)
        n, r, p = self.scrypt_n, self.scrypt_r, self.scrypt_p
        return {"salt": salt.hex(), "hash": _hash_password(password, salt, n, r, p).hex(),
                "n": n, "r": r, "p": p}

    def set_password(self, member: str, password: str) -> None:
        """Store a freshly salted hash of the password, in place of any earlier one."""
        if len(password) < MIN_PASSWORD_CHARS:
            raise ValueError(f"a password needs at least {MIN_PASSWORD_CHARS} characters")
        accounts = self._load()
        accounts[member] = self._new_record(password)
        self._save(accounts)

    def verify(self, member: str, password: str) -> bool:
        """True if this is the member's password; one scrypt computation whoever is named."""
        record = self._load().get(member)
        if record is None:
            _matches(password, self._dummy)  # the same work as for a member with an account
            return False
        return _matches(password, record)

    def has(self, member: str) -> bool:
        return member in self._load()

    def members(self) -> list[str]:
        return sorted(self._load())


# ----- sessions ----------------------------------------------------------------
@dataclass
class Session:
    """One login: the token the chat holds, whose it is, when it began and was last used."""
    token: str = field(repr=False)  # kept out of the repr, so it cannot reach a log by accident
    member: str
    created: float
    last_seen: float


class Sessions:
    """Checks logins and keeps the live sessions and the counts of failed attempts."""

    def __init__(self, accounts: AccountStore, audit: AuthLog | None = None,
                 clock: Callable[[], float] = time.time, max_failures: int = 5,
                 lockout_seconds: float = 300, idle_seconds: float = 900,
                 lifetime_seconds: float = 8 * 3600, *,
                 valid_members: Collection[str] | None = None):
        self.accounts, self.audit, self.clock = accounts, audit, clock
        self.max_failures, self.lockout_seconds = max_failures, lockout_seconds
        self.idle_seconds, self.lifetime_seconds = idle_seconds, lifetime_seconds
        # the lab's member ids if the caller gave them; None means every account may log in
        self.valid_members = None if valid_members is None else frozenset(valid_members)
        self._live: dict[str, Session] = {}        # SHA-256 of the token -> session
        # Both tables are keyed by the typed id as it is logged, which bounds the size of a key
        # and makes a logged lockout name exactly what is locked. A real id is logged unchanged.
        self._failures: dict[str, int] = {}        # failed logins in a row
        self._locked_until: dict[str, float] = {}  # when the lockout of an id ends

    def _report(self, member: str, event: str, detail: str = "") -> None:
        """Tell the audit log, if there is one. No password or token is ever passed in here."""
        if self.audit is not None:
            self.audit.log_auth(member, event, detail)

    # ----- logging in ------------------------------------------------------------
    def _refuse_if_locked(self, typed: str, now: float) -> None:
        """Turn the attempt away unchecked while the id is locked out; afterwards count afresh."""
        until = self._locked_until.get(typed)
        if until is None:
            return
        if now < until:
            self._report(typed, "locked-out", f"{until - now:.0f} s of the lockout left")
            raise AuthError(LOCKED_OUT)
        del self._locked_until[typed]
        self._failures.pop(typed, None)

    def _credentials_ok(self, member: str, password: str) -> bool:
        """True for a member of the lab with the right password; the work is the same if not."""
        password_ok = self.accounts.verify(member, password)
        return password_ok and (self.valid_members is None or member in self.valid_members)

    def _count_failure(self, typed: str, now: float) -> None:
        """Note one more failure in a row for the id, and lock it out when the limit is reached."""
        count = self._failures[typed] = self._failures.get(typed, 0) + 1
        detail = f"failure {count} of {self.max_failures}"
        if count >= self.max_failures:
            self._locked_until[typed] = now + self.lockout_seconds
            detail += f"; locked out for {self.lockout_seconds:g} s"
        self._report(typed, "login-failed", detail)

    def login(self, member: str, password: str) -> Session:
        """Open a session for the right password; AuthError otherwise, not saying what was wrong."""
        now, typed = self.clock(), _loggable(member)
        self._refuse_if_locked(typed, now)
        if not self._credentials_ok(member, password):
            self._count_failure(typed, now)
            raise AuthError(WRONG_CREDENTIALS)
        self._failures.pop(typed, None)
        self._report(member, "login")  # logged first: no session exists that the log lacks
        session = Session(secrets.token_urlsafe(32), member, created=now, last_seen=now)
        self._live[_token_key(session.token)] = session
        return session

    # ----- using and ending a session ----------------------------------------------
    def _lapse(self, session: Session, now: float) -> str:
        """Why the session is over by now, or "" if it is still good."""
        if now - session.created > self.lifetime_seconds:
            return f"older than {self.lifetime_seconds:g} s"
        if now - session.last_seen > self.idle_seconds:
            return f"idle for more than {self.idle_seconds:g} s"
        return ""

    def member_of(self, token: str) -> str:
        """Whose session the token is, counting this as a use of it; AuthError if it is nobody's."""
        now, key = self.clock(), _token_key(token)
        session = self._live.get(key)
        if session is None:
            raise AuthError("no such session")
        lapse = self._lapse(session, now)
        if lapse:
            del self._live[key]
            self._report(session.member, "expired", lapse)
            raise AuthError("session expired")
        session.last_seen = now
        return session.member

    def logout(self, token: str) -> None:
        """End the session; a token with no session is ignored."""
        session = self._live.pop(_token_key(token), None)
        if session is None:
            return
        lapse = self._lapse(session, self.clock())
        if lapse:  # it had run out before anyone noticed: the log should say so
            self._report(session.member, "expired", lapse + " (found at logout)")
        else:
            self._report(session.member, "logout")
