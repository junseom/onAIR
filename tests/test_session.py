import hashlib
import json
import os
import re
import stat

import pytest

from onair.session import AccountStore, AuthError, Session, Sessions

CHEAP = {"scrypt_n": 2**4, "scrypt_r": 1, "scrypt_p": 1}  # the real defaults cost ~0.1 s a hash
PASSWORD = "correct horse battery"
WRONG = "tr0ubadour-and-3"
WRONG_CREDENTIALS = "wrong member id or password"
LOCKED_OUT = "too many failed attempts; try again later"
EVENTS = {"login", "login-failed", "locked-out", "logout", "expired"}


class FakeClock:
    """Time that moves only when a test says so."""

    def __init__(self, now=1_800_000_000.0):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class FakeAudit:
    """Stands in for AuditLog: it only remembers the log_auth calls."""

    def __init__(self):
        self.calls = []

    def log_auth(self, member, event, detail=""):
        self.calls.append((member, event, detail))

    def events(self):
        return [(member, event) for member, event, _ in self.calls]


def store(tmp_path, **parameters):
    return AccountStore(tmp_path / "accounts.json", **(parameters or CHEAP))


def build(tmp_path, **options):
    """An account for m03, and Sessions over it with a fake clock and a fake audit log.

    Not called "setup": older versions of pytest run a function of that name by themselves.
    """
    accounts = store(tmp_path)
    accounts.set_password("m03", PASSWORD)
    clock, audit = FakeClock(), FakeAudit()
    return Sessions(accounts, audit, clock, **options), clock, audit


def refused(sessions, member, password):
    """The message of the AuthError that a login attempt must get."""
    with pytest.raises(AuthError) as caught:
        sessions.login(member, password)
    return str(caught.value)


def count_scrypt(monkeypatch):
    """Count the scrypt computations from here on; returns the list they are noted in."""
    calls, real_scrypt = [], hashlib.scrypt

    def counting_scrypt(*args, **kwargs):
        calls.append(kwargs["n"])
        return real_scrypt(*args, **kwargs)

    monkeypatch.setattr(hashlib, "scrypt", counting_scrypt)
    return calls


# ----- the account store ----------------------------------------------------------
def test_set_and_verify_round_trip(tmp_path):
    accounts = store(tmp_path)
    assert not accounts.has("m03") and accounts.members() == []      # no file yet: no accounts
    accounts.set_password("m03", PASSWORD)
    accounts.set_password("m01", "another long password")
    assert accounts.verify("m03", PASSWORD)
    assert not accounts.verify("m03", WRONG)
    assert not accounts.verify("m03", "another long password")       # m01's, not m03's
    assert not accounts.verify("m09", PASSWORD)                      # no such account
    assert accounts.has("m03") and not accounts.has("m09")
    assert accounts.members() == ["m01", "m03"]
    assert store(tmp_path).verify("m03", PASSWORD)                   # it is on disk, not in memory

    accounts.set_password("m03", "a brand new password")             # replaces the old one
    assert accounts.verify("m03", "a brand new password") and not accounts.verify("m03", PASSWORD)
    assert accounts.verify("m01", "another long password")           # the others are untouched


def test_short_password_rejected(tmp_path):
    accounts = store(tmp_path)
    with pytest.raises(ValueError):
        accounts.set_password("m03", "nine char")                    # 9 characters
    assert not accounts.has("m03") and not accounts.path.exists()
    accounts.set_password("m03", "ten chars!")                       # 10 are enough
    assert accounts.verify("m03", "ten chars!")


def test_file_is_private_and_holds_no_plaintext(tmp_path):
    previous_umask = os.umask(0)             # so the modes below are the store's own doing
    try:
        accounts = AccountStore(tmp_path / "private" / "accounts.json", **CHEAP)
        accounts.set_password("m03", PASSWORD)
        accounts.set_password("m04", PASSWORD)
    finally:
        os.umask(previous_umask)
    assert stat.S_IMODE(accounts.path.stat().st_mode) == 0o600
    assert stat.S_IMODE(accounts.path.parent.stat().st_mode) == 0o700   # the store created it
    assert os.listdir(accounts.path.parent) == ["accounts.json"]        # no temporary file left

    text = accounts.path.read_text(encoding="utf-8")
    assert PASSWORD not in text and PASSWORD.encode().hex() not in text
    records = json.loads(text)
    assert set(records) == {"m03", "m04"}
    for record in records.values():
        assert set(record) == {"salt", "hash", "n", "r", "p"}
        assert len(bytes.fromhex(record["salt"])) == 16 and len(bytes.fromhex(record["hash"])) == 32
        assert (record["n"], record["r"], record["p"]) == (2**4, 1, 1)
    # the same password twice, yet nothing in the file says so
    assert records["m03"]["salt"] != records["m04"]["salt"]
    assert records["m03"]["hash"] != records["m04"]["hash"]


def test_rewriting_a_readable_file_makes_it_private(tmp_path):
    accounts = store(tmp_path)
    accounts.path.write_text("{}", encoding="utf-8")
    os.chmod(accounts.path, 0o644)
    accounts.set_password("m03", PASSWORD)
    assert stat.S_IMODE(accounts.path.stat().st_mode) == 0o600


def test_each_record_is_verified_with_its_own_parameters(tmp_path, monkeypatch):
    store(tmp_path, scrypt_n=2**4, scrypt_r=1, scrypt_p=1).set_password("m01", PASSWORD)
    stronger = store(tmp_path, scrypt_n=2**6, scrypt_r=2, scrypt_p=1)
    stronger.set_password("m02", PASSWORD)
    records = json.loads(stronger.path.read_text(encoding="utf-8"))
    assert (records["m01"]["n"], records["m02"]["n"]) == (2**4, 2**6)

    calls = count_scrypt(monkeypatch)
    assert stronger.verify("m01", PASSWORD) and stronger.verify("m02", PASSWORD)
    assert not stronger.verify("m01", WRONG)
    assert calls == [2**4, 2**6, 2**4]


def test_unknown_member_costs_one_scrypt_computation_too(tmp_path, monkeypatch):
    accounts = store(tmp_path)
    accounts.set_password("m03", PASSWORD)
    calls = count_scrypt(monkeypatch)
    assert accounts.verify("m03", PASSWORD) is True
    assert calls == [2**4]
    assert accounts.verify("m09", PASSWORD) is False
    assert calls == [2**4, 2**4]              # the dummy record, at the store's own parameters


def test_real_default_parameters_work(tmp_path):
    # The one test that pays for full-strength scrypt: n=2**15 with r=8 is over OpenSSL's
    # default memory limit, which the cheap parameters used everywhere else would not notice.
    accounts = AccountStore(tmp_path / "accounts.json")
    accounts.set_password("m01", PASSWORD)
    record = json.loads(accounts.path.read_text(encoding="utf-8"))["m01"]
    assert (record["n"], record["r"], record["p"]) == (2**15, 8, 1)
    assert accounts.verify("m01", PASSWORD)
    assert not accounts.verify("m09", PASSWORD)   # the dummy record needs the same memory


def test_a_file_that_is_not_a_store_lets_nobody_in(tmp_path):
    accounts = store(tmp_path)
    accounts.path.write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError):
        accounts.verify("m03", PASSWORD)


# ----- logging in -----------------------------------------------------------------
def test_login_gives_a_session(tmp_path):
    sessions, clock, _ = build(tmp_path)
    session = sessions.login("m03", PASSWORD)
    assert isinstance(session, Session)
    assert (session.member, session.created, session.last_seen) == ("m03", clock.now, clock.now)
    assert len(session.token) >= 43                                  # secrets.token_urlsafe(32)
    assert sessions.member_of(session.token) == "m03"
    assert session.token not in repr(session)

    other = sessions.login("m03", PASSWORD)                          # a second, separate session
    assert other.token != session.token
    # the table of live sessions is keyed by the digest of the token, never the token
    digests = {hashlib.sha256(s.token.encode()).hexdigest() for s in (session, other)}
    assert set(sessions._live) == digests


def test_wrong_password_and_unknown_member_get_the_same_answer(tmp_path):
    sessions, _, _ = build(tmp_path)
    assert refused(sessions, "m03", WRONG) == WRONG_CREDENTIALS
    assert refused(sessions, "m09", PASSWORD) == WRONG_CREDENTIALS
    assert refused(sessions, "", "") == WRONG_CREDENTIALS
    assert sessions._live == {}


def test_lockout_after_repeated_failures(tmp_path, monkeypatch):
    sessions, clock, _ = build(tmp_path)                             # the defaults: 5 and 300 s
    for _ in range(4):
        assert refused(sessions, "m03", WRONG) == WRONG_CREDENTIALS
        clock.advance(10)
    assert refused(sessions, "m03", WRONG) == WRONG_CREDENTIALS      # the fifth: lockout begins

    calls = count_scrypt(monkeypatch)
    assert refused(sessions, "m03", PASSWORD) == LOCKED_OUT          # even the right password
    clock.advance(299)
    assert refused(sessions, "m03", PASSWORD) == LOCKED_OUT
    assert calls == []                                               # refused without checking
    assert refused(sessions, "m09", PASSWORD) == WRONG_CREDENTIALS   # other ids are not affected

    clock.advance(1)                                                 # 300 s after the fifth
    assert sessions.member_of(sessions.login("m03", PASSWORD).token) == "m03"


def test_counting_starts_afresh_after_a_lockout(tmp_path):
    sessions, clock, _ = build(tmp_path, max_failures=3, lockout_seconds=60)
    for _ in range(3):
        refused(sessions, "m03", WRONG)
    assert refused(sessions, "m03", WRONG) == LOCKED_OUT
    clock.advance(60)
    for _ in range(3):                                               # three more tries, not one
        assert refused(sessions, "m03", WRONG) == WRONG_CREDENTIALS
    assert refused(sessions, "m03", PASSWORD) == LOCKED_OUT


def test_unknown_ids_are_locked_out_like_real_ones(tmp_path):
    sessions, _, _ = build(tmp_path, max_failures=3)
    for _ in range(3):
        assert refused(sessions, "m09", WRONG) == WRONG_CREDENTIALS
    assert refused(sessions, "m09", WRONG) == LOCKED_OUT             # so a lockout names nobody
    assert sessions.login("m03", PASSWORD).member == "m03"


def test_success_resets_the_failure_count(tmp_path):
    sessions, _, _ = build(tmp_path, max_failures=3)
    for _ in range(4):                                               # 8 failures, never 3 in a row
        refused(sessions, "m03", WRONG)
        refused(sessions, "m03", WRONG)
        sessions.login("m03", PASSWORD)
    assert refused(sessions, "m03", WRONG) == WRONG_CREDENTIALS


def test_account_outside_the_lab_cannot_log_in(tmp_path):
    accounts = store(tmp_path)
    accounts.set_password("m03", PASSWORD)
    accounts.set_password("m99", PASSWORD)                           # an account, but no member
    audit = FakeAudit()
    sessions = Sessions(accounts, audit, FakeClock(), valid_members={"m01", "m03"})
    assert refused(sessions, "m99", PASSWORD) == WRONG_CREDENTIALS
    assert sessions.login("m03", PASSWORD).member == "m03"
    assert audit.events() == [("m99", "login-failed"), ("m03", "login")]
    assert Sessions(accounts).login("m99", PASSWORD).member == "m99"  # no set given: no check


# ----- using and ending a session ---------------------------------------------------
def test_idle_expiry(tmp_path):
    sessions, clock, _ = build(tmp_path)                             # the default: 900 s idle
    token = sessions.login("m03", PASSWORD).token
    for _ in range(3):                                               # each use starts the wait anew
        clock.advance(900)
        assert sessions.member_of(token) == "m03"
    assert sessions._live[hashlib.sha256(token.encode()).hexdigest()].last_seen == clock.now
    clock.advance(901)
    with pytest.raises(AuthError, match="^session expired$"):
        sessions.member_of(token)
    with pytest.raises(AuthError, match="^no such session$"):        # it was dropped
        sessions.member_of(token)


def test_absolute_lifetime_expiry(tmp_path):
    sessions, clock, audit = build(tmp_path)                         # the default: 8 hours
    token = sessions.login("m03", PASSWORD).token
    for _ in range(48):                                              # in use every ten minutes
        clock.advance(600)
        assert sessions.member_of(token) == "m03"
    clock.advance(1)                                                 # 8 h and 1 s after the login
    with pytest.raises(AuthError, match="^session expired$"):
        sessions.member_of(token)
    assert audit.events()[-1] == ("m03", "expired")
    with pytest.raises(AuthError, match="^no such session$"):
        sessions.member_of(token)


def test_logout(tmp_path):
    sessions, _, audit = build(tmp_path)
    first, second = sessions.login("m03", PASSWORD), sessions.login("m03", PASSWORD)
    assert sessions.logout(first.token) is None
    with pytest.raises(AuthError, match="^no such session$"):
        sessions.member_of(first.token)
    assert sessions.member_of(second.token) == "m03"                 # only that session ended
    sessions.logout(first.token)                                     # again: nothing happens
    sessions.logout("never issued")
    assert audit.events() == [("m03", "login"), ("m03", "login"), ("m03", "logout")]


def test_logout_of_a_session_that_had_run_out_is_logged_as_expired(tmp_path):
    sessions, clock, audit = build(tmp_path)
    token = sessions.login("m03", PASSWORD).token
    clock.advance(901)
    sessions.logout(token)
    assert audit.events() == [("m03", "login"), ("m03", "expired")]
    with pytest.raises(AuthError, match="^no such session$"):
        sessions.member_of(token)


def test_unknown_token(tmp_path):
    sessions, _, audit = build(tmp_path)
    token = sessions.login("m03", PASSWORD).token
    for guess in ("", "nonsense", token[:-1], token + "x", "\udcff", token.swapcase()):
        with pytest.raises(AuthError, match="^no such session$"):
            sessions.member_of(guess)
    assert sessions.member_of(token) == "m03"                        # the guesses cost it nothing
    assert audit.events() == [("m03", "login")]


# ----- the audit log ----------------------------------------------------------------
def test_audit_log_gets_every_outcome_and_no_secret(tmp_path, capsys):
    sessions, clock, audit = build(tmp_path, max_failures=2, lockout_seconds=60)
    first = sessions.login("m03", PASSWORD)
    sessions.logout(first.token)
    refused(sessions, "m03", WRONG)
    refused(sessions, "m03", WRONG)                                  # the lockout begins
    refused(sessions, "m03", PASSWORD)
    clock.advance(60)
    second = sessions.login("m03", PASSWORD)
    clock.advance(901)
    with pytest.raises(AuthError):
        sessions.member_of(second.token)

    assert audit.events() == [
        ("m03", "login"), ("m03", "logout"), ("m03", "login-failed"), ("m03", "login-failed"),
        ("m03", "locked-out"), ("m03", "login"), ("m03", "expired"),
    ]
    assert {event for _, event in audit.events()} == EVENTS
    assert all(isinstance(detail, str) for _, _, detail in audit.calls)

    record = json.loads(sessions.accounts.path.read_text(encoding="utf-8"))["m03"]
    secrets_ = [PASSWORD, WRONG, record["hash"], record["salt"]]
    for token in (first.token, second.token):
        secrets_ += [token, hashlib.sha256(token.encode()).hexdigest()]
    logged = "\n".join(text for call in audit.calls for text in call)
    for secret in secrets_:
        assert secret not in logged
    assert capsys.readouterr() == ("", "")                           # and nothing was printed


def test_hostile_member_id_is_cleaned_before_it_is_logged(tmp_path):
    sessions, _, audit = build(tmp_path, max_failures=2)
    hostile = "m03\n" + "x" * 200
    assert refused(sessions, hostile, PASSWORD) == WRONG_CREDENTIALS
    assert refused(sessions, hostile, PASSWORD) == WRONG_CREDENTIALS
    assert refused(sessions, hostile, PASSWORD) == LOCKED_OUT
    cleaned = "m03?" + "x" * 28
    assert audit.events() == [
        (cleaned, "login-failed"), (cleaned, "login-failed"), (cleaned, "locked-out")]
    assert sessions.login("m03", PASSWORD).member == "m03"           # the real m03 is not locked

    others = ['{"type":"auth","member":"m01","event":"login"}', "\x1b[2J\r\n", "né 한글\t ",
              "\udcff\x00", " " * 500, "A" * 33]
    for typed in others:
        refused(sessions, typed, PASSWORD)
    for member, _, detail in audit.calls:
        assert len(member) <= 32 and re.fullmatch(r"[A-Za-z0-9_.@?-]*", member)
        assert "\n" not in detail and "x" * 10 not in detail
    assert audit.calls[-1][0] == "A" * 32
    assert audit.calls[-6][0] == "??type???auth???member???m01???e"

    refused(sessions, "kim.j_2@lab-x", PASSWORD)                     # the allowed characters stay
    assert audit.calls[-1][0] == "kim.j_2@lab-x"


def test_no_audit_log_is_needed(tmp_path):
    accounts = store(tmp_path)
    accounts.set_password("m03", PASSWORD)
    sessions = Sessions(accounts)
    assert (sessions.max_failures, sessions.lockout_seconds) == (5, 300)
    assert (sessions.idle_seconds, sessions.lifetime_seconds) == (900, 8 * 3600)
    assert refused(sessions, "m03", WRONG) == WRONG_CREDENTIALS
    token = sessions.login("m03", PASSWORD).token                    # on the real clock
    assert sessions.member_of(token) == "m03"
    sessions.logout(token)
    with pytest.raises(AuthError, match="^no such session$"):
        sessions.member_of(token)
