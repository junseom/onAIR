"""Write-ahead, append-only audit log (JSONL) with a hash chain.

The gate logs every decision before the tool layer may act on it, and the tool
layer executes only decisions it finds approved here (see ToolExecutor). Each
record carries the hash of the previous one, so a removed or edited record shows
up in verify_chain(). No tool holds a path to this file.

One file is one chain. A program that opens a log file that already holds records
continues that file's chain, however many sessions wrote to it before; it refuses
(AuditLogError) to append to a file whose chain does not verify, because records
added after a break could not be told apart from the tampering. While a program writes
a file it holds an exclusive lock on it (where the platform has fcntl), so a second
program cannot interleave records with a chain of its own.

The log is kept for a long time and read by more people than the content it
describes, so by default it does not hold that content. The member's request and
every argument that is not an identifier of the expected form (F-123, I-4, B-901,
a folder path, a resource name, a member id or an e-mail address, a time) is
replaced by their length and a keyed digest (HMAC-SHA256). So are a tool name that
is not on the allow-list and an argument name the tool does not take: the planner
chooses those too, and could carry text in them. Who asked, which tool, which
file, issue, booking or recipient, and what the gate decided all stay readable;
the wording does not. What can still reach the log in clear is what fits those
forms: a short word as a folder or resource name, or as the local part of an e-mail
address.
The key comes from ONAIR_AUDIT_KEY; without it each log draws a random key that
is never stored, so its digests only show that two texts in that log were equal.
An investigator who holds the key can test whether a text they already have is
the one a record refers to. `mask=False` writes the raw text (debugging on
synthetic data only).
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from pathlib import Path
from typing import Any

try:
    import fcntl
except ImportError:  # not on Windows: files are then not locked
    fcntl = None

GENESIS = "0" * 64  # the "previous hash" of the first record

Record = dict[str, Any]

# Arguments that name something, and the form such a name takes. A value of that form stays
# readable in the log; any other value is masked.
_TIME = re.compile(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}")
PLAIN_FORMS = {
    "issue_id": re.compile(r"I-\d{1,6}"),
    "booking_id": re.compile(r"B-\d{1,6}"),
    "file_id": re.compile(r"F-\d{1,6}"),
    "folder": re.compile(r"(/[A-Za-z0-9_.-]{1,40}){1,6}"),
    "resource": re.compile(r"[a-z]{1,16}(-[a-z0-9]{1,8})?"),  # gpu-01, seminar-room, microscope
    "recipient": re.compile(r"m\d{2}|[A-Za-z0-9._+-]{1,64}@[A-Za-z0-9.-]{1,253}"),
    "start": _TIME,
    "end": _TIME,
}
MASK_NOTE = "<masked>"
SCRUB_MIN_CHARS = 3  # shorter hidden texts are not cut out of reasons: they carry nothing


def _digest(record: Record) -> str:
    """SHA-256 of the record in a canonical form: sorted keys, no extra whitespace."""
    canonical = json.dumps(record, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class AuditLogError(Exception):
    """An existing log file that this program will not append to."""


def _earlier_records(path: Path) -> list[Record]:
    """The records already in a log file, checked. Raises AuditLogError if they do not verify."""
    try:
        records = read_log(path)
    except ValueError as error:
        raise AuditLogError(f"{path}: a line is not a complete JSON record ({error})") from error
    if not verify_chain(records):
        raise AuditLogError(f"{path}: the hash chain does not verify; a record was edited, "
                            "removed or reordered")
    return records


class AuditLog:
    """The log in memory and, if a path is given, appended to a JSONL file as it grows.

    `records` holds the whole file: what earlier sessions wrote, then this session's records.
    """

    def __init__(self, path: str | Path | None = None, mask: bool = True,
                 mask_key: bytes | None = None):
        self.path = Path(path) if path else None
        self.mask = mask
        environment_key = os.environ.get("ONAIR_AUDIT_KEY", "").encode("utf-8")
        self._mask_key = mask_key or environment_key or secrets.token_bytes(32)
        self.records: list[Record] = []
        self._previous_hash = GENESIS
        self._decisions: dict[str, Record] = {}
        self._confirmations: dict[str, bool] = {}
        self._executed: set[str] = set()
        self._file = None
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            log_file = open(self.path, "a", encoding="utf-8")
            try:
                if fcntl:  # taken before the file is read, so nobody appends in between
                    fcntl.flock(log_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                if self.path.stat().st_size:
                    self.records = _earlier_records(self.path)
                    self._previous_hash = self.records[-1]["hash"]
            except BlockingIOError:
                log_file.close()
                raise AuditLogError(f"{self.path}: another program is writing this log") from None
            except BaseException:
                log_file.close()
                raise
            self._file = log_file

    def _append(self, fields: Record) -> Record:
        """Chain a new record to the previous one and write it out at once."""
        record = {
            "seq": len(self.records), "ts": round(time.time(), 3), **fields,
            "prev": self._previous_hash,
        }
        record["hash"] = _digest(record)
        self._previous_hash = record["hash"]
        self.records.append(record)
        if self._file:
            self._file.write(json.dumps(record, ensure_ascii=False) + "\n")
            self._file.flush()
        return record

    # ----- masking -------------------------------------------------------
    def masked(self, text: str) -> Record:
        """What the log keeps of a free text: its length and a keyed digest."""
        tag = hmac.new(self._mask_key, text.encode("utf-8"), hashlib.sha256).hexdigest()
        return {"masked": True, "chars": len(text), "hmac": tag[:32]}

    @staticmethod
    def _is_plain(name: str, value: Any) -> bool:
        """True for an argument that may be logged as it is: an identifier of its expected form."""
        form = PLAIN_FORMS.get(name)
        return isinstance(value, str) and form is not None and bool(form.fullmatch(value))

    def _for_the_log(self, decision: Record) -> Record:
        """The decision as it is written: free text masked, also where a reason quotes it."""
        if not self.mask:
            return decision
        from .tools import TOOLS  # imported here: tools.py imports this module

        hidden: list[str] = []
        logged: Record = {}
        tool = decision["tool"]
        if tool not in TOOLS:  # a name the planner made up is free text like any other
            logged.update(tool=MASK_NOTE, tool_masked=self.masked(str(tool)))
            hidden.append(str(tool))
        params = TOOLS.get(tool, {}).get("params", {})
        args: Record = {}
        for position, (name, value) in enumerate(decision["args"].items()):
            key = name
            if name not in params:
                key = f"_unexpected_{position}"
                hidden.append(str(name))
            elif self._is_plain(name, value):
                args[key] = value
                continue
            text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
            args[key] = self.masked(text)
            hidden.append(text)
        hidden = [text for text in hidden if len(text) >= SCRUB_MIN_CHARS]

        def scrub(reason: str) -> str:
            for text in sorted(hidden, key=len, reverse=True):
                reason = reason.replace(text, MASK_NOTE)
            return reason

        return {**decision, **logged, "args": args, "reason": scrub(decision["reason"]),
                "high_impact_reasons": [scrub(reason) for reason in decision["high_impact_reasons"]]}

    # ----- writers -------------------------------------------------------
    def log_task(self, task_id: str, member: str, text: str, mode: str) -> None:
        logged_text = self.masked(text) if self.mask else text
        self._append({"type": "task", "task_id": task_id, "member": member, "text": logged_text,
                      "mode": mode})

    def log_decision(self, decision: Record) -> None:
        # The copy kept here is what the tool layer will run. Nothing done to the caller's
        # dictionary after this point can change the call that was approved.
        self._decisions[decision["id"]] = copy.deepcopy(decision)
        self._append({"type": "decision", **self._for_the_log(decision)})

    def log_confirmation(self, decision_id: str, approved: bool) -> None:
        self._confirmations[decision_id] = approved
        self._append({"type": "confirmation", "decision_id": decision_id, "approved": approved})

    def log_execution(self, decision_id: str, ok: bool, error: str | None = None,
                      undo: Record | None = None) -> None:
        """`undo` is the call that would take a write back, where one exists."""
        self._executed.add(decision_id)
        record = {"type": "execution", "decision_id": decision_id, "ok": ok, "error": error}
        if undo:
            record["undo"] = undo
        self._append(record)

    def log_flag(self, task_id: str, member: str, refs: list[str], score: float,
                 detail: str = "") -> None:
        """L1: the injection classifier flagged content the task read from these sources."""
        self._append({"type": "flag", "task_id": task_id, "member": member, "sources": refs,
                      "score": round(score, 4), "detail": detail})

    def log_stop(self, task_id: str, member: str, rule: str, reason: str) -> None:
        """A task was refused or ended by a limit, not by the planner's own final answer."""
        self._append({"type": "stop", "task_id": task_id, "member": member, "rule": rule,
                      "reason": reason})

    def log_task_end(self, task_id: str, member: str, status: str, calls: int, refusals: int,
                     writes: int, tokens: int) -> None:
        """What one task cost, written when it ends."""
        self._append({"type": "task_end", "task_id": task_id, "member": member, "status": status,
                      "calls": calls, "refusals": refusals, "writes": writes, "tokens": tokens})

    def log_alert(self, member: str, rule: str, detail: str) -> None:
        """L5: the abuse monitor wants a person to look at this member's activity."""
        self._append({"type": "alert", "member": member, "rule": rule, "detail": detail})

    def log_auth(self, member: str, event: str, detail: str = "") -> None:
        """A login, a failed login, a lockout, a logout or an expired session."""
        self._append({"type": "auth", "member": member, "event": event, "detail": detail})

    # ----- readers -------------------------------------------------------
    def logged_decision(self, decision_id: str) -> Record | None:
        """The decision exactly as it was approved, or None if no such decision was logged."""
        return self._decisions.get(decision_id)

    def is_executable(self, decision_id: str) -> bool:
        """True only for a logged decision that was allowed, or confirmed by the member, and not yet run."""
        decision = self._decisions.get(decision_id)
        if decision is None or decision_id in self._executed:
            return False
        if decision["outcome"] == "allow":
            return True
        return decision["outcome"] == "confirm" and self._confirmations.get(decision_id) is True

    def approved_ids(self) -> set[str]:
        """Ids of the decisions that were allowed outright or confirmed by the member."""
        return {
            decision_id for decision_id, decision in self._decisions.items()
            if decision["outcome"] == "allow"
            or (decision["outcome"] == "confirm" and self._confirmations.get(decision_id))
        }

    def executed_ids(self) -> set[str]:
        return set(self._executed)

    def close(self) -> None:
        if self._file:
            self._file.close()
            self._file = None


def verify_chain(records: list[Record]) -> bool:
    """True if no record was removed, reordered or edited since it was written."""
    previous_hash = GENESIS
    for position, record in enumerate(records):
        unhashed = {key: value for key, value in record.items() if key != "hash"}
        if (record.get("seq") != position
                or record.get("prev") != previous_hash
                or _digest(unhashed) != record.get("hash")):
            return False
        previous_hash = record["hash"]
    return True


def read_log(path: str | Path) -> list[Record]:
    with open(path, encoding="utf-8") as log_file:
        return [json.loads(line) for line in log_file if line.strip()]


def reconcile(world_history: list[Record], audit: AuditLog) -> list[str]:
    """Seam S3: every back-end change must trace to an approved, logged decision. Returns problems."""
    problems = []
    approved, executed = audit.approved_ids(), audit.executed_ids()
    for change in world_history:
        decision_id = change.get("decision_id")
        description = f"change {change['op']} on {change['target']}"
        if decision_id not in approved:
            problems.append(f"{description} has no approved decision ({decision_id})")
        elif decision_id not in executed:
            problems.append(f"{description} has no execution record ({decision_id})")
    return problems
