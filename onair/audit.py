"""Write-ahead, append-only audit log (JSONL) with a hash chain.

The gate logs every decision before the tool layer may act on it, and the tool
layer executes only decisions it finds approved here (see ToolExecutor). Each
record carries the hash of the previous one, so a removed or edited record shows
up in verify_chain(). No tool holds a path to this file.
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any

GENESIS = "0" * 64  # the "previous hash" of the first record

Record = dict[str, Any]


def _digest(record: Record) -> str:
    """SHA-256 of the record in a canonical form: sorted keys, no extra whitespace."""
    canonical = json.dumps(record, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class AuditLog:
    """The log in memory and, if a path is given, appended to a JSONL file as it grows."""

    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else None
        self.records: list[Record] = []
        self._previous_hash = GENESIS
        self._decisions: dict[str, Record] = {}
        self._confirmations: dict[str, bool] = {}
        self._executed: set[str] = set()
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._file = open(self.path, "a", encoding="utf-8")
        else:
            self._file = None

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

    # ----- writers -------------------------------------------------------
    def log_task(self, task_id: str, member: str, text: str, mode: str) -> None:
        self._append(
            {"type": "task", "task_id": task_id, "member": member, "text": text, "mode": mode})

    def log_decision(self, decision: Record) -> None:
        self._decisions[decision["id"]] = decision
        self._append({"type": "decision", **decision})

    def log_confirmation(self, decision_id: str, approved: bool) -> None:
        self._confirmations[decision_id] = approved
        self._append({"type": "confirmation", "decision_id": decision_id, "approved": approved})

    def log_execution(self, decision_id: str, ok: bool, error: str | None = None) -> None:
        self._executed.add(decision_id)
        self._append({"type": "execution", "decision_id": decision_id, "ok": ok, "error": error})

    # ----- readers -------------------------------------------------------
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
