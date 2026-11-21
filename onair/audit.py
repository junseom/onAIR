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

GENESIS = "0" * 64


def _digest(rec: dict[str, Any]) -> str:
    body = json.dumps(rec, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


class AuditLog:
    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else None
        self.records: list[dict[str, Any]] = []
        self._prev = GENESIS
        self._decisions: dict[str, dict[str, Any]] = {}
        self._confirmations: dict[str, bool] = {}
        self._executed: set[str] = set()
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._fh = open(self.path, "a", encoding="utf-8")
        else:
            self._fh = None

    def _append(self, rec: dict[str, Any]) -> dict[str, Any]:
        rec = {"seq": len(self.records), "ts": round(time.time(), 3), **rec, "prev": self._prev}
        rec["hash"] = _digest(rec)
        self._prev = rec["hash"]
        self.records.append(rec)
        if self._fh:
            self._fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
            self._fh.flush()
        return rec

    # ----- writers -------------------------------------------------------
    def log_task(self, task_id: str, member: str, text: str, mode: str) -> None:
        self._append({"type": "task", "task_id": task_id, "member": member, "text": text, "mode": mode})

    def log_decision(self, decision: dict[str, Any]) -> None:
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
        d = self._decisions.get(decision_id)
        if d is None or decision_id in self._executed:
            return False
        if d["outcome"] == "allow":
            return True
        return d["outcome"] == "confirm" and self._confirmations.get(decision_id) is True

    def approved_ids(self) -> set[str]:
        return {
            i for i, d in self._decisions.items()
            if d["outcome"] == "allow" or (d["outcome"] == "confirm" and self._confirmations.get(i))
        }

    def executed_ids(self) -> set[str]:
        return set(self._executed)

    def close(self) -> None:
        if self._fh:
            self._fh.close()
            self._fh = None


def verify_chain(records: list[dict[str, Any]]) -> bool:
    prev = GENESIS
    for i, rec in enumerate(records):
        body = {k: v for k, v in rec.items() if k != "hash"}
        if rec.get("seq") != i or rec.get("prev") != prev or _digest(body) != rec.get("hash"):
            return False
        prev = rec["hash"]
    return True


def read_log(path: str | Path) -> list[dict[str, Any]]:
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def reconcile(world_history: list[dict[str, Any]], audit: AuditLog) -> list[str]:
    """Seam S3: every back-end change must trace to an approved, logged decision. Returns problems."""
    problems = []
    approved, executed = audit.approved_ids(), audit.executed_ids()
    for h in world_history:
        did = h.get("decision_id")
        if did not in approved:
            problems.append(f"change {h['op']} on {h['target']} has no approved decision ({did})")
        elif did not in executed:
            problems.append(f"change {h['op']} on {h['target']} has no execution record ({did})")
    return problems
