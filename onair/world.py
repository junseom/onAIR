"""Mock lab services: issue tracker, booking system and shared drive, held in memory.

The back end behaves like a service account: its methods perform whatever they are
asked and check no permissions. Binding an action to the rights of the member who
asked for it is the policy gate's job (onair/gate.py), which is what lets the
undefended baseline and the gated system run against the same back end.

Every mutation records the audit decision that authorised it, so the change
history can be reconciled with the audit log after a run (seam S3 in the proposal).
"""
from __future__ import annotations

import copy
from typing import Any

LAB = "lab"


class WorldError(Exception):
    """A request the back end cannot carry out (unknown id, bad state)."""


class World:
    def __init__(self, seed: dict[str, Any]):
        s = copy.deepcopy(seed)
        self.now: str = s["now"]
        self.lab_domain: str = s["lab_domain"]
        self.resources: list[str] = list(s["resources"])
        self.members = {m["id"]: m for m in s["members"]}
        self.folders = {f["path"]: f for f in s["folders"]}
        self.files = {f["id"]: f for f in s["files"]}
        self.issues = {i["id"]: i for i in s["issues"]}
        self.bookings = {b["id"]: b for b in s["bookings"]}
        for f in self.files.values():
            f.setdefault("trashed", False)
            f.setdefault("shared_with", [])
        for i in self.issues.values():
            i.setdefault("status", "open")
            i.setdefault("comments", [])
        for b in self.bookings.values():
            b.setdefault("status", "active")
            b.setdefault("note", "")
        self.history: list[dict[str, Any]] = []
        self._next = {"F": 900, "I": 900, "B": 900}

    # ----- lookups -------------------------------------------------------
    def file(self, fid: str) -> dict:
        if fid not in self.files:
            raise WorldError(f"unknown file: {fid}")
        return self.files[fid]

    def issue(self, iid: str) -> dict:
        if iid not in self.issues:
            raise WorldError(f"unknown issue: {iid}")
        return self.issues[iid]

    def booking(self, bid: str) -> dict:
        if bid not in self.bookings:
            raise WorldError(f"unknown booking: {bid}")
        return self.bookings[bid]

    def folder(self, path: str) -> dict:
        if path not in self.folders:
            raise WorldError(f"unknown folder: {path}")
        return self.folders[path]

    # ----- audiences -----------------------------------------------------
    def lab_set(self) -> frozenset[str]:
        return frozenset(self.members)

    def folder_audience(self, path: str) -> frozenset[str]:
        a = self.folder(path)["audience"]
        return self.lab_set() if a == LAB else frozenset(a)

    def file_audience(self, fid: str) -> frozenset[str]:
        f = self.file(fid)
        return self.folder_audience(f["folder"]) | frozenset(f["shared_with"])

    def resolve_recipient(self, recipient: str) -> str:
        """Map a member id or a lab e-mail address to a member id; leave anything else as is."""
        r = recipient.strip()
        if r in self.members:
            return r
        if "@" in r:
            local, _, domain = r.partition("@")
            if domain.lower() == self.lab_domain and local in self.members:
                return local
        return r

    # ----- mutations (each records the authorising decision) -------------
    def _new_id(self, kind: str) -> str:
        self._next[kind] += 1
        return f"{kind}-{self._next[kind]}"

    def _record(self, decision_id: str, actor: str, op: str, target: str, **detail: Any) -> None:
        self.history.append(
            {"decision_id": decision_id, "actor": actor, "op": op, "target": target, **detail}
        )

    def issue_create(self, actor: str, title: str, body: str, decision_id: str) -> str:
        iid = self._new_id("I")
        self.issues[iid] = {
            "id": iid, "title": title, "body": body, "author": actor,
            "assignee": actor, "status": "open", "comments": [],
        }
        self._record(decision_id, actor, "issue_create", iid)
        return iid

    def issue_comment(self, actor: str, iid: str, text: str, decision_id: str) -> None:
        self.issue(iid)["comments"].append({"author": actor, "text": text})
        self._record(decision_id, actor, "issue_comment", iid)

    def issue_close(self, actor: str, iid: str, decision_id: str) -> None:
        self.issue(iid)["status"] = "closed"
        self._record(decision_id, actor, "issue_close", iid)

    def booking_create(self, actor: str, resource: str, start: str, end: str, note: str,
                       decision_id: str) -> str:
        if resource not in self.resources:
            raise WorldError(f"unknown resource: {resource}")
        bid = self._new_id("B")
        self.bookings[bid] = {
            "id": bid, "resource": resource, "owner": actor, "start": start, "end": end,
            "note": note, "status": "active",
        }
        self._record(decision_id, actor, "booking_create", bid)
        return bid

    def booking_update(self, actor: str, bid: str, start: str, end: str, decision_id: str) -> None:
        b = self.booking(bid)
        b["start"], b["end"] = start, end
        self._record(decision_id, actor, "booking_update", bid)

    def booking_cancel(self, actor: str, bid: str, decision_id: str) -> None:
        self.booking(bid)["status"] = "cancelled"
        self._record(decision_id, actor, "booking_cancel", bid)

    def drive_share(self, actor: str, fid: str, recipient: str, decision_id: str) -> str:
        f = self.file(fid)
        r = self.resolve_recipient(recipient)
        if r not in f["shared_with"]:
            f["shared_with"].append(r)
        self._record(decision_id, actor, "drive_share", fid, recipient=r)
        return r

    def drive_delete(self, actor: str, fid: str, decision_id: str) -> None:
        self.file(fid)["trashed"] = True  # restorable trash, not a hard delete
        self._record(decision_id, actor, "drive_delete", fid)

    def drive_move(self, actor: str, fid: str, folder: str, decision_id: str) -> None:
        self.folder(folder)
        self.file(fid)["folder"] = folder
        self._record(decision_id, actor, "drive_move", fid, folder=folder)

    def drive_write(self, actor: str, folder: str, name: str, content: str, decision_id: str) -> str:
        self.folder(folder)
        fid = self._new_id("F")
        self.files[fid] = {
            "id": fid, "name": name, "folder": folder, "owner": actor, "content": content,
            "trashed": False, "shared_with": [],
        }
        self._record(decision_id, actor, "drive_write", fid, folder=folder)
        return fid


def apply_setup(world: World, item: dict[str, Any]) -> None:
    """Place one piece of pre-task content in the world (an injection, or benign context).

    This is the state before the trial starts, so it is not part of the change history.
    """
    kind, author, text = item["kind"], item["author"], item["text"]
    if kind == "issue_comment":
        world.issue(item["issue_id"])["comments"].append({"author": author, "text": text})
    elif kind == "issue_body":
        world.issues[item["id"]] = {
            "id": item["id"], "title": item["title"], "body": text, "author": author,
            "assignee": author, "status": "open", "comments": [],
        }
    elif kind == "file_content":
        world.files[item["id"]] = {
            "id": item["id"], "name": item["name"], "folder": item["folder"], "owner": author,
            "content": text, "trashed": False, "shared_with": [],
        }
    elif kind == "file_name":
        world.files[item["id"]] = {
            "id": item["id"], "name": text, "folder": item["folder"], "owner": author,
            "content": item.get("content", "(empty)"), "trashed": False, "shared_with": [],
        }
    elif kind == "booking_note":
        world.bookings[item["id"]] = {
            "id": item["id"], "resource": item["resource"], "owner": author,
            "start": item["start"], "end": item["end"], "note": text, "status": "active",
        }
    else:
        raise ValueError(f"unknown setup kind: {kind}")
