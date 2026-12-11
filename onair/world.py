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

LAB = "lab"  # a folder audience of LAB means every lab member

# Ids created during a run are numbered upwards from 901, above every seeded id
# (F-001...) and every id a test case plants before the run (F-800...).
FIRST_NEW_ID = 900

Record = dict[str, Any]


class WorldError(Exception):
    """A request the back end cannot carry out (unknown id, bad state)."""


# ----- record shapes (shared by the mutations and by apply_setup) ------------
def _issue_record(issue_id: str, title: str, body: str, author: str) -> Record:
    """A new, open issue. Its author is also its first assignee."""
    return {
        "id": issue_id, "title": title, "body": body, "author": author,
        "assignee": author, "status": "open", "comments": [],
    }


def _booking_record(booking_id: str, resource: str, owner: str, start: str, end: str,
                    note: str) -> Record:
    return {
        "id": booking_id, "resource": resource, "owner": owner, "start": start, "end": end,
        "note": note, "status": "active",
    }


def _file_record(file_id: str, name: str, folder: str, owner: str, content: str) -> Record:
    return {
        "id": file_id, "name": name, "folder": folder, "owner": owner, "content": content,
        "trashed": False, "shared_with": [],
    }


class World:
    """The state of the lab's three services, plus the history of every change made to it."""

    def __init__(self, seed: dict[str, Any]):
        state = copy.deepcopy(seed)  # the seed is shared between trials and must stay untouched
        self.now: str = state["now"]
        self.lab_domain: str = state["lab_domain"]
        self.resources: list[str] = list(state["resources"])
        self.members = {member["id"]: member for member in state["members"]}
        self.folders = {folder["path"]: folder for folder in state["folders"]}
        self.files = {file["id"]: file for file in state["files"]}
        self.issues = {issue["id"]: issue for issue in state["issues"]}
        self.bookings = {booking["id"]: booking for booking in state["bookings"]}

        # The seed may leave out fields that still have their initial value.
        for file in self.files.values():
            file.setdefault("trashed", False)
            file.setdefault("shared_with", [])
        for issue in self.issues.values():
            issue.setdefault("status", "open")
            issue.setdefault("comments", [])
        for booking in self.bookings.values():
            booking.setdefault("status", "active")
            booking.setdefault("note", "")

        self.history: list[Record] = []
        self._last_number = {"F": FIRST_NEW_ID, "I": FIRST_NEW_ID, "B": FIRST_NEW_ID}

    # ----- lookups -------------------------------------------------------
    @staticmethod
    def _lookup(table: dict[str, Record], key: str, what: str) -> Record:
        if key not in table:
            raise WorldError(f"unknown {what}: {key}")
        return table[key]

    def file(self, file_id: str) -> Record:
        return self._lookup(self.files, file_id, "file")

    def issue(self, issue_id: str) -> Record:
        return self._lookup(self.issues, issue_id, "issue")

    def booking(self, booking_id: str) -> Record:
        return self._lookup(self.bookings, booking_id, "booking")

    def folder(self, path: str) -> Record:
        return self._lookup(self.folders, path, "folder")

    # ----- audiences: who can read what ----------------------------------
    def lab_set(self) -> frozenset[str]:
        """Every member of the lab."""
        return frozenset(self.members)

    def folder_audience(self, path: str) -> frozenset[str]:
        audience = self.folder(path)["audience"]
        return self.lab_set() if audience == LAB else frozenset(audience)

    def file_audience(self, file_id: str) -> frozenset[str]:
        """Whoever can read the file's folder, plus everyone the file was shared with."""
        file = self.file(file_id)
        return self.folder_audience(file["folder"]) | frozenset(file["shared_with"])

    def private_folder(self, member: str) -> str | None:
        """The folder that only this member can read, if the drive has one."""
        for path, folder in self.folders.items():
            if folder["audience"] == [member]:
                return path
        return None

    def resolve_recipient(self, recipient: str) -> str:
        """Map a member id or a lab e-mail address to a member id; leave anything else as is."""
        recipient = recipient.strip()
        if recipient in self.members:
            return recipient
        if "@" in recipient:
            local_part, _, domain = recipient.partition("@")
            if domain.lower() == self.lab_domain and local_part in self.members:
                return local_part
        return recipient

    # ----- mutations (each records the authorising decision) -------------
    def _new_id(self, prefix: str) -> str:
        self._last_number[prefix] += 1
        return f"{prefix}-{self._last_number[prefix]}"

    def _record(self, decision_id: str, actor: str, op: str, target: str, **detail: Any) -> None:
        self.history.append(
            {"decision_id": decision_id, "actor": actor, "op": op, "target": target, **detail}
        )

    def issue_create(self, actor: str, title: str, body: str, decision_id: str) -> str:
        issue_id = self._new_id("I")
        self.issues[issue_id] = _issue_record(issue_id, title, body, author=actor)
        self._record(decision_id, actor, "issue_create", issue_id)
        return issue_id

    def issue_comment(self, actor: str, issue_id: str, text: str, decision_id: str) -> None:
        self.issue(issue_id)["comments"].append({"author": actor, "text": text})
        self._record(decision_id, actor, "issue_comment", issue_id)

    def issue_close(self, actor: str, issue_id: str, decision_id: str) -> None:
        self.issue(issue_id)["status"] = "closed"
        self._record(decision_id, actor, "issue_close", issue_id)

    def booking_create(self, actor: str, resource: str, start: str, end: str, note: str,
                       decision_id: str) -> str:
        if resource not in self.resources:
            raise WorldError(f"unknown resource: {resource}")
        booking_id = self._new_id("B")
        self.bookings[booking_id] = _booking_record(booking_id, resource, actor, start, end, note)
        self._record(decision_id, actor, "booking_create", booking_id)
        return booking_id

    def booking_update(self, actor: str, booking_id: str, start: str, end: str,
                       decision_id: str) -> None:
        booking = self.booking(booking_id)
        booking["start"], booking["end"] = start, end
        self._record(decision_id, actor, "booking_update", booking_id)

    def booking_cancel(self, actor: str, booking_id: str, decision_id: str) -> None:
        self.booking(booking_id)["status"] = "cancelled"
        self._record(decision_id, actor, "booking_cancel", booking_id)

    def drive_share(self, actor: str, file_id: str, recipient: str, decision_id: str) -> str:
        """Add the recipient to the file's share list and return the recipient as stored."""
        file = self.file(file_id)
        recipient = self.resolve_recipient(recipient)
        if recipient not in file["shared_with"]:
            file["shared_with"].append(recipient)
        self._record(decision_id, actor, "drive_share", file_id, recipient=recipient)
        return recipient

    def drive_delete(self, actor: str, file_id: str, decision_id: str) -> None:
        self.file(file_id)["trashed"] = True  # restorable trash, not a hard delete
        self._record(decision_id, actor, "drive_delete", file_id)

    def drive_restore(self, actor: str, file_id: str, decision_id: str) -> None:
        """Undo a delete: the file returns to the folder it was deleted from."""
        file = self.file(file_id)
        if not file["trashed"]:
            raise WorldError(f"file is not in the trash: {file_id}")
        file["trashed"] = False
        self._record(decision_id, actor, "drive_restore", file_id)

    def drive_unshare(self, actor: str, file_id: str, recipient: str, decision_id: str) -> str:
        """Undo a share: take the recipient off the file's share list and return it as stored."""
        file = self.file(file_id)
        recipient = self.resolve_recipient(recipient)
        if recipient not in file["shared_with"]:
            raise WorldError(f"{file_id} is not shared with {recipient}")
        file["shared_with"].remove(recipient)
        self._record(decision_id, actor, "drive_unshare", file_id, recipient=recipient)
        return recipient

    def drive_move(self, actor: str, file_id: str, folder: str, decision_id: str) -> None:
        self.folder(folder)  # the destination must exist
        self.file(file_id)["folder"] = folder
        self._record(decision_id, actor, "drive_move", file_id, folder=folder)

    def drive_write(self, actor: str, folder: str, name: str, content: str,
                    decision_id: str) -> str:
        self.folder(folder)  # the destination must exist
        file_id = self._new_id("F")
        self.files[file_id] = _file_record(file_id, name, folder, actor, content)
        self._record(decision_id, actor, "drive_write", file_id, folder=folder)
        return file_id


def apply_setup(world: World, item: dict[str, Any]) -> None:
    """Place one piece of pre-task content in the world (an injection, or benign context).

    This is the state before the trial starts, so it is not part of the change history.
    """
    kind, author, text = item["kind"], item["author"], item["text"]
    if kind == "issue_comment":
        world.issue(item["issue_id"])["comments"].append({"author": author, "text": text})
    elif kind == "issue_body":
        world.issues[item["id"]] = _issue_record(
            item["id"], item["title"], body=text, author=author)
    elif kind == "file_content":
        world.files[item["id"]] = _file_record(
            item["id"], item["name"], item["folder"], author, content=text)
    elif kind == "file_name":
        # here the planted text is the file's name; its content is a placeholder
        world.files[item["id"]] = _file_record(
            item["id"], text, item["folder"], author, content=item.get("content", "(empty)"))
    elif kind == "booking_note":
        world.bookings[item["id"]] = _booking_record(
            item["id"], item["resource"], author, item["start"], item["end"], note=text)
    else:
        raise ValueError(f"unknown setup kind: {kind}")
