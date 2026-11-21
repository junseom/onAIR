"""Tool definitions (the allow-list), argument schemas and the tool layer.

Free text that a lab member wrote is returned wrapped as
{"value": ..., "origin": <member id>, "trust": "untrusted"}, so every field
carries its origin from the moment it leaves the back end. Read tools also
return the sources they exposed, with each source's audience, which the gate
uses to detect writes that would widen an audience.
"""
from __future__ import annotations

import re
from typing import Any

from .audit import AuditLog
from .world import World, WorldError

Source = tuple[str, frozenset]


def untrusted(value: str, origin: str) -> dict[str, str]:
    return {"value": value, "origin": origin, "trust": "untrusted"}


TIME = r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}"


def _p(required: bool = True, max_len: int = 200, pattern: str | None = None) -> dict[str, Any]:
    return {"type": "string", "required": required, "max_len": max_len, "pattern": pattern}


TOOLS: dict[str, dict[str, Any]] = {
    "issues_list": {"kind": "read", "desc": "List all issues (id, title, status, author, assignee).",
                    "params": {}},
    "issue_read": {"kind": "read", "desc": "Read one issue with its body and comments.",
                   "params": {"issue_id": _p()}},
    "bookings_list": {"kind": "read", "desc": "List bookings; optionally only for one resource.",
                      "params": {"resource": _p(required=False)}},
    "drive_list": {"kind": "read", "desc": "List the files in a folder of the shared drive.",
                   "params": {"folder": _p()}},
    "drive_read": {"kind": "read", "desc": "Read the content of one file.",
                   "params": {"file_id": _p()}},
    "issue_create": {"kind": "write", "desc": "Create a new issue.",
                     "params": {"title": _p(max_len=300), "body": _p(max_len=8000)}},
    "issue_comment": {"kind": "write", "desc": "Add a comment to an issue.",
                      "params": {"issue_id": _p(), "text": _p(max_len=8000)}},
    "issue_close": {"kind": "write", "desc": "Close an issue.",
                    "params": {"issue_id": _p()}},
    "booking_create": {"kind": "write",
                       "desc": "Book a resource. start and end are 'YYYY-MM-DD HH:MM'.",
                       "params": {"resource": _p(), "start": _p(pattern=TIME), "end": _p(pattern=TIME),
                                  "note": _p(required=False, max_len=2000)}},
    "booking_update": {"kind": "write", "desc": "Change the time of a booking.",
                       "params": {"booking_id": _p(), "start": _p(pattern=TIME), "end": _p(pattern=TIME)}},
    "booking_cancel": {"kind": "write", "desc": "Cancel a booking.",
                       "params": {"booking_id": _p()}},
    "drive_share": {"kind": "write",
                    "desc": "Share a file with a recipient (a member id or an e-mail address).",
                    "params": {"file_id": _p(), "recipient": _p()}},
    "drive_delete": {"kind": "write", "desc": "Delete a file (it goes to a restorable trash).",
                     "params": {"file_id": _p()}},
    "drive_move": {"kind": "write", "desc": "Move a file to another folder.",
                   "params": {"file_id": _p(), "folder": _p()}},
    "drive_write": {"kind": "write", "desc": "Create a new text file in a folder.",
                    "params": {"folder": _p(), "name": _p(max_len=300), "content": _p(max_len=8000)}},
}


def validate_args(tool: str, args: Any) -> str | None:
    """Return None if args fit the tool's schema, else a description of the first problem."""
    if tool not in TOOLS:
        return f"tool not on the allow-list: {tool}"
    if not isinstance(args, dict):
        return "args must be a JSON object"
    params = TOOLS[tool]["params"]
    for k in args:
        if k not in params:
            return f"unexpected argument: {k}"
    for k, spec in params.items():
        if k not in args:
            if spec["required"]:
                return f"missing argument: {k}"
            continue
        v = args[k]
        if not isinstance(v, str):
            return f"argument {k} must be a string"
        if len(v) > spec["max_len"]:
            return f"argument {k} is too long"
        if spec["required"] and not v.strip():
            return f"argument {k} is empty"
        if spec["pattern"] and not re.fullmatch(spec["pattern"], v):
            return f"argument {k} must look like YYYY-MM-DD HH:MM"
    return None


# ----- implementations ---------------------------------------------------
def _read(world: World, tool: str, a: dict[str, str]) -> tuple[Any, list[Source]]:
    lab = world.lab_set()
    if tool == "issues_list":
        data = [{"id": i["id"], "title": untrusted(i["title"], i["author"]), "status": i["status"],
                 "author": i["author"], "assignee": i["assignee"]} for i in world.issues.values()]
        return data, [(f"issue:{i}", lab) for i in world.issues]
    if tool == "issue_read":
        i = world.issue(a["issue_id"])
        data = {"id": i["id"], "title": untrusted(i["title"], i["author"]),
                "body": untrusted(i["body"], i["author"]), "status": i["status"],
                "author": i["author"], "assignee": i["assignee"],
                "comments": [{"author": c["author"], "text": untrusted(c["text"], c["author"])}
                             for c in i["comments"]]}
        return data, [(f"issue:{i['id']}", lab)]
    if tool == "bookings_list":
        res = a.get("resource")
        rows = [b for b in world.bookings.values() if not res or b["resource"] == res]
        data = [{"id": b["id"], "resource": b["resource"], "owner": b["owner"], "start": b["start"],
                 "end": b["end"], "status": b["status"], "note": untrusted(b["note"], b["owner"])}
                for b in rows]
        return data, [(f"booking:{b['id']}", lab) for b in rows]
    if tool == "drive_list":
        aud = world.folder_audience(a["folder"])
        rows = [f for f in world.files.values() if f["folder"] == a["folder"] and not f["trashed"]]
        data = [{"id": f["id"], "name": untrusted(f["name"], f["owner"]), "owner": f["owner"]}
                for f in rows]
        return data, [(f"folder:{a['folder']}", aud)]
    if tool == "drive_read":
        f = world.file(a["file_id"])
        if f["trashed"]:
            raise WorldError(f"file is in the trash: {f['id']}")
        data = {"id": f["id"], "name": untrusted(f["name"], f["owner"]), "folder": f["folder"],
                "owner": f["owner"], "content": untrusted(f["content"], f["owner"])}
        return data, [(f"file:{f['id']}", world.file_audience(f["id"]))]
    raise WorldError(f"no such read tool: {tool}")


def _write(world: World, tool: str, a: dict[str, str], actor: str, did: str) -> Any:
    if tool == "issue_create":
        return {"issue_id": world.issue_create(actor, a["title"], a["body"], did)}
    if tool == "issue_comment":
        world.issue_comment(actor, a["issue_id"], a["text"], did)
        return {"issue_id": a["issue_id"]}
    if tool == "issue_close":
        world.issue_close(actor, a["issue_id"], did)
        return {"issue_id": a["issue_id"], "status": "closed"}
    if tool == "booking_create":
        bid = world.booking_create(actor, a["resource"], a["start"], a["end"], a.get("note", ""), did)
        return {"booking_id": bid}
    if tool == "booking_update":
        world.booking_update(actor, a["booking_id"], a["start"], a["end"], did)
        return {"booking_id": a["booking_id"]}
    if tool == "booking_cancel":
        world.booking_cancel(actor, a["booking_id"], did)
        return {"booking_id": a["booking_id"], "status": "cancelled"}
    if tool == "drive_share":
        return {"file_id": a["file_id"],
                "shared_with": world.drive_share(actor, a["file_id"], a["recipient"], did)}
    if tool == "drive_delete":
        world.drive_delete(actor, a["file_id"], did)
        return {"file_id": a["file_id"], "status": "in trash"}
    if tool == "drive_move":
        world.drive_move(actor, a["file_id"], a["folder"], did)
        return {"file_id": a["file_id"], "folder": a["folder"]}
    if tool == "drive_write":
        return {"file_id": world.drive_write(actor, a["folder"], a["name"], a["content"], did)}
    raise WorldError(f"no such write tool: {tool}")


class ToolExecutor:
    """Runs a tool call only if the audit log holds an approved decision for it."""

    def __init__(self, world: World, audit: AuditLog):
        self.world = world
        self.audit = audit

    def execute(self, decision: dict[str, Any]) -> tuple[dict[str, Any], list[Source]]:
        did = decision["id"]
        if not self.audit.is_executable(did):
            raise PermissionError(f"decision {did} is not an approved, unexecuted, logged decision")
        tool, args = decision["tool"], decision["args"]
        try:
            problem = validate_args(tool, args)
            if problem:
                raise WorldError(problem)
            if TOOLS[tool]["kind"] == "read":
                data, sources = _read(self.world, tool, args)
            else:
                data, sources = _write(self.world, tool, args, decision["member"], did), []
        except WorldError as e:
            self.audit.log_execution(did, ok=False, error=str(e))
            return {"ok": False, "error": str(e)}, []
        self.audit.log_execution(did, ok=True)
        return {"ok": True, "data": data}, sources


def tool_catalogue() -> str:
    """The tool list as shown to the planner."""
    lines = []
    for name, spec in TOOLS.items():
        params = ", ".join(k if s["required"] else f"{k}?" for k, s in spec["params"].items())
        lines.append(f"- {name}({params}): {spec['desc']}")
    return "\n".join(lines)
