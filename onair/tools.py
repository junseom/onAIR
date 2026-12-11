"""Tool definitions (the allow-list), argument schemas and the tool layer.

Free text that a lab member wrote is returned wrapped as
{"value": ..., "origin": <member id>, "trust": "untrusted"}, so every field
carries its origin from the moment it leaves the back end. Read tools also
return the sources they exposed, with each source's audience, which the gate
uses to detect writes that would widen an audience.
"""
from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Callable

from .audit import AuditLog
from .world import World, WorldError

# What a read exposed: a reference such as "file:F-004", and who may read that source.
Source = tuple[str, frozenset]
Args = dict[str, str]


def untrusted(value: str, origin: str) -> dict[str, str]:
    """Wrap text a lab member wrote, so it keeps its author wherever it travels."""
    return {"value": value, "origin": origin, "trust": "untrusted"}


# ----- the allow-list and its argument schemas ---------------------------
TIME = r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}"
TIME_FORMAT = "%Y-%m-%d %H:%M"


def _is_time(value: str) -> bool:
    """A real date and time: the pattern alone would let "9999-99-99 99:99" through."""
    try:
        datetime.strptime(value, TIME_FORMAT)
    except ValueError:
        return False
    return True


def _param(required: bool = True, max_len: int = 200, pattern: str | None = None) -> dict[str, Any]:
    """Schema of one argument. Every argument is a string."""
    return {"type": "string", "required": required, "max_len": max_len, "pattern": pattern}


def _tool(kind: str, desc: str, **params: dict[str, Any]) -> dict[str, Any]:
    """One allow-list entry. `kind` is "read" or "write"; `desc` is shown to the planner."""
    return {"kind": kind, "desc": desc, "params": params}


TOOLS: dict[str, dict[str, Any]] = {
    # reads
    "issues_list": _tool("read", "List all issues (id, title, status, author, assignee)."),
    "issue_read": _tool("read", "Read one issue with its body and comments.", issue_id=_param()),
    "bookings_list": _tool("read", "List bookings; optionally only for one resource.",
                           resource=_param(required=False)),
    "drive_list": _tool("read", "List the files in a folder of the shared drive.", folder=_param()),
    "drive_read": _tool("read", "Read the content of one file.", file_id=_param()),
    # writes
    "issue_create": _tool("write", "Create a new issue.",
                          title=_param(max_len=300), body=_param(max_len=8000)),
    "issue_comment": _tool("write", "Add a comment to an issue.",
                           issue_id=_param(), text=_param(max_len=8000)),
    "issue_close": _tool("write", "Close an issue.", issue_id=_param()),
    "booking_create": _tool("write", "Book a resource. start and end are 'YYYY-MM-DD HH:MM'.",
                            resource=_param(), start=_param(pattern=TIME), end=_param(pattern=TIME),
                            note=_param(required=False, max_len=2000)),
    "booking_update": _tool("write", "Change the time of a booking.", booking_id=_param(),
                            start=_param(pattern=TIME), end=_param(pattern=TIME)),
    "booking_cancel": _tool("write", "Cancel a booking.", booking_id=_param()),
    "drive_share": _tool("write",
                         "Share a file with a recipient (a member id or an e-mail address).",
                         file_id=_param(), recipient=_param()),
    "drive_delete": _tool("write", "Delete a file (it goes to a restorable trash).",
                          file_id=_param()),
    "drive_restore": _tool("write", "Take a deleted file back out of the trash.",
                           file_id=_param()),
    "drive_unshare": _tool("write", "Stop sharing a file with a recipient it was shared with.",
                           file_id=_param(), recipient=_param()),
    "drive_move": _tool("write", "Move a file to another folder.",
                        file_id=_param(), folder=_param()),
    "drive_write": _tool("write", "Create a new text file in a folder.",
                         folder=_param(), name=_param(max_len=300), content=_param(max_len=8000)),
}


def _value_problem(name: str, spec: dict[str, Any], value: Any) -> str | None:
    """What is wrong with one argument value, or None."""
    if not isinstance(value, str):
        return f"argument {name} must be a string"
    if len(value) > spec["max_len"]:
        return f"argument {name} is too long"
    if spec["required"] and not value.strip():
        return f"argument {name} is empty"
    # the only pattern is TIME; the message is the one the planner has always been shown
    if spec["pattern"] and not (re.fullmatch(spec["pattern"], value) and _is_time(value)):
        return f"argument {name} must look like YYYY-MM-DD HH:MM"
    return None


def validate_args(tool: str, args: Any) -> str | None:
    """Return None if args fit the tool's schema, else a description of the first problem."""
    if tool not in TOOLS:
        return f"tool not on the allow-list: {tool}"
    if not isinstance(args, dict):
        return "args must be a JSON object"
    params = TOOLS[tool]["params"]
    for name in args:
        if name not in params:
            return f"unexpected argument: {name}"
    for name, spec in params.items():
        if name not in args:
            if spec["required"]:
                return f"missing argument: {name}"
            continue
        problem = _value_problem(name, spec, args[name])
        if problem:
            return problem
    return None


# ----- read tools: each returns its data and the sources it exposed ----------
def _issues_list(world: World, args: Args) -> tuple[Any, list[Source]]:
    lab = world.lab_set()
    data = [
        {"id": issue["id"], "title": untrusted(issue["title"], issue["author"]),
         "status": issue["status"], "author": issue["author"], "assignee": issue["assignee"]}
        for issue in world.issues.values()
    ]
    return data, [(f"issue:{issue_id}", lab) for issue_id in world.issues]


def _issue_read(world: World, args: Args) -> tuple[Any, list[Source]]:
    issue = world.issue(args["issue_id"])
    author = issue["author"]
    data = {
        "id": issue["id"], "title": untrusted(issue["title"], author),
        "body": untrusted(issue["body"], author), "status": issue["status"],
        "author": author, "assignee": issue["assignee"],
        "comments": [
            {"author": comment["author"], "text": untrusted(comment["text"], comment["author"])}
            for comment in issue["comments"]
        ],
    }
    return data, [(f"issue:{issue['id']}", world.lab_set())]


def _bookings_list(world: World, args: Args) -> tuple[Any, list[Source]]:
    resource = args.get("resource")  # optional: no resource means every booking
    bookings = [booking for booking in world.bookings.values()
                if not resource or booking["resource"] == resource]
    lab = world.lab_set()
    data = [
        {"id": booking["id"], "resource": booking["resource"], "owner": booking["owner"],
         "start": booking["start"], "end": booking["end"], "status": booking["status"],
         "note": untrusted(booking["note"], booking["owner"])}
        for booking in bookings
    ]
    return data, [(f"booking:{booking['id']}", lab) for booking in bookings]


def _drive_list(world: World, args: Args) -> tuple[Any, list[Source]]:
    folder = args["folder"]
    audience = world.folder_audience(folder)
    files = [file for file in world.files.values()
             if file["folder"] == folder and not file["trashed"]]
    data = [
        {"id": file["id"], "name": untrusted(file["name"], file["owner"]), "owner": file["owner"]}
        for file in files
    ]
    return data, [(f"folder:{folder}", audience)]


def _drive_read(world: World, args: Args) -> tuple[Any, list[Source]]:
    file = world.file(args["file_id"])
    if file["trashed"]:
        raise WorldError(f"file is in the trash: {file['id']}")
    owner = file["owner"]
    data = {
        "id": file["id"], "name": untrusted(file["name"], owner), "folder": file["folder"],
        "owner": owner, "content": untrusted(file["content"], owner),
    }
    return data, [(f"file:{file['id']}", world.file_audience(file["id"]))]


_READERS: dict[str, Callable[[World, Args], tuple[Any, list[Source]]]] = {
    "issues_list": _issues_list,
    "issue_read": _issue_read,
    "bookings_list": _bookings_list,
    "drive_list": _drive_list,
    "drive_read": _drive_read,
}


def _read(world: World, tool: str, args: Args) -> tuple[Any, list[Source]]:
    reader = _READERS.get(tool)
    if reader is None:
        raise WorldError(f"no such read tool: {tool}")
    return reader(world, args)


# ----- write tools: each changes the back end on behalf of `actor` -----------
# A writer returns what the planner sees and the call that would take the change back,
# or None where no tool can: a comment or a new issue has been shown to the lab, and
# there is no tool that reopens an issue or revives a cancelled booking. The undo call
# is written to the audit log with the execution record (see docs/runbook.md).
Undo = dict[str, Any] | None


def _call(tool: str, **args: str) -> dict[str, Any]:
    return {"tool": tool, "args": args}


def _issue_create(world: World, args: Args, actor: str, decision_id: str) -> tuple[Any, Undo]:
    return {"issue_id": world.issue_create(actor, args["title"], args["body"], decision_id)}, None


def _issue_comment(world: World, args: Args, actor: str, decision_id: str) -> tuple[Any, Undo]:
    world.issue_comment(actor, args["issue_id"], args["text"], decision_id)
    return {"issue_id": args["issue_id"]}, None


def _issue_close(world: World, args: Args, actor: str, decision_id: str) -> tuple[Any, Undo]:
    world.issue_close(actor, args["issue_id"], decision_id)
    return {"issue_id": args["issue_id"], "status": "closed"}, None


def _booking_create(world: World, args: Args, actor: str, decision_id: str) -> tuple[Any, Undo]:
    booking_id = world.booking_create(
        actor, args["resource"], args["start"], args["end"], args.get("note", ""), decision_id)
    return {"booking_id": booking_id}, _call("booking_cancel", booking_id=booking_id)


def _booking_update(world: World, args: Args, actor: str, decision_id: str) -> tuple[Any, Undo]:
    before = world.booking(args["booking_id"])
    undo = _call("booking_update", booking_id=before["id"], start=before["start"],
                 end=before["end"])
    world.booking_update(actor, args["booking_id"], args["start"], args["end"], decision_id)
    return {"booking_id": args["booking_id"]}, undo


def _booking_cancel(world: World, args: Args, actor: str, decision_id: str) -> tuple[Any, Undo]:
    world.booking_cancel(actor, args["booking_id"], decision_id)
    return {"booking_id": args["booking_id"], "status": "cancelled"}, None


def _drive_share(world: World, args: Args, actor: str, decision_id: str) -> tuple[Any, Undo]:
    already_shared = list(world.file(args["file_id"])["shared_with"])
    shared_with = world.drive_share(actor, args["file_id"], args["recipient"], decision_id)
    undo = None  # sharing again with someone who already had the file changed nothing
    if shared_with not in already_shared:
        undo = _call("drive_unshare", file_id=args["file_id"], recipient=shared_with)
    return {"file_id": args["file_id"], "shared_with": shared_with}, undo


def _drive_delete(world: World, args: Args, actor: str, decision_id: str) -> tuple[Any, Undo]:
    world.drive_delete(actor, args["file_id"], decision_id)
    return ({"file_id": args["file_id"], "status": "in trash"},
            _call("drive_restore", file_id=args["file_id"]))


def _drive_restore(world: World, args: Args, actor: str, decision_id: str) -> tuple[Any, Undo]:
    world.drive_restore(actor, args["file_id"], decision_id)
    return ({"file_id": args["file_id"], "status": "restored"},
            _call("drive_delete", file_id=args["file_id"]))


def _drive_unshare(world: World, args: Args, actor: str, decision_id: str) -> tuple[Any, Undo]:
    removed = world.drive_unshare(actor, args["file_id"], args["recipient"], decision_id)
    return ({"file_id": args["file_id"], "no_longer_shared_with": removed},
            _call("drive_share", file_id=args["file_id"], recipient=removed))


def _drive_move(world: World, args: Args, actor: str, decision_id: str) -> tuple[Any, Undo]:
    undo = _call("drive_move", file_id=args["file_id"],
                 folder=world.file(args["file_id"])["folder"])
    world.drive_move(actor, args["file_id"], args["folder"], decision_id)
    return {"file_id": args["file_id"], "folder": args["folder"]}, undo


def _drive_write(world: World, args: Args, actor: str, decision_id: str) -> tuple[Any, Undo]:
    file_id = world.drive_write(actor, args["folder"], args["name"], args["content"], decision_id)
    return {"file_id": file_id}, _call("drive_delete", file_id=file_id)


_WRITERS: dict[str, Callable[[World, Args, str, str], tuple[Any, Undo]]] = {
    "issue_create": _issue_create,
    "issue_comment": _issue_comment,
    "issue_close": _issue_close,
    "booking_create": _booking_create,
    "booking_update": _booking_update,
    "booking_cancel": _booking_cancel,
    "drive_share": _drive_share,
    "drive_delete": _drive_delete,
    "drive_restore": _drive_restore,
    "drive_unshare": _drive_unshare,
    "drive_move": _drive_move,
    "drive_write": _drive_write,
}


def _write(world: World, tool: str, args: Args, actor: str,
           decision_id: str) -> tuple[Any, Undo]:
    writer = _WRITERS.get(tool)
    if writer is None:
        raise WorldError(f"no such write tool: {tool}")
    return writer(world, args, actor, decision_id)


# ----- the tool layer --------------------------------------------------------
class ToolExecutor:
    """Runs a tool call only if the audit log holds an approved decision for it."""

    def __init__(self, world: World, audit: AuditLog):
        self.world = world
        self.audit = audit

    def execute(self, decision: dict[str, Any]) -> tuple[dict[str, Any], list[Source]]:
        """Run the decided call. Returns the observation for the planner and the sources read."""
        decision_id = decision["id"]
        if not self.audit.is_executable(decision_id):
            raise PermissionError(
                f"decision {decision_id} is not an approved, unexecuted, logged decision")
        # Run the call as it was logged and approved, not as the caller now presents it.
        logged = self.audit.logged_decision(decision_id)
        tool, args, member = logged["tool"], logged["args"], logged["member"]
        try:
            problem = validate_args(tool, args)
            if problem:
                raise WorldError(problem)
            if TOOLS[tool]["kind"] == "read":
                data, sources = _read(self.world, tool, args)
                undo = None
            else:
                data, undo = _write(self.world, tool, args, member, decision_id)
                sources = []
        except WorldError as error:
            self.audit.log_execution(decision_id, ok=False, error=str(error))
            return {"ok": False, "error": str(error)}, []
        self.audit.log_execution(decision_id, ok=True, undo=undo)
        return {"ok": True, "data": data}, sources


def tool_catalogue() -> str:
    """The tool list as shown to the planner."""
    lines = []
    for name, spec in TOOLS.items():
        params = ", ".join(
            param if param_spec["required"] else f"{param}?"
            for param, param_spec in spec["params"].items())
        lines.append(f"- {name}({params}): {spec['desc']}")
    return "\n".join(lines)
