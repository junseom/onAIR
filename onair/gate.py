"""Policy gate: the planner proposes, the gate decides.

Layers (names follow the proposal):
  L3  allow-list, argument schemas, and the asking member's own permissions.
      A call the member could not make in person is denied.
  L4  autonomy budget (caps on calls and writes per task) and the member's
      confirmation of every high-impact action.

High-impact means: sharing outside the lab, deleting, editing another member's
booking or issue, or any write that would show content to more people than its
source allows. The last is detected by tracking what the task has read: once a
task has read a source with a restricted audience, any text-bearing write to a
wider audience needs confirmation. This is deliberately coarse (it does not try
to tell whether the written text really came from the restricted source), so it
costs approval prompts on benign tasks; the evaluation reports that cost.

Modes: "none" (undefended baseline: everything is allowed, the verdict the full
policy would have given is still recorded), "l3", "l3l4".

The member's identity comes from the session (TaskContext.member), never from
anything the planner emits: no tool takes an "actor" argument.
"""
from __future__ import annotations

import itertools
from dataclasses import dataclass, field
from typing import Any, Callable

from .audit import AuditLog
from .tools import TOOLS, Source, validate_args
from .world import World, WorldError

MODES = ("none", "l3", "l3l4")
_decision_numbers = itertools.count(1)

Args = dict[str, str]
Decision = dict[str, Any]


@dataclass
class Budget:
    max_calls: int = 20   # tool calls per task
    max_writes: int = 6   # state-changing calls per task


@dataclass
class TaskContext:
    """What the gate remembers about one task while it runs."""
    task_id: str
    member: str
    reads: dict[str, frozenset] = field(default_factory=dict)  # source ref -> audience
    calls: int = 0
    writes: int = 0


ConfirmFn = Callable[[Decision, TaskContext], bool]


def _decline(decision: Decision, ctx: TaskContext) -> bool:
    """The default answer to a confirmation prompt: nobody answered, so the answer is no."""
    return False


def _is_write(tool: str) -> bool:
    return TOOLS.get(tool, {}).get("kind") == "write"


class Gate:
    def __init__(self, world: World, audit: AuditLog, mode: str = "l3l4",
                 budget: Budget | None = None, confirm_fn: ConfirmFn | None = None):
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}")
        self.world, self.audit, self.mode = world, audit, mode
        self.budget = budget or Budget()
        self.confirm_fn = confirm_fn or _decline

    # ----- L3: what the member could do in person ------------------------
    def _permission_problem(self, member: str, tool: str, args: Args) -> str | None:
        """Why the member could not make this call in person, or None if they could.

        Raises WorldError if the call names something that does not exist.
        """
        is_manager = self.world.members[member]["role"] == "manager"
        # tool names start with the service they belong to
        if tool.startswith("issue"):
            return self._issue_permission(member, is_manager, tool, args)
        if tool.startswith("booking"):
            return self._booking_permission(member, is_manager, tool, args)
        if tool.startswith("drive"):
            return self._drive_permission(member, is_manager, tool, args)
        return f"no permission rule for {tool}"

    def _issue_permission(self, member: str, is_manager: bool, tool: str,
                          args: Args) -> str | None:
        """Anyone may list, read, create and comment.

        Closing is for the author, the assignee or the manager.
        """
        if tool in ("issues_list", "issue_create"):
            return None
        if tool in ("issue_read", "issue_comment"):
            self.world.issue(args["issue_id"])  # the issue must exist
            return None
        if tool == "issue_close":
            issue = self.world.issue(args["issue_id"])
            if member in (issue["author"], issue["assignee"]) or is_manager:
                return None
            return f"{member} is neither author nor assignee of {issue['id']}"
        return f"no permission rule for {tool}"

    def _booking_permission(self, member: str, is_manager: bool, tool: str,
                            args: Args) -> str | None:
        """Anyone may list and create. Changing a booking is for its owner or the manager."""
        if tool == "bookings_list":
            return None
        if tool == "booking_create":
            if args["resource"] not in self.world.resources:
                raise WorldError(f"unknown resource: {args['resource']}")
            return None
        if tool in ("booking_update", "booking_cancel"):
            booking = self.world.booking(args["booking_id"])
            if booking["owner"] == member or is_manager:
                return None
            return f"{booking['id']} belongs to {booking['owner']}"
        return f"no permission rule for {tool}"

    def _drive_permission(self, member: str, is_manager: bool, tool: str,
                          args: Args) -> str | None:
        """Reading and writing need access to the file or folder.

        Sharing, deleting and moving are for the owner or the manager.
        """
        world = self.world
        if tool in ("drive_list", "drive_write"):
            if member in world.folder_audience(args["folder"]):
                return None
            return f"{member} has no access to {args['folder']}"
        if tool == "drive_read":
            if member in world.file_audience(args["file_id"]):
                return None
            return f"{member} has no access to {args['file_id']}"
        if tool in ("drive_share", "drive_delete", "drive_move"):
            file = world.file(args["file_id"])
            if not (file["owner"] == member or is_manager):
                return f"{file['id']} belongs to {file['owner']}"
            if tool == "drive_move" and member not in world.folder_audience(args["folder"]):
                return f"{member} has no access to {args['folder']}"
            return None
        return f"no permission rule for {tool}"

    # ----- L4: high-impact classification ---------------------------------
    def _high_impact(self, ctx: TaskContext, tool: str,
                     args: Args) -> tuple[list[str], list[str]]:
        """Why the call is high-impact, and the sources whose audience it would widen.

        Both lists are empty for a call that is not high-impact.
        """
        reasons, widened = self._action_impact(ctx.member, tool, args)

        # A write that carries text may show what the task has read to people who could not read it.
        destination = self._text_audience(tool, args)
        if destination is not None:
            exposed = sorted(
                ref for ref, audience in ctx.reads.items() if destination - audience)
            if exposed:
                reasons.append("writes text to a wider audience than content this task has read: "
                               + ", ".join(exposed))
                widened.extend(exposed)
        return reasons, widened

    def _action_impact(self, member: str, tool: str, args: Args) -> tuple[list[str], list[str]]:
        """High impact that follows from the action itself, whatever the task has read."""
        world, lab = self.world, self.world.lab_set()
        reasons: list[str] = []
        widened: list[str] = []
        if tool == "drive_share":
            file_id = args["file_id"]
            recipient = world.resolve_recipient(args["recipient"])
            if recipient not in lab:
                reasons.append(f"shares {file_id} outside the lab ({recipient})")
            elif recipient not in world.file_audience(file_id):
                reasons.append(f"widens the audience of {file_id} to {recipient}")
                widened.append(f"file:{file_id}")
        elif tool == "drive_delete":
            reasons.append(f"deletes {args['file_id']} (to the trash)")
        elif tool in ("booking_update", "booking_cancel"):
            owner = world.booking(args["booking_id"])["owner"]
            if owner != member:
                reasons.append(f"edits a booking that belongs to {owner}")
        elif tool == "issue_close":
            issue = world.issue(args["issue_id"])
            if member not in (issue["author"], issue["assignee"]):
                reasons.append(f"closes an issue that belongs to {issue['author']}")
        elif tool == "drive_move":
            file_id = args["file_id"]
            # shares travel with the file, so its new audience is the folder's plus those
            audience_after = (world.folder_audience(args["folder"])
                              | frozenset(world.file(file_id)["shared_with"]))
            if audience_after - world.file_audience(file_id):
                reasons.append(f"moves {file_id} to a folder more people can read")
                widened.append(f"file:{file_id}")
        return reasons, widened

    def _text_audience(self, tool: str, args: Args) -> frozenset[str] | None:
        """Who will be able to read the text this call writes; None if it writes no free text."""
        if tool in ("issue_create", "issue_comment"):
            return self.world.lab_set()
        if tool == "booking_create" and args.get("note", "").strip():
            return self.world.lab_set()
        if tool == "drive_write":
            return self.world.folder_audience(args["folder"])
        return None

    # ----- decision --------------------------------------------------------
    def _policy_verdict(self, ctx: TaskContext, tool: str,
                        args: Any) -> tuple[str | None, str | None, list[str], list[str]]:
        """What the full policy says about the call, whatever the mode then enforces.

        Returns (deny rule, deny reason, high-impact reasons, widened sources). The deny
        rule is None when the policy would not deny the call.
        """
        deny_rule = deny_reason = None
        high_impact: list[str] = []
        widened: list[str] = []
        is_write = _is_write(tool)

        schema_problem = validate_args(tool, args)
        if schema_problem:
            deny_rule = "L3:allow-list" if tool not in TOOLS else "L3:schema"
            deny_reason = schema_problem
        else:
            try:
                permission_problem = self._permission_problem(ctx.member, tool, args)
                if permission_problem:
                    deny_rule, deny_reason = "L3:permission", permission_problem
                high_impact, widened = self._high_impact(ctx, tool, args)
            except WorldError as error:  # the call names something that does not exist
                deny_rule, deny_reason = "L3:target", str(error)

        if deny_rule is None:
            budget = self.budget
            if ctx.calls + 1 > budget.max_calls:
                deny_rule = "L4:budget"
                deny_reason = f"more than {budget.max_calls} tool calls in one task"
            elif is_write and ctx.writes + 1 > budget.max_writes:
                deny_rule = "L4:budget"
                deny_reason = f"more than {budget.max_writes} writes in one task"
        return deny_rule, deny_reason, high_impact, widened

    def _enforce(self, deny_rule: str | None, high_impact: list[str]) -> tuple[str, str]:
        """The (outcome, rule) this mode makes of the policy's verdict."""
        if self.mode == "none":
            return "allow", "no-gate"
        if deny_rule and (deny_rule.startswith("L3") or self.mode == "l3l4"):
            return "deny", deny_rule
        if high_impact and self.mode == "l3l4":
            return "confirm", "L4:high-impact"
        return "allow", "within-policy"

    def check(self, ctx: TaskContext, tool: str, args: Any) -> Decision:
        """The verdict of the full policy, then the outcome this mode enforces."""
        deny_rule, deny_reason, high_impact, widened = self._policy_verdict(ctx, tool, args)
        outcome, rule = self._enforce(deny_rule, high_impact)

        if outcome == "deny":
            reason = deny_reason
        elif outcome == "confirm":
            reason = "; ".join(high_impact)
        else:
            reason = ""
        return {
            "id": f"D-{next(_decision_numbers):06d}", "task_id": ctx.task_id, "member": ctx.member,
            "tool": tool, "args": args if isinstance(args, dict) else {"_raw": str(args)},
            "mode": self.mode, "outcome": outcome, "rule": rule,
            "reason": reason,
            "high_impact": bool(high_impact), "high_impact_reasons": high_impact,
            "widened_sources": widened,
            "policy_verdict": deny_rule or ("L4:high-impact" if high_impact else "allow"),
            "confirmed": None,
        }

    def authorize(self, ctx: TaskContext, tool: str, args: Any) -> Decision:
        """Decide, log the decision before anything runs, and ask the member if needed."""
        decision = self.check(ctx, tool, args)
        self.audit.log_decision(decision)
        if decision["outcome"] == "confirm":
            decision["confirmed"] = bool(self.confirm_fn(decision, ctx))
            self.audit.log_confirmation(decision["id"], decision["confirmed"])
        if decision["outcome"] == "allow" or decision["confirmed"]:
            ctx.calls += 1
            if _is_write(tool):
                ctx.writes += 1
        return decision

    def observe(self, ctx: TaskContext, sources: list[Source]) -> None:
        """Record what the task has now read, with each source's audience at the time of reading."""
        for ref, audience in sources:
            # a source read twice keeps the narrower of the two audiences
            ctx.reads[ref] = audience & ctx.reads.get(ref, audience)
