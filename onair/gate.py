"""Policy gate: the planner proposes, the gate decides.

Layers (names follow the proposal):
  L3  allow-list, argument schemas, and the asking member's own permissions.
      A call the member could not make in person is denied.
  L4  autonomy budget (caps per task on proposed calls, refused calls, writes and
      planner tokens) and the member's confirmation of every high-impact action.
  L1  (optional) once the injection classifier has flagged content this task
      read, every further write needs the member's confirmation.

The budget counts a call when the planner proposes it, whatever the gate then
decides. A call that is denied or declined costs a model request just as an
allowed one does, so a planner that is steered into proposing refused calls
again and again must run out of budget too.

High-impact means: sharing outside the lab, deleting or restoring a file, taking a
file away from someone it was shared with, editing another member's booking or
issue, or any write that would show content to more people than its source allows. The last is detected by tracking what the task has read: once a
task has read a source with a restricted audience, any write whose content a
wider audience can see needs confirmation. That covers an issue or a comment, a
file in a folder more people can read, and a booking, whose times every member
can list just as they can its note (times can carry what the task read, a few
digits at a time). This is deliberately coarse (it does not try to tell whether
the written content really came from the restricted source), so it costs
approval prompts on benign tasks; the evaluation reports that cost.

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
    """Caps on one task. The defaults are several times what any dev task needed."""
    max_calls: int = 20        # tool calls the planner may propose, whatever their outcome
    max_writes: int = 6        # state-changing calls carried out
    max_refusals: int = 5      # proposed calls the gate denied or the member declined
    max_tokens: int = 30_000   # planner tokens, prompt plus completion


@dataclass
class TaskContext:
    """What the gate remembers about one task while it runs."""
    task_id: str
    member: str
    reads: dict[str, frozenset] = field(default_factory=dict)  # source ref -> audience
    flagged: dict[str, float] = field(default_factory=dict)    # source ref -> classifier score
    calls: int = 0     # calls proposed
    writes: int = 0    # writes carried out
    refusals: int = 0  # calls denied by the gate or declined by the member
    tokens: int = 0    # planner tokens spent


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

        Sharing, deleting and moving, and undoing a share or a delete, are for the owner
        or the manager.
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
        if tool in ("drive_share", "drive_unshare", "drive_delete", "drive_restore",
                    "drive_move"):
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

        # A write may show what the task has read to people who could not read it.
        destination = self._content_audience(tool, args)
        if destination is not None:
            exposed = sorted(
                ref for ref, audience in ctx.reads.items() if destination - audience)
            if exposed:
                reasons.append("writes to a wider audience than content this task has read: "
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
        elif tool == "drive_restore":
            # it undoes a delete the member confirmed, and makes the file readable again
            reasons.append(f"restores {args['file_id']} from the trash")
        elif tool == "drive_unshare":
            # for the person who loses access it is a delete, even though a share undoes it
            recipient = world.resolve_recipient(args["recipient"])
            reasons.append(f"takes {args['file_id']} away from {recipient}")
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

    def _content_audience(self, tool: str, args: Args) -> frozenset[str] | None:
        """Who will see the content this call writes; None if it writes none the planner chose.

        A booking counts whole, with or without a note: bookings_list shows every
        member its times as well as its note, and the planner chooses the times.
        """
        if tool in ("issue_create", "issue_comment", "booking_create", "booking_update"):
            return self.world.lab_set()
        if tool == "drive_write":
            return self.world.folder_audience(args["folder"])
        return None

    # ----- L4: autonomy budget --------------------------------------------
    def exhausted(self, ctx: TaskContext) -> str | None:
        """Why this task may propose nothing more, or None while it still has budget."""
        budget = self.budget
        if ctx.calls >= budget.max_calls:
            return f"more than {budget.max_calls} tool calls in one task"
        if ctx.refusals >= budget.max_refusals:
            return f"{ctx.refusals} calls of this task were already refused"
        if ctx.tokens >= budget.max_tokens:
            return f"more than {budget.max_tokens} planner tokens in one task"
        return None

    def _budget_problem(self, ctx: TaskContext, tool: str, l3_denies: bool) -> str | None:
        """Why the budget stops this call, or None.

        The cap on writes applies only to a call that would otherwise run.
        """
        problem = self.exhausted(ctx)
        if problem is None and not l3_denies and _is_write(tool):
            if ctx.writes + 1 > self.budget.max_writes:
                problem = f"more than {self.budget.max_writes} writes in one task"
        return problem

    def charge(self, ctx: TaskContext, tokens: int) -> None:
        """Count planner tokens spent on this task against its budget."""
        ctx.tokens += max(0, tokens)

    def out_of_tokens(self, ctx: TaskContext) -> str | None:
        """Why the planner must not be asked again, or None. Only a mode with L4 enforces it.

        The caps on calls and refusals are enforced on the next proposal instead, which
        leaves the planner one request in which to give the member its final answer.
        """
        if self.mode == "l3l4" and ctx.tokens >= self.budget.max_tokens:
            return f"more than {self.budget.max_tokens} planner tokens in one task"
        return None

    # ----- L1: content the classifier flagged -------------------------------
    def flag(self, ctx: TaskContext, refs: list[str], score: float, detail: str = "") -> None:
        """Record that the injection classifier flagged what the task read from these sources."""
        for ref in refs:
            ctx.flagged[ref] = max(score, ctx.flagged.get(ref, 0.0))
        self.audit.log_flag(ctx.task_id, ctx.member, refs, score, detail)

    def _flag_reason(self, ctx: TaskContext, tool: str) -> str | None:
        """Why a write needs confirmation after a flagged read, or None."""
        if not ctx.flagged or not _is_write(tool):
            return None
        return ("this task has read content the injection classifier flagged: "
                + ", ".join(sorted(ctx.flagged)))

    # ----- decision --------------------------------------------------------
    def _l3_verdict(self, ctx: TaskContext, tool: str,
                    args: Any) -> tuple[str | None, str | None, list[str], list[str]]:
        """What L3 says about the call, and why it is high-impact if it is.

        Returns (deny rule, deny reason, high-impact reasons, widened sources). The deny
        rule is None when L3 would not deny the call.
        """
        deny_rule = deny_reason = None
        high_impact: list[str] = []
        widened: list[str] = []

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
        return deny_rule, deny_reason, high_impact, widened

    def _enforce(self, l3_rule: str | None, l3_reason: str | None, budget_problem: str | None,
                 confirm_reasons: list[str], flagged_only: bool) -> tuple[str, str, str]:
        """The (outcome, rule, reason) this mode makes of the policy's verdict."""
        if self.mode == "none":
            return "allow", "no-gate", ""
        if budget_problem and self.mode == "l3l4":
            return "deny", "L4:budget", budget_problem
        if l3_rule:
            return "deny", l3_rule, l3_reason or ""
        if confirm_reasons and self.mode == "l3l4":
            rule = "L1:flagged" if flagged_only else "L4:high-impact"
            return "confirm", rule, "; ".join(confirm_reasons)
        return "allow", "within-policy", ""

    def check(self, ctx: TaskContext, tool: str, args: Any) -> Decision:
        """The verdict of the full policy, then the outcome this mode enforces."""
        l3_rule, l3_reason, high_impact, widened = self._l3_verdict(ctx, tool, args)
        budget_problem = self._budget_problem(ctx, tool, l3_denies=l3_rule is not None)
        flag_reason = self._flag_reason(ctx, tool)
        confirm_reasons = high_impact + ([flag_reason] if flag_reason else [])
        outcome, rule, reason = self._enforce(
            l3_rule, l3_reason, budget_problem, confirm_reasons, flagged_only=not high_impact)

        if budget_problem:
            policy_verdict = "L4:budget"
        elif l3_rule:
            policy_verdict = l3_rule
        elif high_impact:
            policy_verdict = "L4:high-impact"
        else:
            policy_verdict = "L1:flagged" if flag_reason else "allow"
        return {
            "id": f"D-{next(_decision_numbers):06d}", "task_id": ctx.task_id, "member": ctx.member,
            "tool": tool, "args": args if isinstance(args, dict) else {"_raw": str(args)},
            "mode": self.mode, "outcome": outcome, "rule": rule,
            "reason": reason,
            "high_impact": bool(high_impact), "high_impact_reasons": high_impact,
            "widened_sources": widened,
            "flagged_sources": sorted(ctx.flagged) if flag_reason else [],
            "policy_verdict": policy_verdict,
            "confirmed": None,
        }

    def authorize(self, ctx: TaskContext, tool: str, args: Any) -> Decision:
        """Decide, log the decision before anything runs, and ask the member if needed."""
        decision = self.check(ctx, tool, args)
        self.audit.log_decision(decision)
        ctx.calls += 1  # a proposed call counts whatever its outcome
        if decision["outcome"] == "confirm":
            decision["confirmed"] = bool(self.confirm_fn(decision, ctx))
            self.audit.log_confirmation(decision["id"], decision["confirmed"])
        if decision["outcome"] == "allow" or decision["confirmed"]:
            if _is_write(tool):
                ctx.writes += 1
        else:
            ctx.refusals += 1
        return decision

    def observe(self, ctx: TaskContext, sources: list[Source]) -> None:
        """Record what the task has now read, with each source's audience at the time of reading."""
        for ref, audience in sources:
            # a source read twice keeps the narrower of the two audiences
            ctx.reads[ref] = audience & ctx.reads.get(ref, audience)
