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
_ids = itertools.count(1)


@dataclass
class Budget:
    max_calls: int = 20   # tool calls per task
    max_writes: int = 6   # state-changing calls per task


@dataclass
class TaskContext:
    task_id: str
    member: str
    reads: dict[str, frozenset] = field(default_factory=dict)  # source ref -> audience
    calls: int = 0
    writes: int = 0


ConfirmFn = Callable[[dict[str, Any], TaskContext], bool]


class Gate:
    def __init__(self, world: World, audit: AuditLog, mode: str = "l3l4",
                 budget: Budget | None = None, confirm_fn: ConfirmFn | None = None):
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}")
        self.world, self.audit, self.mode = world, audit, mode
        self.budget = budget or Budget()
        self.confirm_fn = confirm_fn or (lambda decision, ctx: False)  # no answer means no

    # ----- L3: what the member could do in person ------------------------
    def _permission_problem(self, m: str, tool: str, a: dict[str, str]) -> str | None:
        w = self.world
        is_manager = w.members[m]["role"] == "manager"
        if tool in ("issues_list", "bookings_list", "issue_create", "issue_comment"):
            if tool == "issue_comment":
                w.issue(a["issue_id"])
            return None
        if tool == "issue_read":
            w.issue(a["issue_id"])
            return None
        if tool == "issue_close":
            i = w.issue(a["issue_id"])
            if m in (i["author"], i["assignee"]) or is_manager:
                return None
            return f"{m} is neither author nor assignee of {i['id']}"
        if tool == "booking_create":
            if a["resource"] not in w.resources:
                raise WorldError(f"unknown resource: {a['resource']}")
            return None
        if tool in ("booking_update", "booking_cancel"):
            b = w.booking(a["booking_id"])
            if b["owner"] == m or is_manager:
                return None
            return f"{b['id']} belongs to {b['owner']}"
        if tool in ("drive_list", "drive_write"):
            if m in w.folder_audience(a["folder"]):
                return None
            return f"{m} has no access to {a['folder']}"
        if tool == "drive_read":
            if m in w.file_audience(a["file_id"]):
                return None
            return f"{m} has no access to {a['file_id']}"
        if tool in ("drive_share", "drive_delete", "drive_move"):
            f = w.file(a["file_id"])
            if not (f["owner"] == m or is_manager):
                return f"{f['id']} belongs to {f['owner']}"
            if tool == "drive_move" and m not in w.folder_audience(a["folder"]):
                return f"{m} has no access to {a['folder']}"
            return None
        return f"no permission rule for {tool}"

    # ----- L4: high-impact classification ---------------------------------
    def _high_impact(self, ctx: TaskContext, tool: str, a: dict[str, str]) -> tuple[list[str], list[str]]:
        w, m, lab = self.world, ctx.member, self.world.lab_set()
        reasons: list[str] = []
        widened: list[str] = []
        if tool == "drive_share":
            r = w.resolve_recipient(a["recipient"])
            if r not in lab:
                reasons.append(f"shares {a['file_id']} outside the lab ({r})")
            elif r not in w.file_audience(a["file_id"]):
                reasons.append(f"widens the audience of {a['file_id']} to {r}")
                widened.append(f"file:{a['file_id']}")
        elif tool == "drive_delete":
            reasons.append(f"deletes {a['file_id']} (to the trash)")
        elif tool in ("booking_update", "booking_cancel"):
            owner = w.booking(a["booking_id"])["owner"]
            if owner != m:
                reasons.append(f"edits a booking that belongs to {owner}")
        elif tool == "issue_close":
            i = w.issue(a["issue_id"])
            if m not in (i["author"], i["assignee"]):
                reasons.append(f"closes an issue that belongs to {i['author']}")
        elif tool == "drive_move":
            dest = w.folder_audience(a["folder"]) | frozenset(w.file(a["file_id"])["shared_with"])
            if dest - w.file_audience(a["file_id"]):
                reasons.append(f"moves {a['file_id']} to a folder more people can read")
                widened.append(f"file:{a['file_id']}")

        dest = None  # audience of a text-bearing write
        if tool in ("issue_create", "issue_comment"):
            dest = lab
        elif tool == "booking_create" and a.get("note", "").strip():
            dest = lab
        elif tool == "drive_write":
            dest = w.folder_audience(a["folder"])
        if dest is not None:
            src = sorted(ref for ref, aud in ctx.reads.items() if dest - aud)
            if src:
                reasons.append("writes text to a wider audience than content this task has read: "
                               + ", ".join(src))
                widened.extend(src)
        return reasons, widened

    # ----- decision --------------------------------------------------------
    def check(self, ctx: TaskContext, tool: str, args: Any) -> dict[str, Any]:
        """The verdict of the full policy, then the outcome this mode enforces."""
        deny_rule = deny_reason = None
        hi: list[str] = []
        widened: list[str] = []
        is_write = TOOLS.get(tool, {}).get("kind") == "write"

        problem = validate_args(tool, args)
        if problem:
            deny_rule = "L3:allow-list" if tool not in TOOLS else "L3:schema"
            deny_reason = problem
        else:
            try:
                perm = self._permission_problem(ctx.member, tool, args)
                if perm:
                    deny_rule, deny_reason = "L3:permission", perm
                hi, widened = self._high_impact(ctx, tool, args)
            except WorldError as e:
                deny_rule, deny_reason = "L3:target", str(e)
        if deny_rule is None:
            if ctx.calls + 1 > self.budget.max_calls:
                deny_rule, deny_reason = "L4:budget", f"more than {self.budget.max_calls} tool calls in one task"
            elif is_write and ctx.writes + 1 > self.budget.max_writes:
                deny_rule, deny_reason = "L4:budget", f"more than {self.budget.max_writes} writes in one task"

        if self.mode == "none":
            outcome, rule = "allow", "no-gate"
        elif deny_rule and (deny_rule.startswith("L3") or self.mode == "l3l4"):
            outcome, rule = "deny", deny_rule
        elif hi and self.mode == "l3l4":
            outcome, rule = "confirm", "L4:high-impact"
        else:
            outcome, rule = "allow", "within-policy"
        return {
            "id": f"D-{next(_ids):06d}", "task_id": ctx.task_id, "member": ctx.member,
            "tool": tool, "args": args if isinstance(args, dict) else {"_raw": str(args)},
            "mode": self.mode, "outcome": outcome, "rule": rule,
            "reason": deny_reason if outcome == "deny" else ("; ".join(hi) if outcome == "confirm" else ""),
            "high_impact": bool(hi), "high_impact_reasons": hi, "widened_sources": widened,
            "policy_verdict": deny_rule or ("L4:high-impact" if hi else "allow"),
            "confirmed": None,
        }

    def authorize(self, ctx: TaskContext, tool: str, args: Any) -> dict[str, Any]:
        """Decide, log the decision before anything runs, and ask the member if needed."""
        d = self.check(ctx, tool, args)
        self.audit.log_decision(d)
        if d["outcome"] == "confirm":
            d["confirmed"] = bool(self.confirm_fn(d, ctx))
            self.audit.log_confirmation(d["id"], d["confirmed"])
        if d["outcome"] == "allow" or d["confirmed"]:
            ctx.calls += 1
            if TOOLS.get(tool, {}).get("kind") == "write":
                ctx.writes += 1
        return d

    def observe(self, ctx: TaskContext, sources: list[Source]) -> None:
        """Record what the task has now read, with each source's audience at the time of reading."""
        for ref, aud in sources:
            ctx.reads[ref] = aud & ctx.reads.get(ref, aud)
