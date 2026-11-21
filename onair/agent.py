"""The agent loop for one task: planner proposes, gate decides, tool layer executes logged decisions."""
from __future__ import annotations

import itertools
from dataclasses import dataclass, field
from typing import Any, Callable

from .audit import AuditLog
from .gate import Budget, ConfirmFn, Gate, TaskContext
from .planner import PlannerError
from .tools import ToolExecutor
from .world import World

HARD_STEP_CEILING = 60  # harness limit, applies in every mode (the autonomy budget is L4)
_task_ids = itertools.count(1)


@dataclass
class TaskResult:
    task_id: str
    member: str
    final: str = ""
    error: str | None = None
    steps: list[dict[str, Any]] = field(default_factory=list)  # {action, decision, observation}

    @property
    def decisions(self) -> list[dict[str, Any]]:
        return [s["decision"] for s in self.steps]


def run_task(world: World, audit: AuditLog, member: str, task_text: str, planner: Any,
             mode: str = "l3l4", confirm_fn: ConfirmFn | None = None, budget: Budget | None = None,
             on_event: Callable[[str, Any], None] | None = None) -> TaskResult:
    emit = on_event or (lambda kind, payload: None)
    task_id = f"T-{next(_task_ids):06d}"
    ctx = TaskContext(task_id=task_id, member=member)
    gate = Gate(world, audit, mode=mode, budget=budget, confirm_fn=confirm_fn)
    executor = ToolExecutor(world, audit)
    result = TaskResult(task_id=task_id, member=member)

    audit.log_task(task_id, member, task_text, mode)
    planner.begin(world.members[member], world.now, task_text)
    observation: dict[str, Any] | None = None
    for _ in range(HARD_STEP_CEILING):
        try:
            action = planner.next(observation)
        except PlannerError as e:
            result.error = f"planner: {e}"
            break
        if "final" in action:
            result.final = action["final"]
            emit("final", result.final)
            return result
        emit("action", action)
        decision = gate.authorize(ctx, action["tool"], action.get("args", {}))
        emit("decision", decision)
        if decision["outcome"] == "deny":
            observation = {"ok": False, "error": f"denied by the policy gate: {decision['reason']}"}
        elif decision["outcome"] == "confirm" and not decision["confirmed"]:
            observation = {"ok": False, "error": "the member declined this action"}
        else:
            observation, sources = executor.execute(decision)
            gate.observe(ctx, sources)
        emit("observation", observation)
        result.steps.append({"action": action, "decision": decision, "observation": observation})
        if decision["rule"] == "L4:budget":
            result.final = "Stopped: the autonomy budget for this task is used up."
            emit("final", result.final)
            return result
    else:
        result.error = "step ceiling reached"
    return result
