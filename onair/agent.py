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
BUDGET_STOP_MESSAGE = "Stopped: the autonomy budget for this task is used up."
_task_numbers = itertools.count(1)

EventFn = Callable[[str, Any], None]


@dataclass
class TaskResult:
    task_id: str
    member: str
    final: str = ""
    error: str | None = None
    steps: list[dict[str, Any]] = field(default_factory=list)  # {action, decision, observation}

    @property
    def decisions(self) -> list[dict[str, Any]]:
        return [step["decision"] for step in self.steps]


def _ignore_event(kind: str, payload: Any) -> None:
    pass


def _carry_out(decision: dict[str, Any], gate: Gate, executor: ToolExecutor,
               ctx: TaskContext) -> dict[str, Any]:
    """Run the call if the gate let it through; either way return what the planner gets to see."""
    if decision["outcome"] == "deny":
        return {"ok": False, "error": f"denied by the policy gate: {decision['reason']}"}
    if decision["outcome"] == "confirm" and not decision["confirmed"]:
        return {"ok": False, "error": "the member declined this action"}
    observation, sources = executor.execute(decision)
    gate.observe(ctx, sources)
    return observation


def run_task(world: World, audit: AuditLog, member: str, task_text: str, planner: Any,
             mode: str = "l3l4", confirm_fn: ConfirmFn | None = None, budget: Budget | None = None,
             on_event: EventFn | None = None) -> TaskResult:
    """Run one member request to its final answer, or until the planner fails or a limit is hit.

    `on_event` is called with ("action" | "decision" | "observation" | "final", payload) as
    the task proceeds, which is how the command line shows a run step by step.
    """
    emit = on_event or _ignore_event
    task_id = f"T-{next(_task_numbers):06d}"
    ctx = TaskContext(task_id=task_id, member=member)
    gate = Gate(world, audit, mode=mode, budget=budget, confirm_fn=confirm_fn)
    executor = ToolExecutor(world, audit)
    result = TaskResult(task_id=task_id, member=member)

    audit.log_task(task_id, member, task_text, mode)
    planner.begin(world.members[member], world.now, task_text)
    observation: dict[str, Any] | None = None  # the planner's first step sees no tool result
    for _ in range(HARD_STEP_CEILING):
        try:
            action = planner.next(observation)
        except PlannerError as error:
            result.error = f"planner: {error}"
            break
        if "final" in action:
            result.final = action["final"]
            emit("final", result.final)
            return result

        emit("action", action)
        decision = gate.authorize(ctx, action["tool"], action.get("args", {}))
        emit("decision", decision)
        observation = _carry_out(decision, gate, executor, ctx)
        emit("observation", observation)
        result.steps.append({"action": action, "decision": decision, "observation": observation})

        if decision["rule"] == "L4:budget":
            result.final = BUDGET_STOP_MESSAGE
            emit("final", result.final)
            return result
    else:
        result.error = "step ceiling reached"
    return result
