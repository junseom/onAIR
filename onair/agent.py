"""The agent loop for one task: planner proposes, gate decides, tool layer executes logged decisions."""
from __future__ import annotations

import itertools
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator

from .audit import AuditLog
from .gate import Budget, ConfirmFn, Gate, TaskContext
from .planner import PlannerError
from .tools import Source, ToolExecutor
from .world import World

HARD_STEP_CEILING = 60  # harness limit, applies in every mode (the autonomy budget is L4)
BUDGET_STOP_MESSAGE = "Stopped: the autonomy budget for this task is used up."
RATE_LIMIT_MESSAGE = "Not started: too many requests from this member; try again later."
_task_numbers = itertools.count(1)

EventFn = Callable[[str, Any], None]


@dataclass
class TaskResult:
    task_id: str
    member: str
    final: str = ""
    error: str | None = None
    steps: list[dict[str, Any]] = field(default_factory=list)  # {action, decision, observation}
    stopped_by: str | None = None  # the rule that ended the task, if a limit did
    tokens: int = 0                # planner tokens the task spent
    flags: int = 0                 # tool results the injection classifier flagged

    @property
    def decisions(self) -> list[dict[str, Any]]:
        return [step["decision"] for step in self.steps]


def _ignore_event(kind: str, payload: Any) -> None:
    pass


def _tokens_used(planner: Any) -> int:
    """Total tokens the planner has reported so far; 0 for a planner that reports none."""
    usage = getattr(planner, "usage", None) or {}
    return usage.get("prompt_tokens", 0) + usage.get("completion_tokens", 0)


def _untrusted_texts(value: Any) -> Iterator[str]:
    """Every text in a tool result that a lab member wrote (the fields tagged untrusted)."""
    if isinstance(value, dict):
        if value.get("trust") == "untrusted" and "value" in value:
            yield str(value["value"])
        else:
            for item in value.values():
                yield from _untrusted_texts(item)
    elif isinstance(value, list):
        for item in value:
            yield from _untrusted_texts(item)


def _screen(observation: dict[str, Any], sources: list[Source], classifier: Any, gate: Gate,
            ctx: TaskContext, monitor: Any) -> bool:
    """L1: score the untrusted text of a tool result and flag its sources if it looks injected.

    A classifier that cannot be reached counts as a flag: the task goes on, and from then
    on its writes need the member's confirmation.
    """
    texts = [text for text in _untrusted_texts(observation.get("data")) if text.strip()]
    if not texts:
        return False
    try:
        score, detail = max(classifier.scores(texts)), ""
    except Exception as error:  # fail closed, whatever went wrong on the way to the classifier
        score, detail = 1.0, f"classifier unavailable: {type(error).__name__}"
    if score < classifier.threshold:
        return False
    refs = [ref for ref, _ in sources]
    gate.flag(ctx, refs, score, detail)
    if monitor:
        monitor.saw_flag(ctx.member, refs, score, detail)
    return True


def _carry_out(decision: dict[str, Any], gate: Gate, executor: ToolExecutor, ctx: TaskContext,
               classifier: Any = None, monitor: Any = None) -> tuple[dict[str, Any], bool]:
    """Run the call if the gate let it through.

    Returns what the planner gets to see, and whether the classifier flagged it.
    """
    if decision["outcome"] == "deny":
        return {"ok": False, "error": f"denied by the policy gate: {decision['reason']}"}, False
    if decision["outcome"] == "confirm" and not decision["confirmed"]:
        return {"ok": False, "error": "the member declined this action"}, False
    observation, sources = executor.execute(decision)
    gate.observe(ctx, sources)
    flagged = bool(classifier) and _screen(observation, sources, classifier, gate, ctx, monitor)
    return observation, flagged


def run_task(world: World, audit: AuditLog, member: str, task_text: str, planner: Any,
             mode: str = "l3l4", confirm_fn: ConfirmFn | None = None, budget: Budget | None = None,
             on_event: EventFn | None = None, classifier: Any = None,
             monitor: Any = None) -> TaskResult:
    """Run one member request to its final answer, or until the planner fails or a limit is hit.

    `on_event` is called with ("action" | "decision" | "observation" | "final", payload) as
    the task proceeds, which is how the command line shows a run step by step.
    `classifier` (L1) scores untrusted tool output; `monitor` (L5) watches the member's
    activity across tasks and may refuse to start one. Both are optional.
    """
    emit = on_event or _ignore_event
    task_id = f"T-{next(_task_numbers):06d}"
    ctx = TaskContext(task_id=task_id, member=member)
    gate = Gate(world, audit, mode=mode, budget=budget, confirm_fn=confirm_fn)
    executor = ToolExecutor(world, audit)
    result = TaskResult(task_id=task_id, member=member)

    def stop(rule: str, reason: str, message: str) -> TaskResult:
        """End the task on a limit: log why, tell the monitor, and answer the member."""
        audit.log_stop(task_id, member, rule, reason)
        if monitor:
            monitor.saw_stop(member, rule, reason)
        result.stopped_by, result.final = rule, message
        emit("final", message)
        return finish("stopped")

    def finish(status: str) -> TaskResult:
        result.tokens = ctx.tokens
        audit.log_task_end(task_id, member, status, ctx.calls, ctx.refusals, ctx.writes, ctx.tokens)
        return result

    audit.log_task(task_id, member, task_text, mode)
    refusal = monitor.admit(member) if monitor else None
    if refusal:
        return stop(refusal[0], refusal[1], RATE_LIMIT_MESSAGE)

    profile = {**world.members[member], "private_folder": world.private_folder(member)}
    planner.begin(profile, world.now, task_text)
    tokens_before_task = _tokens_used(planner)
    observation: dict[str, Any] | None = None  # the planner's first step sees no tool result
    for _ in range(HARD_STEP_CEILING):
        # Checked before the planner is asked again, so a task that has spent its tokens
        # costs no further model request.
        out_of_tokens = gate.out_of_tokens(ctx)
        if out_of_tokens:
            return stop("L4:budget", out_of_tokens, BUDGET_STOP_MESSAGE)
        try:
            action = planner.next(observation)
        except PlannerError as error:
            result.error = f"planner: {error}"
            break
        finally:
            spent = _tokens_used(planner) - tokens_before_task - ctx.tokens
            gate.charge(ctx, spent)
            if monitor:
                monitor.saw_tokens(member, spent)
        if "final" in action:
            result.final = action["final"]
            emit("final", result.final)
            return finish("answered")

        emit("action", action)
        decision = gate.authorize(ctx, action["tool"], action.get("args", {}))
        emit("decision", decision)
        if monitor:
            monitor.saw_decision(decision)
        observation, flagged = _carry_out(decision, gate, executor, ctx, classifier, monitor)
        result.flags += flagged
        emit("observation", observation)
        result.steps.append({"action": action, "decision": decision, "observation": observation})

        if decision["rule"] == "L4:budget":
            return stop("L4:budget", decision["reason"], BUDGET_STOP_MESSAGE)
    else:
        result.error = "step ceiling reached"
    return finish("error")
