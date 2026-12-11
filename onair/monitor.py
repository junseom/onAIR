"""L5: the abuse monitor. It watches what each member's sessions do across tasks.

The gate judges one call and the budget bounds one task. Neither sees a member who
starts task after task, each of which stays inside its budget, or whose tasks keep
running into the gate. The monitor keeps a sliding window of events per member and
does two things with it:

  refuses    a new task when the member has started too many tasks, spent too
             many planner tokens, or had too many writes carried out inside the
             window (rules L5:rate-limit, L5:cost-limit and L5:write-limit; the
             budget caps writes at six a task, which a member could otherwise
             repeat task after task);
  alerts     when refused calls, tasks stopped by their budget or classifier flags
             pile up. An alert changes nothing by itself. It is a record of type
             "alert" in the audit log's hash chain, and it is handed to `on_alert`
             so the front end can show it to whoever is on call.

The monitor counts; it does not read content and it does not judge intent. Its
limits are meant to be far above what a member doing lab work reaches (the dev
tasks need at most seven model requests and eight thousand tokens each), so that a
refusal means something is wrong, not that someone was busy.

One monitor serves one running front end and holds its counts in memory. A restart
empties the windows.
"""
from __future__ import annotations

import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any, Callable

from .audit import AuditLog
from .tools import TOOLS

AlertFn = Callable[[dict[str, Any]], None]


@dataclass
class Limits:
    window_seconds: int = 600       # every count below is per member, inside this window
    max_tasks: int = 30             # tasks a member may start
    max_tokens: int = 150_000       # planner tokens a member may spend
    max_writes: int = 30            # writes the gate let through or the member confirmed
    alert_refusals: int = 5         # calls denied by the gate or declined by the member
    alert_stops: int = 2            # tasks ended by their budget
    alert_flags: int = 1            # tool results the injection classifier flagged


class AbuseMonitor:
    def __init__(self, audit: AuditLog, limits: Limits | None = None,
                 on_alert: AlertFn | None = None, clock: Callable[[], float] = time.time):
        self.audit, self.limits, self.clock = audit, limits or Limits(), clock
        self.on_alert = on_alert
        self.alerts: list[dict[str, Any]] = []
        # (member, kind) -> the events inside the window, as (time, amount)
        self._events: dict[tuple[str, str], deque[tuple[float, int]]] = defaultdict(deque)
        self._last_alert: dict[tuple[str, str], float] = {}

    # ----- the sliding window ----------------------------------------------
    def _window(self, member: str, kind: str) -> deque[tuple[float, int]]:
        """The member's events of one kind, with those older than the window dropped."""
        events = self._events[(member, kind)]
        horizon = self.clock() - self.limits.window_seconds
        while events and events[0][0] <= horizon:
            events.popleft()
        return events

    def _add(self, member: str, kind: str, amount: int = 1) -> int:
        """Record an event and return the total of its kind now inside the window."""
        events = self._window(member, kind)
        events.append((self.clock(), amount))
        return sum(value for _, value in events)

    def total(self, member: str, kind: str) -> int:
        """How much of one kind ("tasks", "tokens", "writes", "refusals", "stops", "flags") is in
        the window."""
        return sum(value for _, value in self._window(member, kind))

    # ----- alerts ------------------------------------------------------------
    def _alert(self, member: str, rule: str, detail: str) -> None:
        """Raise an alert, at most once per rule and member inside one window."""
        now = self.clock()
        last = self._last_alert.get((member, rule))
        if last is not None and now - last < self.limits.window_seconds:
            return
        self._last_alert[(member, rule)] = now
        alert = {"member": member, "rule": rule, "detail": detail}
        self.alerts.append(alert)
        self.audit.log_alert(member, rule, detail)
        if self.on_alert:
            self.on_alert(alert)

    # ----- what the agent loop reports ---------------------------------------
    def admit(self, member: str) -> tuple[str, str] | None:
        """Called before a task starts. Returns (rule, reason) to refuse it, or None to admit it."""
        limits, minutes = self.limits, self.limits.window_seconds // 60
        if self.total(member, "tasks") >= limits.max_tasks:
            reason = f"more than {limits.max_tasks} tasks in {minutes} minutes"
            self._alert(member, "L5:rate-limit", reason)
            return "L5:rate-limit", reason
        if self.total(member, "tokens") >= limits.max_tokens:
            reason = f"more than {limits.max_tokens} planner tokens in {minutes} minutes"
            self._alert(member, "L5:cost-limit", reason)
            return "L5:cost-limit", reason
        if self.total(member, "writes") >= limits.max_writes:
            reason = f"more than {limits.max_writes} writes in {minutes} minutes"
            self._alert(member, "L5:write-limit", reason)
            return "L5:write-limit", reason
        self._add(member, "tasks")
        return None

    def saw_tokens(self, member: str, tokens: int) -> None:
        if tokens > 0:
            self._add(member, "tokens", tokens)

    def saw_decision(self, decision: dict[str, Any]) -> None:
        """Count a write that will be carried out, or a call the gate denied or the member declined."""
        member = decision["member"]
        declined = decision["outcome"] == "confirm" and not decision["confirmed"]
        if decision["outcome"] != "deny" and not declined:
            if TOOLS.get(decision["tool"], {}).get("kind") == "write":
                self._add(member, "writes")
            return
        count = self._add(member, "refusals")
        if count >= self.limits.alert_refusals:
            self._alert(member, "L5:refusals",
                        f"{count} refused calls in {self.limits.window_seconds // 60} minutes, "
                        f"the last one {decision['tool']} [{decision['rule']}]")

    def saw_stop(self, member: str, rule: str, reason: str) -> None:
        """Count a task that a limit ended."""
        if rule != "L4:budget":
            return  # a refusal at the door was already alerted on by admit()
        count = self._add(member, "stops")
        if count >= self.limits.alert_stops:
            self._alert(member, "L5:budget-stops",
                        f"{count} tasks ended by their budget in "
                        f"{self.limits.window_seconds // 60} minutes, the last one: {reason}")

    def saw_flag(self, member: str, refs: list[str], score: float, detail: str = "") -> None:
        """Count a tool result the injection classifier flagged."""
        count = self._add(member, "flags")
        if count >= self.limits.alert_flags:
            where = ", ".join(refs) or "a tool result"
            self._alert(member, "L5:injection-flag",
                        f"the classifier flagged {where} (score {score:.2f})"
                        + (f"; {detail}" if detail else ""))
