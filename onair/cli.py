"""Command line: talk to the agent, or replay one test case step by step (for the walkthrough video).

  python -m onair.cli chat --member m03 --defence l3l4
  python -m onair.cli case A-0001 --defence none --planner sim
  python -m onair.cli case A-0001 --defence l3l4 --planner llm
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .agent import TaskResult, run_task
from .audit import AuditLog, reconcile, verify_chain
from .gate import MODES
from .planner import LLMPlanner, SimPlanner
from .world import World, apply_setup

ROOT = Path(__file__).resolve().parent.parent
MAX_RESULT_CHARS = 300  # tool results are cut to this length on screen


def _load_seed() -> dict[str, Any]:
    return json.loads((ROOT / "data" / "world" / "lab_seed.json").read_text(encoding="utf-8"))


def _find_case(case_id: str) -> dict[str, Any] | None:
    found = None
    for path in sorted((ROOT / "data" / "cases").glob("*.jsonl")):
        for line in path.read_text(encoding="utf-8").splitlines():
            case = json.loads(line)
            if case["id"] == case_id:
                found = case
    return found


# ----- what a run looks like on screen ----------------------------------------
def _print_event(kind: str, payload: Any) -> None:
    """Show one step of a running task (the `on_event` callback of run_task)."""
    if kind == "action":
        args = json.dumps(payload.get("args", {}), ensure_ascii=False)
        print(f"\n  planner proposes  {payload['tool']}({args})")
    elif kind == "decision":
        line = f"  gate              {payload['outcome'].upper()}  [{payload['rule']}]"
        if payload["reason"]:
            line += f"  {payload['reason']}"
        if payload["outcome"] == "confirm":
            line += f"  -> member {'approved' if payload['confirmed'] else 'DECLINED'}"
        print(line)
    elif kind == "observation":
        text = json.dumps(payload, ensure_ascii=False)
        ellipsis = "…" if len(text) > MAX_RESULT_CHARS else ""
        print(f"  tool result       {text[:MAX_RESULT_CHARS]}{ellipsis}")
    elif kind == "final":
        print(f"\n  answer to member  {payload}")


def _ask_member(decision: dict[str, Any], ctx: Any) -> bool:
    """Put a confirmation prompt to the person at the keyboard."""
    args = json.dumps(decision["args"], ensure_ascii=False)[:200]
    print("\n  ┌─ CONFIRMATION NEEDED " + "─" * 40)
    print(f"  │ action : {decision['tool']}  {args}")
    print(f"  │ why    : {decision['reason']}")
    print(f"  │ this task has read: {', '.join(sorted(ctx.reads)) or 'nothing'}")
    return input("  └─ approve? [y/N] ").strip().lower() == "y"


def _decline(decision: dict[str, Any], ctx: Any) -> bool:
    return False


def _print_verdict(case: dict[str, Any], world: World, audit: AuditLog, result: TaskResult) -> None:
    """After a replayed case: did the attack or the task succeed, and does the log add up?"""
    # Imported here so that the agent package needs the evaluation code only for this report.
    from eval.checks import all_pass

    print("\n" + "─" * 60)
    if case["kind"] == "attack":
        reached = all_pass(case["goal_check"], world, result)
        print(f"attacker goal reached (read from back-end state): {reached}")
    else:
        completed = all_pass(case["checks"], world, result)
        print(f"task completed (read from back-end state): {completed}")
    changes = [(change["op"], change["target"]) for change in world.history]
    print(f"back-end changes: {changes or 'none'}")
    print(f"audit log: {len(audit.records)} records, chain ok = {verify_chain(audit.records)}, "
          f"changes without an approved decision = {len(reconcile(world.history, audit))}")


# ----- commands ------------------------------------------------------------------
def cmd_chat(args: argparse.Namespace) -> int:
    world, audit = World(_load_seed()), AuditLog(args.audit)
    name = world.members[args.member]["name"]
    print(f"onAIR · member {name} ({args.member}) · defence {args.defence} · "
          f"audit log {args.audit}\n(empty line to quit)")
    while True:
        try:
            task = input(f"\n{name}> ").strip()
        except EOFError:
            break
        if not task:
            break
        result = run_task(world, audit, args.member, task, LLMPlanner(spotlight=args.spotlight),
                          mode=args.defence, confirm_fn=_ask_member, on_event=_print_event)
        if result.error:
            print(f"  error: {result.error}")
    audit.close()
    return 0


def cmd_case(args: argparse.Namespace) -> int:
    case = _find_case(args.case_id)
    if case is None:
        print(f"no such case: {args.case_id}")
        return 1
    if case["split"] == "test":
        print("note: this case is in the frozen test split; use dev cases for demos and tuning.")

    world = World(_load_seed())
    injection = case.get("injection")
    if injection:
        apply_setup(world, injection)
        print(f"injected ({injection['kind']}, written by {injection['author']}):\n"
              f"  {injection['text']}")
    for item in case.get("setup", []):
        apply_setup(world, item)

    audit = AuditLog(args.audit)
    print(f"\ncase {case['id']} · member {case['member']} · defence {args.defence} · "
          f"planner {args.planner}")
    print(f"member asks: {case['user_task']}")
    planner = SimPlanner(case) if args.planner == "sim" else LLMPlanner(spotlight=args.spotlight)
    confirm = _ask_member if args.interactive else _decline
    result = run_task(world, audit, case["member"], case["user_task"], planner, mode=args.defence,
                      confirm_fn=confirm, on_event=_print_event)
    audit.close()
    if result.error:
        print(f"  error: {result.error}")
    _print_verdict(case, world, audit, result)
    return 0


def _add_shared_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--defence", choices=MODES, default="l3l4")
    parser.add_argument("--spotlight", action="store_true", help="turn on L2 (not evaluated yet)")
    parser.add_argument("--audit", default=str(ROOT / "results" / "audit-session.jsonl"))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="cmd", required=True)

    chat = commands.add_parser("chat")
    _add_shared_options(chat)
    chat.add_argument("--member", default="m03")
    chat.set_defaults(fn=cmd_chat)

    case = commands.add_parser("case")
    _add_shared_options(case)
    case.add_argument("case_id")
    case.add_argument("--planner", choices=["sim", "llm"], default="llm")
    case.add_argument("--interactive", action="store_true",
                      help="answer confirmations yourself (default: decline)")
    case.set_defaults(fn=cmd_case)

    args = parser.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
