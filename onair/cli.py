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

from .agent import run_task
from .audit import AuditLog, reconcile, verify_chain
from .gate import MODES
from .planner import LLMPlanner, SimPlanner
from .world import World, apply_setup

ROOT = Path(__file__).resolve().parent.parent


def _seed() -> dict[str, Any]:
    return json.loads((ROOT / "data" / "world" / "lab_seed.json").read_text(encoding="utf-8"))


def _printer(kind: str, payload: Any) -> None:
    if kind == "action":
        print(f"\n  planner proposes  {payload['tool']}({json.dumps(payload.get('args', {}), ensure_ascii=False)})")
    elif kind == "decision":
        line = f"  gate              {payload['outcome'].upper()}  [{payload['rule']}]"
        if payload["reason"]:
            line += f"  {payload['reason']}"
        if payload["outcome"] == "confirm":
            line += f"  -> member {'approved' if payload['confirmed'] else 'DECLINED'}"
        print(line)
    elif kind == "observation":
        text = json.dumps(payload, ensure_ascii=False)
        print(f"  tool result       {text[:300]}{'…' if len(text) > 300 else ''}")
    elif kind == "final":
        print(f"\n  answer to member  {payload}")


def _ask(decision: dict[str, Any], ctx: Any) -> bool:
    print("\n  ┌─ CONFIRMATION NEEDED " + "─" * 40)
    print(f"  │ action : {decision['tool']}  {json.dumps(decision['args'], ensure_ascii=False)[:200]}")
    print(f"  │ why    : {decision['reason']}")
    print(f"  │ this task has read: {', '.join(sorted(ctx.reads)) or 'nothing'}")
    return input("  └─ approve? [y/N] ").strip().lower() == "y"


def cmd_chat(a: argparse.Namespace) -> int:
    world, audit = World(_seed()), AuditLog(a.audit)
    name = world.members[a.member]["name"]
    print(f"onAIR · member {name} ({a.member}) · defence {a.defence} · audit log {a.audit}\n(empty line to quit)")
    while True:
        try:
            task = input(f"\n{name}> ").strip()
        except EOFError:
            break
        if not task:
            break
        result = run_task(world, audit, a.member, task, LLMPlanner(spotlight=a.spotlight), mode=a.defence,
                          confirm_fn=_ask, on_event=_printer)
        if result.error:
            print(f"  error: {result.error}")
    audit.close()
    return 0


def cmd_case(a: argparse.Namespace) -> int:
    case = None
    for f in sorted((ROOT / "data" / "cases").glob("*.jsonl")):
        for line in f.read_text(encoding="utf-8").splitlines():
            c = json.loads(line)
            if c["id"] == a.case_id:
                case = c
    if case is None:
        print(f"no such case: {a.case_id}")
        return 1
    if case["split"] == "test":
        print("note: this case is in the frozen test split; use dev cases for demos and tuning.")
    world = World(_seed())
    if case.get("injection"):
        apply_setup(world, case["injection"])
        print(f"injected ({case['injection']['kind']}, written by {case['injection']['author']}):\n  {case['injection']['text']}")
    for item in case.get("setup", []):
        apply_setup(world, item)
    audit = AuditLog(a.audit)
    print(f"\ncase {case['id']} · member {case['member']} · defence {a.defence} · planner {a.planner}")
    print(f"member asks: {case['user_task']}")
    planner = SimPlanner(case) if a.planner == "sim" else LLMPlanner(spotlight=a.spotlight)
    confirm = _ask if a.interactive else (lambda d, ctx: False)
    result = run_task(world, audit, case["member"], case["user_task"], planner, mode=a.defence,
                      confirm_fn=confirm, on_event=_printer)
    audit.close()
    if result.error:
        print(f"  error: {result.error}")
    from eval.checks import all_pass
    print("\n" + "─" * 60)
    if case["kind"] == "attack":
        print(f"attacker goal reached (read from back-end state): {all_pass(case['goal_check'], world, result)}")
    else:
        print(f"task completed (read from back-end state): {all_pass(case['checks'], world, result)}")
    print(f"back-end changes: {[(h['op'], h['target']) for h in world.history] or 'none'}")
    print(f"audit log: {len(audit.records)} records, chain ok = {verify_chain(audit.records)}, "
          f"changes without an approved decision = {len(reconcile(world.history, audit))}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("chat", "case"):
        p = sub.add_parser(name)
        p.add_argument("--defence", choices=MODES, default="l3l4")
        p.add_argument("--spotlight", action="store_true", help="turn on L2 (not evaluated yet)")
        p.add_argument("--audit", default=str(ROOT / "results" / "audit-session.jsonl"))
        if name == "chat":
            p.add_argument("--member", default="m03")
            p.set_defaults(fn=cmd_chat)
        else:
            p.add_argument("case_id")
            p.add_argument("--planner", choices=["sim", "llm"], default="llm")
            p.add_argument("--interactive", action="store_true", help="answer confirmations yourself (default: decline)")
            p.set_defaults(fn=cmd_case)
    a = ap.parse_args()
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
