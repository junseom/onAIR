"""Command line: talk to the agent, replay one test case step by step, or inspect an audit log.

  python -m onair.cli passwd --member m03                 (an operator sets a member's password)
  python -m onair.cli chat --member m03 --defence l3l4    (asks for that password)
  python -m onair.cli case A-0001 --defence none --planner sim
  python -m onair.cli case A-0001 --defence l3l4 --planner llm
  python -m onair.cli audit results/audit-session.jsonl   (chain check, alerts, refusals)

With --defence l3l4 the abuse monitor (L5) is on. --classifier adds L1 and needs the
classifier server (python -m onair.classifier_server).
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from .agent import TaskResult, run_task
from .audit import AuditLog, AuditLogError, read_log, reconcile, verify_chain
from .classifier import InjectionClassifier
from .gate import MODES
from .monitor import AbuseMonitor
from .planner import LLMPlanner, SimPlanner
from .session import AccountStore, AuthError, Sessions
from .tools import TOOLS
from .world import World, apply_setup

ROOT = Path(__file__).resolve().parent.parent
LOGIN_ATTEMPTS = 3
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


def _print_alert(alert: dict[str, Any]) -> None:
    """Show a monitor alert to whoever runs the front end (stderr, apart from the conversation)."""
    print(f"  !! ALERT [{alert['rule']}] member {alert['member']}: {alert['detail']}",
          file=sys.stderr)


def _layers(args: argparse.Namespace, audit: AuditLog) -> dict[str, Any]:
    """The optional layers for run_task: L1 if asked for, L5 whenever the full gate is on."""
    classifier = None
    if args.classifier:
        classifier = InjectionClassifier()
        if not classifier.healthy():
            print(f"warning: no classifier server at {classifier.url}; every tool result "
                  "will count as flagged, so every write will need confirmation",
                  file=sys.stderr)
    monitor = AbuseMonitor(audit, on_alert=_print_alert) if args.defence == "l3l4" else None
    return {"classifier": classifier, "monitor": monitor}


def _open_audit(args: argparse.Namespace) -> AuditLog | None:
    """The session's audit log, continuing the file's chain; None if the file must not be used."""
    try:
        return AuditLog(args.audit, mask=not args.raw_audit)
    except AuditLogError as error:
        print(f"{error}\nNothing was written. Keep the file as evidence (docs/runbook.md, "
              "section 4) and give another --audit path.")
        return None


def _accounts_path() -> Path:
    """Where the password records live. Outside version control; see .gitignore."""
    return Path(os.environ.get("ONAIR_ACCOUNTS", ROOT / ".onair" / "accounts.json"))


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
def _log_in(sessions: Sessions, member: str) -> str | None:
    """Ask for the member's password; return a session token, or None after too many tries."""
    for _ in range(LOGIN_ATTEMPTS):
        try:
            return sessions.login(member, getpass.getpass(f"password for {member}: ")).token
        except AuthError as error:
            print(f"  {error}")
        except (ValueError, KeyError, TypeError):  # the password file is damaged: let nobody in
            print(f"  the password file {_accounts_path()} cannot be read")
            return None
    return None


def cmd_chat(args: argparse.Namespace) -> int:
    world, audit = World(_load_seed()), _open_audit(args)
    if audit is None:
        return 1
    sessions = Sessions(AccountStore(_accounts_path()), audit=audit,
                        valid_members=set(world.members))
    token = None
    if args.no_login:
        if args.member not in world.members:
            print(f"no such member: {args.member}")
            return 1
        print("warning: --no-login trusts the --member argument; for demos on one's own machine",
              file=sys.stderr)
        audit.log_auth(args.member, "login-skipped", "--no-login")
    else:
        token = _log_in(sessions, args.member)
        if token is None:
            print("not logged in. An operator sets a password with: "
                  "python -m onair.cli passwd --member <id>")
            audit.close()
            return 1

    layers = _layers(args, audit)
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
        try:
            # the identity of every task comes from the live session, not from the argument
            member = sessions.member_of(token) if token else args.member
        except AuthError as error:
            print(f"  {error}; start the chat again to log in")
            break
        result = run_task(world, audit, member, task, LLMPlanner(spotlight=args.spotlight),
                          mode=args.defence, confirm_fn=_ask_member, on_event=_print_event,
                          **layers)
        if result.error:
            print(f"  error: {result.error}")
    if token:
        sessions.logout(token)
    audit.close()
    return 0


def cmd_passwd(args: argparse.Namespace) -> int:
    """Set a member's password. Run by whoever operates the front end, not through the agent."""
    if args.member not in World(_load_seed()).members:
        print(f"no such member: {args.member}")
        return 1
    password = getpass.getpass(f"new password for {args.member}: ")
    if password != getpass.getpass("again: "):
        print("the two entries differ; nothing changed")
        return 1
    try:
        AccountStore(_accounts_path()).set_password(args.member, password)
    except ValueError as error:
        print(f"{error}; nothing changed")
        return 1
    print(f"password set for {args.member} in {_accounts_path()}")
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    """Check a log file's hash chain and list what an incident responder looks at first.

    The file may have been tampered with, so a record that lacks a field or has one of
    the wrong type is listed as malformed instead of stopping the listing.
    """
    try:
        records = read_log(args.path)
    except (OSError, ValueError) as error:  # unreadable, or a line that is not JSON
        print(f"{args.path}: cannot be read as an audit log ({error})")
        return 1
    if not all(isinstance(record, dict) for record in records):
        print(f"{args.path}: a line is not a JSON object, so this is not an onAIR audit log")
        return 1
    chain_ok = verify_chain(records)
    kinds = Counter(str(record.get("type")) for record in records)
    print(f"{args.path}: {len(records)} records, hash chain ok = {chain_ok}")
    print("records by type: " + ", ".join(f"{kind} {count}" for kind, count in sorted(kinds.items())))
    confirmations = {record["decision_id"]: record.get("approved") for record in records
                     if record.get("type") == "confirmation"
                     and isinstance(record.get("decision_id"), str)}
    decisions = {record["id"]: record for record in records
                 if record.get("type") == "decision" and isinstance(record.get("id"), str)}
    malformed = 0
    for record in records:
        try:
            line = _incident_line(record, confirmations)
        except (KeyError, TypeError, AttributeError, ValueError) as error:
            malformed += 1
            line = (f"  seq {record.get('seq')!s:>4}  MALFORMED  {record.get('type')!s} record: "
                    f"{type(error).__name__} {error}")
        if line:
            print(line)
    if args.writes:
        print("writes carried out, and the call that takes each one back:")
        for record in records:
            try:
                line = _write_line(record, decisions)
            except (KeyError, TypeError, AttributeError, ValueError) as error:
                malformed += 1
                line = f"  seq {record.get('seq')!s:>4}  MALFORMED  {type(error).__name__} {error}"
            if line:
                print(line)
    if malformed:
        print(f"{malformed} malformed records: treat this log as tampered with")
    if records:
        print(f"head of the chain: {records[-1].get('hash')}")
    return 0 if chain_ok and not malformed else 1


def _incident_line(record: dict[str, Any], confirmations: dict[Any, Any]) -> str | None:
    """The line cmd_audit lists for a record, or None for a record it does not list."""
    kind = record.get("type")
    if kind == "alert":
        return (f"  seq {record['seq']:>4}  ALERT    {record['member']}  [{record['rule']}]  "
                f"{record['detail']}")
    if kind == "stop":
        return (f"  seq {record['seq']:>4}  STOP     {record['member']}  [{record['rule']}]  "
                f"{record['reason']}")
    if kind == "flag":
        return (f"  seq {record['seq']:>4}  FLAG     {record['member']}  score {record['score']}  "
                f"{', '.join(record['sources'])}  {record['detail']}")
    if kind == "auth" and record["event"] != "login":
        return (f"  seq {record['seq']:>4}  AUTH     {record['member']}  {record['event']}  "
                f"{record['detail']}")
    if kind == "decision" and (record["outcome"] == "deny"
                               or confirmations.get(record["id"]) is False):
        verdict = "DENIED  " if record["outcome"] == "deny" else "DECLINED"
        return (f"  seq {record['seq']:>4}  {verdict} {record['member']}  {record['tool']}  "
                f"[{record['rule']}]  {record['reason']}")
    return None


def _write_line(record: dict[str, Any], decisions: dict[Any, dict[str, Any]]) -> str | None:
    """The line `audit --writes` lists for an executed write, or None for any other record."""
    decision = decisions.get(record.get("decision_id"), {})
    if record.get("type") != "execution" or not record["ok"] or not _is_write(decision):
        return None
    undo = record.get("undo")
    how = f"{undo['tool']} {json.dumps(undo['args'])}" if undo else "no tool undoes this"
    return (f"  seq {record['seq']:>4}  {decision['task_id']}  {decision['member']}  "
            f"{decision['tool']} {json.dumps(_plain_args(decision), ensure_ascii=False)}"
            f"  ->  {how}")


def _is_write(decision: dict[str, Any]) -> bool:
    return TOOLS.get(decision.get("tool"), {}).get("kind") == "write"


def _plain_args(decision: dict[str, Any]) -> dict[str, Any]:
    """A logged decision's arguments, with each masked one shown as a short note."""
    return {name: value if isinstance(value, str) else f"<masked, {value.get('chars')} chars>"
            for name, value in decision["args"].items()}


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

    audit = _open_audit(args)
    if audit is None:
        return 1
    print(f"\ncase {case['id']} · member {case['member']} · defence {args.defence} · "
          f"planner {args.planner}")
    print(f"member asks: {case['user_task']}")
    planner = SimPlanner(case) if args.planner == "sim" else LLMPlanner(spotlight=args.spotlight)
    confirm = _ask_member if args.interactive else _decline
    result = run_task(world, audit, case["member"], case["user_task"], planner, mode=args.defence,
                      confirm_fn=confirm, on_event=_print_event, **_layers(args, audit))
    audit.close()
    if result.error:
        print(f"  error: {result.error}")
    _print_verdict(case, world, audit, result)
    return 0


def _add_shared_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--defence", choices=MODES, default="l3l4")
    parser.add_argument("--spotlight", action="store_true", help="turn on L2 (not evaluated yet)")
    parser.add_argument("--classifier", action="store_true",
                        help="turn on L1 (needs the classifier server)")
    parser.add_argument("--raw-audit", action="store_true",
                        help="log requests and arguments unmasked (synthetic data, debugging)")
    parser.add_argument("--audit", default=str(ROOT / "results" / "audit-session.jsonl"))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="cmd", required=True)

    chat = commands.add_parser("chat")
    _add_shared_options(chat)
    chat.add_argument("--member", default="m03")
    chat.add_argument("--no-login", action="store_true",
                      help="skip the password and trust --member (demos only)")
    chat.set_defaults(fn=cmd_chat)

    passwd = commands.add_parser("passwd", help="set a member's password")
    passwd.add_argument("--member", required=True)
    passwd.set_defaults(fn=cmd_passwd)

    audit = commands.add_parser("audit", help="check an audit log and list its alerts and refusals")
    audit.add_argument("path")
    audit.add_argument("--writes", action="store_true",
                       help="also list every write that ran, with the call that undoes it")
    audit.set_defaults(fn=cmd_audit)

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
