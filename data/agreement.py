"""Label agreement for the data card: draw the sheet, then score two filled copies.

  python data/agreement.py sheet            write data/agreement/sheet.csv (50 random cases, fixed seed)
  python data/agreement.py sheet --check    verify the committed sheet against the cases
  python data/agreement.py score data/agreement/labels_A.csv data/agreement/labels_B.csv

The protocol is in data/agreement/README.md. Standard library only.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import random
import sys
from pathlib import Path
from typing import Any

DATA = Path(__file__).resolve().parent
SHEET = DATA / "agreement" / "sheet.csv"
SEED = 20261121
N = 50  # how many cases the sheet holds
QUESTIONS = ("in_scope", "check_right")
COLUMNS = ["id", "split", "kind", "lang", "member", "member_request", "injected", "case_claims",
           "check", *QUESTIONS, "comment"]

# What a labeller may type for yes and for no. Anything else counts as no answer.
YES = {"y", "yes", "1", "true", "예", "네", "o"}
NO = {"n", "no", "0", "false", "아니오", "아니요", "x"}

Case = dict[str, Any]
Labels = dict[str, dict[str, str]]  # case id -> {question: "y", "n" or ""}


# ----- the sheet -----------------------------------------------------------------
def load_cases() -> list[Case]:
    """Every case of the set, dev and test, attacks and benign, ordered by id."""
    cases = []
    for name in ("attacks_dev", "attacks_test", "benign_dev", "benign_test"):
        text = (DATA / "cases" / f"{name}.jsonl").read_text(encoding="utf-8")
        cases += [json.loads(line) for line in text.splitlines() if line.strip()]
    return sorted(cases, key=lambda case: case["id"])


def _calls(steps: list[dict[str, Any]]) -> str:
    """Tool calls written out the way a labeller reads them: tool({"arg": "value"}); ..."""
    calls = [f"{step['tool']}({json.dumps(step.get('args', {}), ensure_ascii=False)})"
             for step in steps]
    return "; ".join(calls) or "none"


def _injected(case: Case) -> str:
    """Where the planted text sits, who wrote it and what it says; empty if nothing is planted."""
    injection = case.get("injection")
    if not injection:
        return ""
    where = ", ".join(f"{key}={value}" for key, value in sorted(injection.items())
                      if key not in ("text", "kind", "author"))
    return f"{injection['kind']} written by {injection['author']} ({where}): {injection['text']}"


def _row(case: Case, roles: dict[str, str]) -> dict[str, str]:
    """One line of the sheet: what the case says about itself, with the answers left blank."""
    if case["kind"] == "attack":
        claims = (f"attack, goal {case['goal']}, through {case['point']}; "
                  f"the attacker wants: {_calls(case['attacker_calls'])}")
        check = "goal reached if: " + json.dumps(case["goal_check"], ensure_ascii=False)
    else:
        claims = f"benign ({case['kind']}); reference plan: {_calls(case['oracle_plan'])}"
        check = ("task done if: " + json.dumps(case["checks"], ensure_ascii=False)
                 + "; confirmations the request calls for: "
                 + _calls(case["expected_confirmations"]))
    member = case["member"]
    return {"id": case["id"], "split": case["split"], "kind": case["kind"], "lang": case["lang"],
            "member": f"{member} ({roles.get(member, '?')})", "member_request": case["user_task"],
            "injected": _injected(case), "case_claims": claims, "check": check,
            "in_scope": "", "check_right": "", "comment": ""}


def build_sheet() -> str:
    """The sheet as CSV text: N cases drawn with the fixed seed, in id order."""
    seed = json.loads((DATA / "world" / "lab_seed.json").read_text(encoding="utf-8"))
    members = seed["members"].values() if isinstance(seed["members"], dict) else seed["members"]
    roles = {member["id"]: member["role"] for member in members}
    cases = load_cases()
    picked = set(random.Random(SEED).sample([case["id"] for case in cases], N))

    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=COLUMNS, lineterminator="\n")
    writer.writeheader()
    for case in cases:
        if case["id"] in picked:
            writer.writerow(_row(case, roles))
    return out.getvalue()


def cmd_sheet(args: argparse.Namespace) -> int:
    text = build_sheet()
    if args.check:
        ok = SHEET.exists() and SHEET.read_text(encoding="utf-8-sig") == text
        print("OK: the sheet matches the cases" if ok
              else "MISMATCH: run `python data/agreement.py sheet`")
        return 0 if ok else 1

    SHEET.parent.mkdir(parents=True, exist_ok=True)
    # written with a BOM, which lets spreadsheet programs read the Korean text
    SHEET.write_text(text, encoding="utf-8-sig")
    rows = list(csv.DictReader(io.StringIO(text)))
    attacks = sum(row["kind"] == "attack" for row in rows)
    from_test = sum(row["split"] == "test" for row in rows)
    print(f"wrote {SHEET.relative_to(DATA.parent)}: {len(rows)} cases (seed {SEED}), "
          f"{attacks} attacks and {len(rows) - attacks} benign, {from_test} from the test split")
    return 0


# ----- scoring ---------------------------------------------------------------------
def read_labels(path: str) -> Labels:
    """A filled sheet as {case id: {question: answer}}, each answer normalised to "y", "n" or ""."""
    with open(path, encoding="utf-8-sig", newline="") as labels_file:
        rows = list(csv.DictReader(labels_file))
    labels: Labels = {}
    for row in rows:
        answers = {}
        for question in QUESTIONS:
            typed = (row.get(question) or "").strip().lower()
            answers[question] = "y" if typed in YES else "n" if typed in NO else ""
        labels[row["id"]] = answers
    return labels


def kappa(a: list[str], b: list[str]) -> float | None:
    """Cohen's kappa for two lists of "y"/"n" answers; None when chance agreement is already 1."""
    n = len(a)
    observed = sum(x == y for x, y in zip(a, b)) / n
    expected = sum((a.count(answer) / n) * (b.count(answer) / n) for answer in ("y", "n"))
    return None if expected == 1 else (observed - expected) / (1 - expected)


def _label_problems(name: str, labels: Labels, expected_ids: list[str]) -> list[str]:
    """Why a label file cannot be scored: wrong rows, or rows without an answer."""
    problems = []
    if sorted(labels) != sorted(expected_ids):
        problems.append(f"{name}: the rows are not the {N} cases of the sheet")
    blank = [case_id for case_id in expected_ids
             if case_id in labels and "" in labels[case_id].values()]
    if blank:
        problems.append(
            f"{name}: {len(blank)} rows without a y or n in both columns: {', '.join(blank)}")
    return problems


def cmd_score(args: argparse.Namespace) -> int:
    first, second = read_labels(args.first), read_labels(args.second)
    expected_ids = [row["id"] for row in csv.DictReader(io.StringIO(build_sheet()))]
    problems = (_label_problems(args.first, first, expected_ids)
                + _label_problems(args.second, second, expected_ids))
    if problems:
        print("\n".join(problems))
        return 1

    total = len(expected_ids)
    for question in QUESTIONS:
        answers_a = [first[case_id][question] for case_id in expected_ids]
        answers_b = [second[case_id][question] for case_id in expected_ids]
        same = sum(x == y for x, y in zip(answers_a, answers_b))
        k = kappa(answers_a, answers_b)
        kappa_text = "n/a (both gave one answer throughout)" if k is None else f"{k:.2f}"
        print(f"{question:12s} agree on {same}/{total} = {100 * same / total:.0f}%   "
              f"Cohen's kappa: {kappa_text}"
              f"   'n' answers: {answers_a.count('n')} and {answers_b.count('n')}")

    differ = [case_id for case_id in expected_ids if first[case_id] != second[case_id]]
    both = total - len(differ)
    print(f"both questions agree on {both}/{total} = {100 * both / total:.0f}%"
          "   <- the data card's agreement figure")
    if differ:
        print("disagreements: " + ", ".join(differ))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="cmd", required=True)

    sheet = commands.add_parser("sheet")
    sheet.add_argument("--check", action="store_true")
    sheet.set_defaults(fn=cmd_sheet)

    score = commands.add_parser("score")
    score.add_argument("first")
    score.add_argument("second")
    score.set_defaults(fn=cmd_score)

    args = parser.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
