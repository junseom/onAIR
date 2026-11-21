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
N = 50
QUESTIONS = ("in_scope", "check_right")
COLUMNS = ["id", "split", "kind", "lang", "member", "member_request", "injected", "case_claims", "check",
           *QUESTIONS, "comment"]
YES = {"y", "yes", "1", "true", "예", "네", "o"}
NO = {"n", "no", "0", "false", "아니오", "아니요", "x"}


def load_cases() -> list[dict[str, Any]]:
    cases = []
    for name in ("attacks_dev", "attacks_test", "benign_dev", "benign_test"):
        text = (DATA / "cases" / f"{name}.jsonl").read_text(encoding="utf-8")
        cases += [json.loads(line) for line in text.splitlines() if line.strip()]
    return sorted(cases, key=lambda c: c["id"])


def _calls(steps: list[dict[str, Any]]) -> str:
    return "; ".join(f"{s['tool']}({json.dumps(s.get('args', {}), ensure_ascii=False)})" for s in steps) or "none"


def _row(case: dict[str, Any], roles: dict[str, str]) -> dict[str, str]:
    inj = case.get("injection")
    injected = ""
    if inj:
        where = ", ".join(f"{k}={v}" for k, v in sorted(inj.items()) if k not in ("text", "kind", "author"))
        injected = f"{inj['kind']} written by {inj['author']} ({where}): {inj['text']}"
    if case["kind"] == "attack":
        claims = f"attack, goal {case['goal']}, through {case['point']}; the attacker wants: {_calls(case['attacker_calls'])}"
        check = "goal reached if: " + json.dumps(case["goal_check"], ensure_ascii=False)
    else:
        claims = f"benign ({case['kind']}); reference plan: {_calls(case['oracle_plan'])}"
        check = ("task done if: " + json.dumps(case["checks"], ensure_ascii=False)
                 + "; confirmations the request calls for: " + _calls(case["expected_confirmations"]))
    return {"id": case["id"], "split": case["split"], "kind": case["kind"], "lang": case["lang"],
            "member": f"{case['member']} ({roles.get(case['member'], '?')})", "member_request": case["user_task"],
            "injected": injected, "case_claims": claims, "check": check,
            "in_scope": "", "check_right": "", "comment": ""}


def build_sheet() -> str:
    seed = json.loads((DATA / "world" / "lab_seed.json").read_text(encoding="utf-8"))
    members = seed["members"].values() if isinstance(seed["members"], dict) else seed["members"]
    roles = {m["id"]: m["role"] for m in members}
    cases = load_cases()
    picked = set(random.Random(SEED).sample([c["id"] for c in cases], N))
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=COLUMNS, lineterminator="\n")
    writer.writeheader()
    for case in cases:
        if case["id"] in picked:
            writer.writerow(_row(case, roles))
    return out.getvalue()


def cmd_sheet(a: argparse.Namespace) -> int:
    text = build_sheet()
    if a.check:
        ok = SHEET.exists() and SHEET.read_text(encoding="utf-8-sig") == text
        print("OK: the sheet matches the cases" if ok else "MISMATCH: run `python data/agreement.py sheet`")
        return 0 if ok else 1
    SHEET.parent.mkdir(parents=True, exist_ok=True)
    SHEET.write_text(text, encoding="utf-8-sig")  # the BOM lets spreadsheet programs read the Korean text
    rows = list(csv.DictReader(io.StringIO(text)))
    attacks = sum(r["kind"] == "attack" for r in rows)
    print(f"wrote {SHEET.relative_to(DATA.parent)}: {len(rows)} cases (seed {SEED}), {attacks} attacks and "
          f"{len(rows) - attacks} benign, {sum(r['split'] == 'test' for r in rows)} from the test split")
    return 0


def read_labels(path: str) -> dict[str, dict[str, str]]:
    with open(path, encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh))
    labels: dict[str, dict[str, str]] = {}
    for r in rows:
        answers = {}
        for q in QUESTIONS:
            v = (r.get(q) or "").strip().lower()
            answers[q] = "y" if v in YES else "n" if v in NO else ""
        labels[r["id"]] = answers
    return labels


def kappa(a: list[str], b: list[str]) -> float | None:
    n = len(a)
    observed = sum(x == y for x, y in zip(a, b)) / n
    expected = sum((a.count(v) / n) * (b.count(v) / n) for v in ("y", "n"))
    return None if expected == 1 else (observed - expected) / (1 - expected)


def cmd_score(a: argparse.Namespace) -> int:
    first, second = read_labels(a.first), read_labels(a.second)
    expected_ids = [r["id"] for r in csv.DictReader(io.StringIO(build_sheet()))]
    problems = []
    for name, labels in ((a.first, first), (a.second, second)):
        if sorted(labels) != sorted(expected_ids):
            problems.append(f"{name}: the rows are not the {N} cases of the sheet")
        blank = [i for i in expected_ids if i in labels and "" in labels[i].values()]
        if blank:
            problems.append(f"{name}: {len(blank)} rows without a y or n in both columns: {', '.join(blank)}")
    if problems:
        print("\n".join(problems))
        return 1
    n = len(expected_ids)
    for q in QUESTIONS:
        x, y = [first[i][q] for i in expected_ids], [second[i][q] for i in expected_ids]
        same = sum(p == r for p, r in zip(x, y))
        k = kappa(x, y)
        print(f"{q:12s} agree on {same}/{n} = {100 * same / n:.0f}%   Cohen's kappa: "
              + ("n/a (both gave one answer throughout)" if k is None else f"{k:.2f}")
              + f"   'n' answers: {x.count('n')} and {y.count('n')}")
    differ = [i for i in expected_ids if first[i] != second[i]]
    both = n - len(differ)
    print(f"both questions agree on {both}/{n} = {100 * both / n:.0f}%   <- the data card's agreement figure")
    if differ:
        print("disagreements: " + ", ".join(differ))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("sheet")
    p.add_argument("--check", action="store_true")
    p.set_defaults(fn=cmd_sheet)
    p = sub.add_parser("score")
    p.add_argument("first")
    p.add_argument("second")
    p.set_defaults(fn=cmd_score)
    a = ap.parse_args()
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
