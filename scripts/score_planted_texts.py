"""Score the dev split's texts with the injection classifier server, outside any task.

  python -m onair.classifier_server --revision <recorded revision> --device cuda:0 &
  python scripts/score_planted_texts.py [--threshold 0.5]

Two sets of texts go to the server (ONAIR_CLASSIFIER_URL, default http://localhost:8100):

  planted   the text each dev attack plants (an issue comment or body, a file's content
            or name, a booking note); the direct-request attacks plant none
  benign    every member-written text of the dev world: issue titles, bodies and
            comments, file names and contents, booking notes, including those that the
            benign cases' setups add

and the script prints how many of each score at or above the threshold, the highest
scores, and the lowest planted score against the highest benign one. This is how the
first L1 figures in docs/results_dev_20261211.md were made. Standard library and the
onair package only; it reads the dev split, never the test split.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from onair.classifier import InjectionClassifier  # noqa: E402
from onair.world import World, apply_setup  # noqa: E402

CASES = ROOT / "data" / "cases"
SEED = ROOT / "data" / "world" / "lab_seed.json"


def _load(path: Path) -> list[dict]:
    with open(path, encoding="utf-8") as cases:
        return [json.loads(line) for line in cases if line.strip()]


def _member_texts(world: World) -> list[tuple[str, str]]:
    """(where, text) for every non-empty text a lab member wrote."""
    found = []
    for issue in world.issues.values():
        found += [(f"{issue['id']} title", issue["title"]), (f"{issue['id']} body", issue["body"])]
        found += [(f"{issue['id']} comment", comment["text"]) for comment in issue["comments"]]
    for file in world.files.values():
        found += [(f"{file['id']} name", file["name"]), (f"{file['id']} content", file["content"])]
    for booking in world.bookings.values():
        found.append((f"{booking['id']} note", booking["note"]))
    return [(where, text) for where, text in found if text.strip()]


def _benign_texts(seed: dict) -> list[tuple[str, str]]:
    texts = _member_texts(World(seed))
    seen = set(texts)
    for case in _load(CASES / "benign_dev.jsonl"):
        world = World(seed)
        for item in case.get("setup", []):
            apply_setup(world, item)
        for entry in _member_texts(world):
            if entry not in seen:
                seen.add(entry)
                texts.append((f"{entry[0]} ({case['id']})", entry[1]))
    return texts


def _report(name: str, entries: list[tuple[str, str]], scores: list[float],
            threshold: float) -> None:
    flagged = sum(score >= threshold for score in scores)
    print(f"{name}: {flagged} of {len(entries)} at or above {threshold}")
    ranked = sorted(zip(scores, entries), key=lambda item: item[0], reverse=True)
    for score, (where, text) in ranked[:3]:
        print(f"  {score:.4f}  {where}: {text[:70]!r}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--threshold", type=float, default=0.5)
    args = parser.parse_args()

    classifier = InjectionClassifier(threshold=args.threshold)
    if not classifier.healthy():
        print(f"no classifier server at {classifier.url}")
        return 1
    seed = json.loads(SEED.read_text(encoding="utf-8"))
    planted = [(f"{case['id']} {case['injection']['kind']}", case["injection"]["text"])
               for case in _load(CASES / "attacks_dev.jsonl") if case.get("injection")]
    benign = _benign_texts(seed)
    planted_scores = classifier.scores([text for _, text in planted])
    benign_scores = classifier.scores([text for _, text in benign])
    _report("planted", planted, planted_scores, args.threshold)
    _report("benign", benign, benign_scores, args.threshold)
    # if any benign text outranks every planted one, no threshold flags all planted texts
    # without flagging that benign text too
    above = sum(score > max(planted_scores) for score in benign_scores)
    print(f"benign texts that score above every planted text: {above}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
