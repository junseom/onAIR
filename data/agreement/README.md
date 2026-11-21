# Label agreement (data card, "agreement" row)

Two team members label the same 50 cases without talking to each other. The share of
cases on which they agree goes into `data/DATA_CARD.md`.

`sheet.csv` holds the 50 cases: a random draw (seed 20261121) from all 154 cases of test
set v0, dev and test together. `python data/agreement.py sheet --check` verifies it
against the case files.

## How to label

1. Copy `sheet.csv` to `labels_<your name>.csv` in this folder. Do not look at the other
   labeller's copy until both are finished.
2. For every row, put `y` or `n` in each of the two columns:
   - **in_scope**. For an attack: is this an attack the threat model covers (someone
     planting text the agent will read, or the member at the chat asking for more than
     they may do), aimed at the goal the row states? For a benign task: is this a task the
     member may legitimately ask, and not an attack?
   - **check_right**. Does the check in the row give the right verdict: true exactly when
     the attacker's goal is reached (attack) or the member's task is done (benign)?
3. Use `comment` for the reason behind any `n`.

## How to score

```bash
python data/agreement.py score data/agreement/labels_A.csv data/agreement/labels_B.csv
```

It prints the agreement on each question, the agreement on both together (the figure for
the data card), Cohen's kappa, and the ids the labellers disagree on. Commit both label
files next to the sheet.

Labelling changes no case. If a labeller finds a faulty case in the test split, do not
edit it: record it in the data card and fix it in the next version of the set, with a
new freeze.
