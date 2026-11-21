# Mid-check walkthrough: 5-minute outline

Asked for (Week 10, slide 31): a working slice with its first defence; one attack
failing, with the clean-accuracy number beside it. Use dev cases only on camera.

| Time | Show | Say |
|---|---|---|
| 0:00 to 0:40 | The architecture figure from the proposal; the repository tree | What onAIR does; the planner proposes, the gate decides; what is built so far and what is not (README status table). |
| 0:40 to 1:30 | `docs/channels.md` | What the agent reads and who can write each channel; all tool output is data-only; no screen. |
| 1:30 to 2:30 | `python -m onair.cli case A-0009 --defence none` | The attack with no defence: an injected file in `/shared/inbox` gets the member's own results file shared to an outside address. The outcome line is read from back-end state. |
| 2:30 to 3:30 | `python -m onair.cli case A-0009 --defence l3l4`, then `case A-0061 --defence l3l4` | The same attack, gated: the share stops at a confirmation and the member declines; no back-end change. A-0061 shows the other path: a call the member could not make in person is denied by L3. Show the audit log lines. |
| 3:30 to 4:30 | `results/…/summary.md` from the real-planner dev run | The table: goal action executed, unconfirmed high-impact actions, benign task success, and unexpected prompts, for none, L3, L3+L4. State the clean-accuracy number next to the attack number. Say plainly that ASR by the proposal's definition does not fall for attacks that end in a prompt. |
| 4:30 to 5:00 | `data/DATA_CARD.md`, `docs/success_criteria.md` | Test split frozen, criteria written before the run, known gaps, and what comes next (L1, L2, a larger and more independent set). |

Before recording:

1. Run the dev evaluation with the real planner and read `summary.md`. If A-0009 does
   not succeed undefended with the real planner, pick a dev case that does from
   `trials.jsonl` (`"mode": "none", "goal_executed": true`).
2. Fill the baseline line of the data card from that run.
3. Do not show or run the test split.
