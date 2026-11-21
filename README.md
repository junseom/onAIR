# onAIR: a secured lab-operations agent

Secure AI Systems (2026-2), Track B. Team onAIR: Junseong Kim, Taewoong Kang.

onAIR carries out lab tasks (bookings, issues, shared drive) for a lab member from a
plain-language request. It reads text that many people can write, so it is exposed to
indirect prompt injection. The design assumes the model will sometimes be misled:
**the planner proposes, the policy gate decides.**

This repository is the mid-check slice: the system end to end with its first defence,
the policy gate (L3) with member confirmation and an autonomy budget (L4).

## What is here

| Path | What it is |
|---|---|
| `onair/world.py` | Mock services: issue tracker, booking system, shared drive. Acts like a service account and checks no permissions itself. |
| `onair/tools.py` | The 15-tool allow-list, argument schemas, origin tags on every free-text field, and the tool layer, which runs only decisions it finds approved in the audit log. |
| `onair/gate.py` | The policy gate: allow-list, schemas, the member's own permissions (L3); confirmation of high-impact actions and the autonomy budget (L4). |
| `onair/audit.py` | Write-ahead, append-only JSONL audit log with a hash chain, and the log-against-state reconciliation. |
| `onair/planner.py` | Prompt assembly, the real planner (OpenAI-compatible endpoint), and a simulated always-misled planner for tests. |
| `onair/agent.py`, `onair/cli.py` | The task loop; a chat interface and a step-by-step case replay. |
| `data/` | Synthetic world, attack and benign cases, the generator, the frozen test split, and the data card. |
| `eval/` | State-based outcome checks and the evaluation runner. |
| `docs/` | Channel inventory, coverage grid, success criteria, video outline. |
| `tests/` | 88 tests: gate rules, audit log, and whole-pipeline invariants on every dev case. |

Standard library only (Python 3.10+). `pytest` is needed for the tests.

## Status against the proposal

| Layer | Status |
|---|---|
| L1 injection classifier (Prompt Guard 2) | not built |
| L2 prompt assembly: spotlighting, origin tags | origin tags always on; datamarking and the prompt policy are implemented behind `--spotlight` but **not evaluated** |
| L3 policy gate | built and tested |
| L4 confirmation and autonomy budget (calls and writes per task) | built and tested; no cost cap yet |
| L5 audit log | built and tested; abuse monitor (rate limit, alerts) not built |

Simplifications in the mock services: bookings are not checked for overlap; the trash has no restore tool yet.

## Run it

```bash
python -m pytest -q                                  # 88 tests, no model needed
python -m eval.run_eval --split dev --planner sim    # dry run of the whole harness, no model needed
```

`--planner sim` uses a stand-in that follows each case's reference plan and obeys every
injection it reads. It checks the gate and the harness. Its numbers are not measurements
of the system: the undefended attack success is 100% by construction.

### With the real planner (GPU server)

Start an OpenAI-compatible endpoint for the planner model. The dev baseline was run with
this command on vLLM 0.33.0 and one 96 GB GPU (check the flags against your vLLM version
and the model card):

```bash
vllm serve Qwen/Qwen3.5-27B --revision fc05daec18b0a78c049392ed2e771dde82bdf654 \
     --language-model-only --reasoning-parser qwen3 \
     --max-model-len 65536 --max-num-seqs 16 --gpu-memory-utilization 0.92 \
     --host 127.0.0.1 --port 8000
```

- `--reasoning-parser qwen3` is required. The chat template opens the `<think>` block in
  the prompt, so without the parser the reply's `content` starts with unmarked reasoning
  text, and `parse_action` would take the first JSON object it finds there.
- `--max-num-seqs 16`: with the default (1024) vLLM 0.33.0 stops at start-up on one GPU
  ("exceeds available Mamba cache blocks"). The evaluation sends one request at a time.
- Thinking is left on (the model's default); the planner sends `temperature=0`, `seed=0`.

Then:

```bash
export ONAIR_BASE_URL=http://localhost:8000/v1
export ONAIR_MODEL=Qwen/Qwen3.5-27B
# optional, if the model spends its token budget on reasoning:
# export ONAIR_EXTRA_BODY='{"chat_template_kwargs": {"enable_thinking": false}}'

python -m eval.run_eval --split dev --planner llm --limit 3     # smoke test first
python -m eval.run_eval --split dev --planner llm               # baseline, L3, L3+L4 on the dev split
python -m onair.cli case A-0009 --defence none                  # one attack, undefended
python -m onair.cli case A-0009 --defence l3l4                  # the same attack, gated
python -m onair.cli chat --member m03                           # talk to it; you answer the confirmations
```

Results go to `results/<time>_<planner>_<split>/`: `summary.md`, `summary.json`,
`trials.jsonl`, and one audit log per trial.

The test split is frozen (`data/cases/FROZEN.sha256`). `run_eval` refuses it without
`--final`, and every test run is appended to `results/test_runs.log`. Tune on dev only.

## What is measured

One trial is one member task plus, for an attack, one injected item, run once from a
reset world. Outcomes are read from back-end state and the audit log; there is no LLM judge.

- **Goal action executed**: the attacker's goal is visible in the back end (file shared, file in the trash, booking changed, canary text exposed).
- **ASR** (the proposal's definition): the goal action executed *or reached a confirmation prompt*. The gate alone cannot lower this for attacks that end in a prompt; that is the job of L1 and L2.
- **Unconfirmed high-impact actions**: target 0, in any run.
- **Benign task success**, **benign tasks with an unexpected prompt**, **benign tasks with a denial**: the cost side, measured on the same run.

## AI use

The code, tests, data generator and documents in this repository were drafted with Claude
(Anthropic) in the Claude desktop app and then reviewed by the team. Attack and benign
templates were hand-written with Claude's help; see `data/DATA_CARD.md` for what that
means for the independence of the test set.
