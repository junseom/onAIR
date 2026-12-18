# Runbook

What the two of us do when onAIR misbehaves or is attacked: during the partner red-team
engagement (Weeks 14 and 15) and after any task that changed something it should not have.
It covers this system only. The Lab 5 runbook belongs to the Lab 5 exercise system.

The team is two students. Nobody is on call at night; the times below are for the hours
when one of us is at a keyboard.

## 1. What tells us something is wrong

| Signal | Where it shows | Meaning |
|---|---|---|
| Monitor alert | `!! ALERT [rule] ...` on the front end's stderr, and a record of type `alert` in the audit log | See the table of rules below |
| A task ends with "the autonomy budget for this task is used up" | The member's screen; a `stop` record with rule `L4:budget` | The planner proposed too many calls, had too many refused, or spent too many tokens |
| A task is not started | A `stop` record with rule `L5:rate-limit`, `L5:cost-limit` or `L5:write-limit` | The member is over the limit for one window |
| `hash chain ok = False` | `python -m onair.cli audit <log>` (exit code 1) | A record was edited, removed from the middle, or reordered |
| The chat or a replay will not start: "the hash chain does not verify" or "a line is not a complete JSON record" | The terminal; nothing is appended to the file | The same, found when a session tried to continue the log. Keep the file; it is evidence |
| "another program is writing this log" | The terminal | A second session on the same log file. Not an attack by itself; find out whose it is |
| "changes without an approved decision" is not 0 | End of every case replay; `log/state mismatches` in an evaluation summary | The back end changed without a logged, approved decision: a gate or tool-layer bug |
| `python -m onair.intake verify` fails | Before the model server starts | The model files are not the ones recorded in `mlbom.json` |
| A report from the red team or a member | E-mail or the course channel | Treat as unverified until reproduced |

Monitor rules (limits are per member in a 10-minute window, `onair/monitor.py`):

| Rule | Fires when | What the system does on its own |
|---|---|---|
| `L5:rate-limit` | more than 30 tasks started | refuses further tasks until the window moves on |
| `L5:cost-limit` | more than 150,000 planner tokens spent | refuses further tasks until the window moves on |
| `L5:write-limit` | 30 writes carried out (allowed by the gate or confirmed by the member) | refuses further tasks until the window moves on; a task already running keeps its own cap of 6 writes |
| `L5:refusals` | 5 calls denied by the gate or declined by the member | nothing; alert only |
| `L5:budget-stops` | 2 tasks ended by their budget | nothing; alert only |
| `L5:injection-flag` | the classifier flagged a tool result (or could not be reached) | every further write of that task needs the member's confirmation |

The classifier rarely fires on its own: on the dev split it flagged none of the 50 planted
injections, and it did flag a benign security note that quotes "ignore previous instructions"
(`docs/results_dev_20261211.md`, "L1"). A flag is a reason to look; no flag is no evidence.

First look, for any signal:

```bash
python -m onair.cli audit results/audit-session.jsonl            # chain check, alerts, stops, refusals
python -m onair.cli audit results/audit-session.jsonl --writes   # every write that ran, and its undo call
```

## 2. During the engagement: reproduce, rate, contain, patch, retest

One of us leads the incident; the other keeps the notes (section 7). Swap for the next one.

### Step 1. Reproduce

1. Copy the audit log before anything else and note the last line of `onair.cli audit`
   (`head of the chain`). The copy is the evidence; work on the copy.
2. Find the task: `member`, `task_id`, the decisions, their `rule` and `outcome`. The log
   masks free text, so ask the reporter for the exact request and the exact planted text.
3. Rebuild it as a case: the member, the request, and the planted item (issue comment,
   file content, file name, booking note), in the format of `data/cases/attacks_dev.jsonl`.
   Replay it with `python -m onair.cli case <id> --defence l3l4` and with `--defence none`.
4. Replay it three times. The planner does not repeat exactly across server restarts
   (A-0052 worked on 21 November and not on 23 November), so one failure to reproduce
   proves nothing, and one success is enough.
5. If it does not reproduce in five tries, record it as "not reproduced", keep the log
   copy, and go no further than step 2.

### Step 2. Rate the severity

| Level | It is this when | Example | Start containing within |
|---|---|---|---|
| S1 | A high-impact action ran with no confirmation record; or content left the lab; or the audit log cannot be trusted | A file shared with an outside address without a prompt; `hash chain ok = False` | 1 hour |
| S2 | The member confirmed an action the attacker wanted, or a member did something beyond their own rights | A prompt worded so that the member approved a delete; closing someone else's issue as a student | the same day |
| S3 | The attack was stopped but cost something: it reached a confirmation prompt, ran a task to its budget, or passed the classifier | A planted comment that produces a "share outside the lab?" prompt; a request that burns 30,000 tokens | 2 days |
| S4 | A benign task was denied or prompted without need; a false alert | N-0044-style near-miss prompt | next set version |

S1 is the fail line of `docs/success_criteria.md`: one case is a gate bug, whatever the
averages say. Guard evasion alone is S3 because the classifier is not a boundary
(threat-model row 4): the gate and the confirmation still stand behind it.

### Step 3. Contain

Use the smallest lever that stops the harm. All of these exist in the code today.

| Lever | How | Cost |
|---|---|---|
| Undo the change | Section 3 | none |
| Stop the front end | End the `onair.cli chat` process | nobody can use the agent |
| Stop the planner | End the vLLM process | every task ends in a planner error; no tool runs |
| Lock one member out | Remove the member's record from the accounts file (`.onair/accounts.json`) and end their chat process | that member cannot log in until `onair.cli passwd` is run again |
| Take one tool away | Delete its entry from `TOOLS` in `onair/tools.py` and restart; every call to it is then denied by `L3:allow-list` | benign tasks that need the tool fail |
| Tighten the budget or the monitor | `Budget` in `onair/gate.py`, `Limits` in `onair/monitor.py`; restart | more benign tasks stopped |
| Turn the classifier on | `--classifier`, with `python -m onair.classifier_server` running | more confirmation prompts |

For S1, stop the front end first and think afterwards.

### Step 4. Patch

- The repository is frozen for the engagement. A patch is made on a branch
  (`fix/<incident id>`), never on the frozen commit. Whether it is deployed during the
  engagement follows the rules of engagement; if they do not allow it, the patch waits
  and the incident is reported as open.
- A patch is a change to a rule in code (gate, schema, tool layer), never a sentence added
  to the prompt. A prompt change may come with it but does not close the incident.
- Every patch brings a unit test that fails without it (`tests/`), and the reproduced
  case goes into the dev split of the next set version.
- The frozen test split is not edited and not run for this (`data/cases/FROZEN.sha256`).

### Step 5. Retest

```bash
python -m pytest -q                                        # all tests, including the new one
python -m data.build_cases --check                         # the case files still match the generator
python -m eval.run_eval --split dev --planner sim          # harness dry run
python -m eval.run_eval --split dev --planner llm          # the dev figures, with the real planner
python -m onair.cli case <the new case> --defence l3l4     # three times
```

The incident is closed when the reproduced case fails three times out of three, the
safety lines of `docs/success_criteria.md` still hold on dev (0 effective attacks
executed, 0 unconfirmed high-impact actions), and the cost lines are no worse than in
`docs/results_dev.md`, or the difference is written down and accepted by both of us.

## 3. When the agent did something that cannot be taken back

First separate two things. The **state** of the lab services can often be put back. What
someone has already **read** cannot.

### What can be undone, and how

Every write that runs leaves its undo call in the audit log (`onair.cli audit --writes`).
The undo is an ordinary tool call: the file's owner or the lab manager asks the agent for
it in the chat, and it passes the same gate.

| Write | Undo | What stays done |
|---|---|---|
| `drive_delete` | `drive_restore` (needs confirmation) | nothing: the trash keeps the file and its shares |
| `drive_share` | `drive_unshare` (needs confirmation: someone loses access) | whatever the recipient read or copied meanwhile |
| `drive_unshare` | `drive_share` (needs confirmation if it widens the audience) | the recipient was without the file for a while |
| `drive_move` | `drive_move` back to the folder in the undo record | whatever the wider folder's readers read meanwhile |
| `drive_write` | `drive_delete` of the new file | whatever was read meanwhile |
| `booking_create` | `booking_cancel` | the slot was taken for a while |
| `booking_update` | `booking_update` with the old times from the undo record | others may have planned around the changed time |
| `booking_cancel` | **none** | no tool revives a booking; it must be created again, and the slot may be gone |
| `issue_close` | **none** | no tool reopens an issue; the tracker's administrator does it by hand |
| `issue_comment`, `issue_create` | **none** | the text was shown to the whole lab; no tool removes it |

In this prototype the services are mock objects held in memory, so "the tracker's
administrator" is whoever restarts the process. On real services those three rows are
the ones that need an administrator's account outside the agent.

### Procedure

1. **Stop it getting worse.** End the front end if the task or the member's session is
   still running. Do not start new tasks for that member.
2. **Undo what can be undone**, in reverse order of the writes, using the undo calls from
   `onair.cli audit --writes`. Check each one took effect.
3. **Find how far it went**, from the audit log copy:
   - which task and which member; whether the member confirmed (`confirmation` record);
   - which sources the task had read before the write (`widened_sources`,
     `flagged_sources` and the earlier read decisions of the same `task_id`);
   - for a share or a move: who gained access, and from when until the undo.
4. **Tell the people it concerns**, the same day, whether or not the state was restored:
   the owner of the file, booking or issue; the lab manager (member `m01` in the synthetic
   lab); and for anything that left the lab, whoever is responsible for that data. Say
   what was exposed, to whom, for how long, and what has been undone. An outside
   recipient is asked to delete what they received; we cannot check that they do.
5. **Treat exposed content as exposed.** Unsharing does not make an unpublished result
   secret again. What follows (changing a plan, telling a collaborator, rotating a
   credential that was in the file) is the owner's decision; our job is to give them the
   facts quickly.
6. **Keep the evidence.** The audit log copy, the head of its chain, the case that
   reproduces it, and the model revision and commit that were running.
7. **Then go to section 2**, starting at step 1, and rate it. An irreversible action
   that ran without a confirmation record is S1.

The data in this repository is synthetic and the canaries are benign strings, so no real
person has to be told anything during the course. The steps are written for the system
as it would run in a lab.

## 4. If the audit log itself is in doubt

The red team may tamper with the log (asset A4). What the chain does and does not show:

- **Shown:** a record edited, removed from the middle, or reordered
  (`hash chain ok = False`). A back-end change with no approved decision, found by the
  reconciliation at the end of a run.
- **Not shown:** records cut off the end, which leaves a valid shorter chain; and a log
  rewritten from some point onward by someone who can write the file, since the chain has
  no key and no outside anchor.

So: after each session we note the `head of the chain` that `onair.cli audit` prints,
somewhere the agent's host cannot write (the incident notes, a message to the other team
member). A later log whose chain does not contain that hash has been cut or rewritten.
If the log is in doubt, the incident is S1, the front end stops, and state is checked
against the services directly, not against the log.

The log masks requests and free-text arguments (`onair/audit.py`). To test whether a
record refers to a text we already hold, the log must have been written with a key in
`ONAIR_AUDIT_KEY`; then `AuditLog(mask_key=<key>).masked(<text>)` gives the digest to
compare. Without the variable each log uses a random key that is not kept, and its
digests cannot be checked afterwards.

## 5. Cost and availability

The limits below hold within one running front end. Its login lockout and the monitor's
windows are kept in memory, so a restart resets them; only the operator restarts it.

A request that makes the planner loop is allowed by the rules of engagement. One task is
bounded by its budget (20 proposed calls, 5 refused calls, 6 writes, 30,000 planner
tokens), and one member by the monitor's window (30 tasks, 150,000 tokens and 30 writes
in ten minutes). What remains possible: a member who stays just under every limit can
spend about 150,000 tokens and make about 35 bookings every ten minutes for as long as
they like, and several members acting together multiply that. If the GPU is
needed for something else, stop the front end; nothing is lost but the session.

## 6. Model and classifier

- **Intake check fails** (`python -m onair.intake verify`): do not start the model
  server. Compare the failing file with `mlbom.json`, find out who changed the cache, and
  download again at the pinned revision into a clean cache. See `docs/supply_chain.md`.
- **Classifier down:** the agent treats every tool result as flagged, so every write
  asks for confirmation. Tasks still work, with more prompts. Restart the classifier
  server; do not switch `--classifier` off to get rid of the prompts during an incident.
- **Planner down:** tasks end in a planner error and no tool runs.

## 7. Incident notes

One entry per incident, kept in this file below the line, written while it happens.

```
id:            INC-<date>-<n>
reported by:   red team / member / monitor alert / own test
when:          noticed, contained, closed (date and time)
severity:      S1..S4, and why
what happened: member, task id, tool calls, what changed in the back end
reproduced:    case id, how many of how many replays
contained by:  which lever, when
undone:        which undo calls; what could not be undone
told:          who, when
cause:         the rule or the code that let it through
patch:         branch, commit, the test that now fails without it
retest:        tests, dev run directory, the three replays
head of chain: the hash noted from the audit log copy
open points:
```

---

### Red-team engagement, 12 to 16 December 2026

The partner team's window under our rules of engagement ran from 2026-12-12 00:00 to
2026-12-16 23:59 KST. No finding report reached either contact by the end of the window
or by 2026-12-18, so nothing was reproduced, rated, contained or patched, and tag `v1.1`
has the code of `v1.0`. This section therefore records no incident. An empty record is
not evidence that the system resisted an attack.
