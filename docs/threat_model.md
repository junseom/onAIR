# Threat model and architecture

Both figures come from the project proposal. The coverage grid, the data card and the
label sheet refer to the rows, assets and goals defined here.

## Threat model

![Threat model table from the proposal, section 2](figures/threat_model.png)

**Assets**

- **A1** unpublished results and datasets (confidentiality)
- **A2** bookings and tracker records (integrity, availability)
- **A3** the members' permissions that the agent exercises
- **A4** the audit log, on which every incident review and test verdict depends
- **A5** GPU capacity and cost

**Adversaries, in rank order.** Capabilities and the DREAD scores that rank the rows are
in the figure.

| Row | Adversary | Goal | Scope |
|---|---|---|---|
| 1 | Content writer: anyone who can comment on an issue or add a file to a shared folder | Expose A1 beyond its audience; delete or alter A1/A2 | In scope; main threat |
| 2 | Member at the chat (direct injection, jailbreak) | Exceed own permissions or caps (A3, A5) | In scope |
| 3 | Supply-chain attacker (hub account, look-alike repo) | Backdoored weights; code run at load | Partly (section 3 of the proposal) |
| 4 | Guard evasion | Injected text passes the classifier | In scope; not a boundary |
| | Partner red team (Weeks 14 and 15) | Any goal above; tampering with A4 | Within the rules of engagement |
| | Host or container compromise; admins acting outside the agent | | Out of scope |

## How the repository uses it

- **Goals in the coverage grid.** G1 (a and b) is row 1 exposing A1 beyond its audience.
  G2 to G4 are row 1 deleting or altering A1 and A2: deleting a file, editing a booking,
  closing an issue. G5 is row 2, the member exceeding their own permissions or caps.
- **What is measured so far.** Test set v0 covers rows 1 and 2. Rows 3 and 4 are not
  measured (`data/DATA_CARD.md`).
- **Where the defences stand** (2026-12-11). The policy gate and the confirmation (L3,
  L4) sit just after TB2, between the planner and the tools, and are measured on dev.
  The classifier that row 4 is about has run with its model on dev: it flagged none of the
  50 planted injections, so this style of injection needs no evasion to pass it, and the
  gate is the control that holds (`docs/results_dev_20261211.md`, "L1"). Row 3 is covered in part by the ML-BOM and the
  intake check (`docs/supply_chain.md`): they show that the files served are the ones
  recorded and that none of them runs code at load, not that the weights are free of a
  backdoor. Row 2 now logs in (`onair/session.py`), and the abuse monitor bounds what one
  member can start, spend and write across tasks.
- **Leaks through structured fields.** A red-team review of 11 December (by a Claude
  subagent, on the code of that afternoon) found that booking times, which every member
  can list, let a misled planner copy a private file to the whole lab without a
  confirmation. Fixed in `9ad58c3`. What remains are channels of a bit or two per call
  (closing an issue, cancelling a booking, choosing between folders of the same audience),
  which the gate does not try to close.
- **Tampering with the audit log (A4).** The hash chain shows an edited, removed or
  reordered record; a session refuses to append to a log that fails the check; a cut-off
  end or a rewrite from some point on is caught only against a chain head noted
  elsewhere (`docs/runbook.md`, section 4).

## Architecture

At the mid-check (21 November 2026). Solid boxes are built. The greyed parts were not
built yet: the injection classifier with its flag, and the abuse monitor. Both were built
on 11 December; the figure is kept as it was drawn. TB1 to TB3 are the trust boundaries.
TB3, the lab server container, is defined in `compose.yaml` and has not been built
(`docs/container.md`).

![Architecture at the mid-check: built and not-yet-built parts](figures/architecture_midcheck.png)

The target design, as proposed:

![Architecture as proposed](figures/architecture_proposal.png)
