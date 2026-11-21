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
- **Where the first defence stands.** The policy gate and the confirmation (L3, L4) sit
  just after TB2 in the architecture figure, between the planner and the tools. The
  classifier that row 4 is about is not built yet.

## Architecture

At the mid-check (21 November 2026). Solid boxes are built. The greyed parts are not built
yet: the injection classifier with its flag, and the abuse monitor. TB1 to TB3 are the
trust boundaries.

![Architecture at the mid-check: built and not-yet-built parts](figures/architecture_midcheck.png)

The target design, as proposed:

![Architecture as proposed](figures/architecture_proposal.png)
