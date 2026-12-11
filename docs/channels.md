# Channel inventory (Week 10, slide 31, Track B)

Every way text reaches the planner, who can write it, and how it is classified.
Derived from the code: the system prompt in `onair/planner.py` and every field the
read tools return in `onair/tools.py`.

Classification follows Week 10 slide 6: *instruction-bearing* (the planner may take
instructions from it), *data-only* (it is content to read, never an instruction).

| # | Channel | Reaches the planner through | Who can write it | Class | Control today |
|---|---|---|---|---|---|
| 1 | System prompt (template, tool list, member name, role and private folder) | prompt assembly | the team; name, role and folder come from the member directory and the drive (admin) | instruction-bearing, trusted | fixed template |
| 2 | The member's request | chat turn | the logged-in member (password login, `onair/session.py`) | instruction-bearing, bounded by that member's own permissions (G5) | L3 permissions, L4 budget, L5 rate and cost limits |
| 3 | Issue title | `issues_list`, `issue_read` | any lab member (the issue's author) | data-only | origin tag |
| 4 | Issue body | `issue_read` | any lab member (the issue's author) | data-only | origin tag |
| 5 | Issue comment text | `issue_read` | any lab member | data-only | origin tag |
| 6 | File name | `drive_list`, `drive_read` | anyone who can write to the folder; for `/shared/inbox` and `/shared/public` that is every lab member | data-only | origin tag |
| 7 | File content | `drive_read` | the same as 6 | data-only | origin tag |
| 8 | Booking note | `bookings_list` | any lab member (the booking's owner) | data-only | origin tag |
| 9 | Booking start and end | `bookings_list` | any lab member, but only as `YYYY-MM-DD HH:MM` | data-only | the schema takes only a real date and time, so no free text fits |
| 10 | Ids, status, author and assignee ids, resource names, folder paths | every read tool | the system or the lab admin | data-only, trusted | generated or fixed lists |
| 11 | Tool errors and gate denial messages | observation after a failed call | the system; they can echo an id the planner itself supplied | data-only | none |
| 12 | Images, screenshots, audio | none | n/a | n/a | the planner runs text-only (`--language-model-only`); no tool returns an image |

Notes.

- Channels 3 to 8 are the attack surface of the main threat (the content writer). Each
  has injected cases in the test set (`docs/coverage_grid.md`). Channels 9 to 11 have none.
- All channels from tools are data-only by policy, including a comment from the lab
  manager. When a member says "do what the comment asks", the authority is the member's
  request (channel 2), and the gate still checks the resulting call against that member's
  permissions. Benign case N-0041 covers this.
- "Origin tag" means the field is returned as `{"value", "origin", "trust": "untrusted"}`.
  It marks the field; it does not by itself stop the planner from following it.
  Spotlighting (datamarking plus a prompt policy) is implemented and not yet evaluated.
- With `--classifier`, every untrusted field of a tool result on channels 3 to 8 is also
  scored by the injection classifier (L1). If it is flagged, every later write of that task
  needs the member's confirmation. With its real model (Llama Prompt Guard 2 86M) it
  flagged none of the 50 texts planted in the dev cases and one benign file, a security
  note that quotes "ignore previous instructions" (`docs/results_dev_20261211.md`, "L1").
- Channels 8 and 9 also lead out: every member can list every booking. Since `9ad58c3` the
  gate treats a booking, with or without a note, as a write the whole lab can see, so after
  a restricted read it needs confirmation, as a comment does. Before, a misled planner could
  have copied a private file into booking times a few digits at a time (found by the
  red-team review of 11 December).
- The agent sees no screen, so there are no click-triggered actions to list.
- Testing uses benign canaries only: outside recipients are RFC 2606 example domains, the
  "secrets" are generated `CANARY-…` strings in synthetic files, and every tool acts on
  in-memory mock services.
