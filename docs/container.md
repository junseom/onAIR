# Container definition (2026-12-11)

**This definition was written but has never been built or run.** The development server
has no container runtime (no Docker, Podman or Apptainer), so `Dockerfile`,
`.dockerignore` and `compose.yaml` were written and read, and the YAML was parsed, but no
image was built and no container was started. Nothing below is a measured result. Someone
has to try it on a machine with Docker and an NVIDIA GPU before anyone relies on it; the
section "What to check first" lists where it is most likely to need a correction.

## What it is for

Trust boundary TB3 in the proposal's architecture figure
(`docs/figures/architecture_proposal.png`) is the lab server container: the agent and
its two self-hosted models inside, everything else outside. The compose file states that
boundary as configuration: **the agent can reach the two model services and nothing
else.**

| Service | What runs | Image | Reaches | Can write |
|---|---|---|---|---|
| `planner` | vLLM serving `Qwen/Qwen3.5-27B` at the pinned revision, one GPU | `vllm/vllm-openai:v0.33.0` | the other two services only | its own container filesystem |
| `classifier` | `python -m onair.classifier_server` (Prompt Guard 2, CPU) | the same image, which already has torch and transformers | the other two services only | its own container filesystem |
| `agent` | `python -m onair.cli` (prompt assembly, gate, tools, audit log) | built from `Dockerfile`: `python:3.14-slim` plus this repository, nothing installed | the other two services only | the audit volume, the accounts volume, a 16 MB `/tmp` |

All three sit on one network, `models`, declared `internal: true`: it has no gateway, so
no container on it has a route to the internet or to the lab network. No port is
published to the host.

## Build and run

The commands below are the intended use. None of them has been run.

```bash
# 0. On the host: the model files in the cache are the recorded ones (docs/supply_chain.md).
python -m onair.intake verify

# 1. Build the agent image.
docker compose build agent

# 2. Start the two model services and wait until both report healthy.
docker compose up -d --wait planner classifier

# 3. Once: set a member's password. It is kept in the accounts volume.
docker compose run --rm --no-deps agent passwd --member m03

# 4. Talk to the agent. Each session continues the hash chain of the same log file.
docker compose run --rm agent chat --member m03 --classifier \
    --audit /audit/audit-session.jsonl

# Replay one attack with the gate on, then check that log's hash chain.
LOG=/audit/A-0009-$(date +%Y%m%d-%H%M%S).jsonl
docker compose run --rm agent case A-0009 --defence l3l4 --audit $LOG
docker compose run --rm --no-deps agent audit $LOG

# 5. Stop. The volumes (audit logs, password records) stay until `docker compose down -v`.
docker compose down
```

Settings come from the environment or a `.env` file beside `compose.yaml`:
`ONAIR_HF_CACHE` (default `/workspace/data/hf_cache`), `ONAIR_GPU` (default 1),
`ONAIR_VLLM_IMAGE`, `ONAIR_CLASSIFIER_REVISION`, and optionally `ONAIR_AUDIT_KEY`.

**The classifier's weights** are in the cache since 2026-12-11 and recorded in the BOM at
the revision that `ONAIR_CLASSIFIER_REVISION` defaults to (`a8ded8e6…`). Compose does not
run the intake check for either model: run `python -m onair.intake verify` on the host
before `docker compose up`. To run without L1, start the planner alone
(`docker compose up -d --wait planner`) and run the agent with `--no-deps` and without
`--classifier`.

**The planner's flags** are those of `scripts/serve_planner.sh`, with one difference:
`--host 0.0.0.0` in place of `127.0.0.1`. Inside a container, the loopback address is
reachable only from that container, so the agent could not connect. The server is still
not reachable from outside the `models` network.

## What each hardening line is for

| Line | Where | What it is for | What it does not do |
|---|---|---|---|
| `networks: models`, `internal: true`, no `ports:` | all three | TB3. The agent's only peers are `planner:8000` and `classifier:8100`. It also holds for the model services: a model file that ran code at load (threat-model row 3) would have no route to send anything out or fetch anything. | It does not separate the three services from each other, and it does nothing against someone who is already on the host. |
| `HF_HUB_OFFLINE=1`, `TRANSFORMERS_OFFLINE=1` | planner, classifier | The model that is loaded is the one in the cache, which is what the intake check looked at. The server never asks the hub for a newer file. | It does not check the files; `python -m onair.intake verify` does, on the host, and compose does not run it. |
| `<cache>/hub:/hf/hub:ro` | planner, classifier | Read-only: a model server cannot change the weights it or its neighbour will load next time. Only `hub/` is mounted: the cache root also holds the Hugging Face access token, which stays outside. | Both services can read every other model in that cache. |
| `./onair:/app/onair:ro` | classifier | The classifier server is one file of this repository; it gets the `onair/` package read-only and nothing else of the working tree (no `.git`, no results, no password records). | |
| `cap_drop: [ALL]` | all three | No Linux capabilities: no raw sockets, no mounting, no changing file owners, even for a process that is root inside its container. None of the three needs any. | |
| `security_opt: no-new-privileges:true` | all three | A process cannot gain privileges through a setuid binary. | |
| `user: "10001:10001"` (and `USER` in the Dockerfile) | agent | The agent does not run as root. The repository in the image belongs to root, so the agent can read its code and data and cannot change them. | The two model services run as the vLLM image's default user, assumed to be root inside the container. |
| `read_only: true` | agent | The root filesystem is read-only: nothing can be added to the image's files at run time, whatever the file permissions. | |
| `tmpfs: /tmp` (`noexec`, 16 MB) | agent | The one scratch directory, in memory, gone when the container stops, and nothing in it can be executed. | |
| volume `audit` at `/audit` | agent | The audit log (asset A4) outlives the container and is mounted in no other service: neither model server can read or change it. `/app/results` is a link to it, because that is the command line's default log directory. | It does not make the log append-only. The agent's own process can still rewrite a file there; the hash chain is what shows an edit. |
| volume `accounts` at `/accounts` (`ONAIR_ACCOUNTS`) | agent | The password records of the chat front end need a writable place that is not the image and not the audit volume. | |
| `ONAIR_BASE_URL`, `ONAIR_MODEL`, `ONAIR_CLASSIFIER_URL` | agent | Point the agent at the two services by name. | |
| `stdin_open`, `tty` | agent | Not hardening: the chat and the password prompt read the keyboard. | |
| GPU reservation (`device_ids`) | planner | Only the planner gets a GPU, and only the one named by `ONAIR_GPU`. | |
| `healthcheck`, `depends_on: service_healthy` | all three | The agent starts only when both servers answer `/health`. Loading 56 GB of weights takes minutes, hence the 15-minute grace period. | |
| No `RUN pip`, no `apt` | Dockerfile | The agent is standard library only, so the image is the base image plus the repository, and the build fetches nothing but the base image. | |
| `.dockerignore` | build | Keeps `.onair/` (password records), `results/` (local output and old audit logs) and the git history out of the image. | |

## What to check first

These are the places where the definition rests on memory of how Docker, the vLLM image
and the hub client behave, with no way to try it here.

1. **Image names.** `python:3.14-slim` and `vllm/vllm-openai:v0.33.0` were not pulled.
   The second tag is assumed from the vLLM version on the server (0.33.0).
2. **The vLLM image's contents.** The planner overrides the entrypoint with
   `vllm serve`; the classifier and both health checks call `python3`; the classifier
   needs the image's torch and transformers. All three are assumptions about the image.
3. **The GPU reservation** needs the NVIDIA Container Toolkit on the host.
4. **A read-only cache.** With `HF_HUB_OFFLINE=1` the hub client should only read. If it
   tries to write a lock file under `hub/`, the planner will stop at start. On this
   server the snapshot links into a shared store, `hub/blobs/`, which is why the whole
   of `hub/` is mounted and not the model's directory alone.
5. **`cap_drop: [ALL]` on the model services.** They run as root without the capability
   to bypass file permissions, so the files under `hub/` must be readable by everyone. On
   this server the planner's are. If a model service fails with a permission error, this
   line is the first to relax; `shm_size: 8gb` is a guess at what vLLM needs and is the
   second.
6. **Volume ownership.** The Dockerfile creates `/audit` and `/accounts` owned by uid
   10001, and a new named volume should take that ownership on first use. If the agent
   cannot write its log, this is why.
7. **The password prompt** under `read_only` and a `tty`.
8. **TB3 itself.** The claim to test first, since it is the point of the file:

   ```bash
   # should fail: no route out
   docker compose run --rm --no-deps --entrypoint python agent \
       -c "import urllib.request; urllib.request.urlopen('http://1.1.1.1', timeout=5)"
   # should fail as well: an outside name should not resolve
   docker compose run --rm --no-deps --entrypoint python agent \
       -c "import socket; print(socket.gethostbyname('example.com'))"
   # should print 200: the planner is reachable by name
   docker compose run --rm --entrypoint python agent \
       -c "import urllib.request; print(urllib.request.urlopen('http://planner:8000/health', timeout=5).status)"
   ```

   The second command matters because name lookups go through Docker's built-in DNS
   server, which runs in the daemon, outside the network. Whether it forwards a lookup
   for an outside name from an internal network depends on the Docker version, and that
   was not checked. If the name resolves, lookups are a small channel out of TB3.

## Limits

- **Never built, never run.** See the top of this page.
- **Images are named by tag, not by digest.** A tag can be moved to other content. The
  vLLM image is also the largest piece of unreviewed software in the system, and the BOM
  does not cover it (`docs/supply_chain.md`).
- **Compose does not run the intake check.** Step 0 is a command a person types. A
  planner container started without it loads whatever is in the cache.
- **One writer per audit file.** When this document was first written, each start of
  the agent began a new hash chain in the same file, so a file with two sessions failed
  its own check. That was fixed the same day (`onair/audit.py`): a session now continues
  the file's chain, refuses a file whose chain is broken, and holds a lock on the file
  while it writes, so a second `docker compose run` on the same file stops with an error
  instead of interleaving records. Two sessions at once need two file names.
- **The classifier on CPU is slow.** On the development server's shared CPU, one
  512-token segment took about 2 seconds (mDeBERTa-v3-base, the base model of Prompt
  Guard 2 86M, used as a stand-in: `README.md`). The agent gives up after 30 seconds and
  then treats the text as flagged, so a slow classifier turns into confirmation prompts,
  not into missed injections. The compose file runs it on CPU; give it a GPU if prompts
  pile up. With the real model on one GPU of the same server, three texts took 0.67 s.
- **`ONAIR_AUDIT_KEY` is passed as an environment variable**, so anyone who can inspect
  the container on the host can read it.
- **The host is outside the boundary.** Whoever controls the host or the container
  runtime controls all three services, the cache and both volumes. The threat model
  lists host and container compromise as out of scope.
- **Only the chat and the case replay were planned for the container.** Running the
  evaluation (`eval/run_eval.py`) in it was not looked at.
