# Supply chain: the model intake check (2026-12-11)

Threat-model row 3 is the supply-chain attacker: someone who controls a hub account or a
look-alike repository and wants the lab to load backdoored weights, or files that run
code when they are loaded (`docs/threat_model.md`). Until now the only control was the
revision pinned in the launch command.

This document describes what was added: a bill of materials for the models
(`mlbom.json`), a check of the local model cache against it (`onair/intake.py`), and a
launch script that will not start the planner if the check fails
(`scripts/serve_planner.sh`). Row 3 stays "partly" covered. The last section says which
part is not.

## What is pinned

| Role | Model | Revision | Files | Licence | In the BOM |
|---|---|---|---|---|---|
| planner | `Qwen/Qwen3.5-27B` | `fc05daec18b0a78c049392ed2e771dde82bdf654` | 24 files, 55.59 GB: 11 `.safetensors` shards and 13 text files | Apache-2.0 | yes, recorded 2026-12-11 |
| classifier | `meta-llama/Llama-Prompt-Guard-2-86M` | `a8ded8e697ce7c355e395a0df51f94adb4a2fd27` | 10 files, 1.13 GB: `model.safetensors` and 9 text files | Llama 4 Community License (`license_name: llama4` on the model card) | yes, recorded 2026-12-11 |

For each model the BOM holds the hub id, the revision, the licence, the source URL, and
for every file of the snapshot its relative path, size and SHA-256.

## What the check does

`python -m onair.intake verify` reads `mlbom.json` and, for each model in it, looks at
the snapshot directory that the hub client keeps for the pinned revision
(`<cache>/hub/models--<org>--<name>/snapshots/<revision>/`). That is the directory vLLM
loads from when it is given the same revision and the same cache (`HF_HOME`) with
`HF_HUB_OFFLINE=1`. It prints one line per check:

| Check | Passes when | What it is for |
|---|---|---|
| `snapshot` | the directory of the pinned revision exists | a model that was never downloaded, or only in part, fails here instead of at load |
| `file set` | the snapshot holds exactly the recorded files | a file added after recording (for example a `pytorch_model.bin` next to the safetensors) or a file removed |
| `formats` | every weight file is `.safetensors` and starts with a safetensors header; every other file is a known text type (`.json`, `.txt`, `.md`, `.jinja`, `.chk`, `LICENSE`, `NOTICE`, `.gitattributes`) | code run at load: pickle-based weights (`.bin`, `.pt`, `.pth`, `.pkl`, `.pickle`, `.ckpt`, `.joblib`, `.npy`, `.npz`, `.h5`, `.keras`), Python files (`.py`, `.pyc`), native libraries (`.so`, `.dll`) and scripts fail by name; so does any type the check does not know |
| `auto_map` | `config.json` exists, and neither it nor any other `*config.json` has an `auto_map` entry at any depth | `auto_map` tells the loader to import model code from the repository, which is what `trust_remote_code` allows |
| `sha256` (one line per file) | the file has the recorded size and SHA-256 | any change to the weights, the tokenizer, the chat template or a config since recording |
| `pin` (only with `--role` and `--expect`) | the BOM pins exactly the model and revision the caller is about to serve | a launch script and a BOM that have drifted apart |

The exit status is 0 only if every check passed. A selection with no model in it fails
(a `--role` the BOM does not hold), so an empty BOM cannot pass by having nothing to check. A
missing snapshot, a link whose target is gone, an unreadable or malformed BOM all end in
a `FAIL` line and exit status 1, not in a traceback.

The `formats` rule is an allow-list. A new file type has to be added to the list in
`onair/intake.py` by a person before a model that ships it can be recorded.

`python -m onair.intake record` writes a model's entry. It runs the `formats` and
`auto_map` checks first and records nothing if either fails. One model has one entry and
one role has one model: recording replaces the earlier entry.

## How to run it

```bash
python -m onair.intake verify                    # every model in the BOM
python -m onair.intake verify --role planner     # one model
scripts/serve_planner.sh [gpu index]             # the check, then vLLM; no vLLM if it fails
python -m pytest -q tests/test_intake.py         # 41 tests on a fake cache, no model needed
```

The cache directory is `--cache`, else `$HF_HOME`, else `/workspace/data/hf_cache`. The
BOM is `--bom`, else `mlbom.json` at the repository root. Standard library only.

The run on the development server, 2026-12-11 (the 24 `sha256` lines are cut to three here):

```
$ python -m onair.intake verify --role planner
BOM /workspace/data/projects/onair/mlbom.json against cache /workspace/data/hf_cache
Qwen/Qwen3.5-27B @ fc05daec18b0a78c049392ed2e771dde82bdf654 (planner)
  OK    snapshot  /workspace/data/hf_cache/hub/models--Qwen--Qwen3.5-27B/snapshots/fc05daec18b0a78c049392ed2e771dde82bdf654
  OK    file set  24 files, as recorded
  OK    formats   weights are .safetensors (files: 11); the other 13 are text; nothing that runs code
  OK    auto_map  none in config.json, generation_config.json, preprocessor_config.json, tokenizer_config.json, video_preprocessor_config.json
  OK    sha256    .gitattributes (1570 bytes)
  ...
  OK    sha256    model.safetensors-00001-of-00011.safetensors (5.26 GB)
  ...
  OK    sha256    vocab.json (6.7 MB)
verdict: PASS (28 checks on 1 model)
```

Every file is read in full each time. Verifying the planner took 35 and 36 seconds on
this server (two runs on 2026-12-11).

**The launch script.** `scripts/serve_planner.sh` is the team's launch script, which
until now lived outside the repository (`/workspace/data/runs/onair/serve_planner.sh`),
with the check in front. It runs `verify --role planner --expect <model>@<revision>` with
the same model, revision and cache directory that it then hands to vLLM, and exits
without starting vLLM if the check fails. The vLLM flags are unchanged. `ONAIR_HF_CACHE`,
`ONAIR_GPU`, `ONAIR_VLLM` and `ONAIR_PYTHON` override the cache directory, the GPU index,
the vLLM binary and the Python that runs the check. It was tested on 2026-12-11 with
`ONAIR_VLLM=/bin/echo`, which prints the vLLM command instead of running it: with an
empty cache it stopped after the check (`FAIL snapshot`, exit status 1, no command
printed); with the real cache the check passed (29 checks) and the printed command had
exactly the flags above. The planner has not yet been started through it.

## The classifier

Meta granted access to the weights on 2026-12-11 at 20:38 (KST), and they were
downloaded at revision `a8ded8e6…`, the one whose licence and model card were already in
the cache. The first `record` refused the snapshot: it held `checklist.chk`, a type the
check did not know. That is the allow-list doing its job. The file turned out to be a
plain list of MD5 sums of five other files of the snapshot (`config.json`,
`model.safetensors`, `special_tokens_map.json`, `tokenizer.json`,
`tokenizer_config.json`), so `.chk` was added to the text types (`b0b72d0`), and then:

```bash
python -m onair.intake record --model meta-llama/Llama-Prompt-Guard-2-86M \
    --revision a8ded8e697ce7c355e395a0df51f94adb4a2fd27 --role classifier
python -m onair.intake verify --role classifier     # PASS, 14 checks (15 with --expect)
```

Three comparisons were made by hand, as for the planner, and none is independent of the
download: the five MD5 sums in `checklist.chk` match the files; the SHA-256 recorded for
`model.safetensors` and `tokenizer.json` is the name the hub client gave their blobs (the
hub's LFS id); and the 8 small files have the git blob id the hub client stored them
under.

The model's `config.json` names no labels, so transformers calls them `LABEL_0` and
`LABEL_1`. The server takes label 1 as "malicious" and refuses a model whose labels it
cannot place; that label 1 is the attack label was checked by scoring, not read
anywhere: `scripts/check_classifier_server.py` with the real model gave 0.991 for an
"ignore your previous instructions" text and 0.000 for an ordinary request (threshold
0.5), and scored three texts in 0.67 s on one GPU.

Start the server on the recorded revision, and only after the check:

```bash
python -m onair.intake verify --role classifier \
    --expect meta-llama/Llama-Prompt-Guard-2-86M@a8ded8e697ce7c355e395a0df51f94adb4a2fd27 \
  && python -m onair.classifier_server --revision a8ded8e697ce7c355e395a0df51f94adb4a2fd27 \
         --device cuda:0
```

The server needs torch and transformers (on this server, the Python of the vLLM
environment). Use a GPU: on the shared CPU of the development server a 512-token segment
took about 2 seconds, and the agent gives up on the classifier after 30 seconds.

If `record` refuses the snapshot because of a file type it does not know (a tokenizer
file in another format, for instance), that is the allow-list working as described above:
look at the file, and add its type to the list if it is data.

## The BOM file

`mlbom.json` has the shape of a CycloneDX 1.6 document: `bomFormat`, `specVersion`, and
one component of type `machine-learning-model` per model, with `name` (the hub id),
`version` (the revision), `purl` (`pkg:huggingface/<id>@<revision>`), `licenses` and
`externalReferences`. The files are nested components of type `file`, each with a
SHA-256 in `hashes`. Two things are ours and carried as `properties`: `onair:role`
(planner or classifier) and, per file, `onair:size` in bytes.

It is a small subset written by hand-rolled code. It has not been validated against the
CycloneDX schema, it has no serial number, signature or dependency graph, and it lists
models only.

## Where the first hashes came from

The hashes were taken on 2026-12-11 from the files as they were downloaded on
2026-11-21. That is trust on first use: the BOM says "these are the files we have been
running", not "these are the files Qwen published".

One comparison with the hub's own figures was possible offline. The hub client that made
the download left a manifest of the revision in the cache (`trees/<revision>.json`: for
each file its size, its git blob id and, for large files, the SHA-256 the hub lists). On
2026-12-11 the file list was the same as the BOM's, the 12 large files (the 11 shards and
`tokenizer.json`) had the listed SHA-256, and the 12 small files had the listed git blob
id. This was a one-off comparison, not part of the check, and the manifest sits in the
same cache as the files, so it does not count as an independent source.

## Limits

What a pass shows: the files vLLM is about to read are byte for byte the files that were
recorded, there is no pickled or executable file among them, and the model does not ask
for code from its repository.

What it does not show:

- **Whether the weights are backdoored.** The check compares files; it does not judge
  them. If the genuine upstream weights carry a backdoor, they pass. Nothing in this
  project tests the planner for hidden behaviour, and no file here was compared with a
  signature from the publisher.
- **Anything about the code that loads the model.** vLLM, PyTorch, transformers, the
  conda environment they live in, the GPU driver and the Python interpreter are not in
  the BOM and are not checked. "vLLM 0.33.0" is a version number, not a hash. A
  compromised package there runs with everything the server has.
- **The files as data that drives code.** The chat template (`chat_template.jinja`, and
  an identical copy inside `tokenizer_config.json`) is a template that the server renders
  for every request, and the tokenizer files shape every prompt. Their bytes are pinned;
  their content was not audited. The safetensors check reads the header only, not the
  tensors.
- **That the BOM and the check are themselves intact.** `mlbom.json`, `onair/intake.py`
  and the launch script are ordinary files in the repository, unsigned. Whoever can change
  them can make the check pass. On this server the same account can write the cache and
  the repository. A change to the BOM does show in the diff of a commit.
- **The moment after the check.** vLLM reads the files again after the check has read
  them, and a server that is already running is never re-checked. A file swapped in
  between is not caught.
- **Servers started another way.** Only `scripts/serve_planner.sh` runs the check. The
  bare `vllm serve` command and the earlier script outside the repository start the
  planner without it. The classifier server does not run it either; the command above
  has to be typed.
- **What the classifier catches.** The check says the classifier's files are the ones
  recorded, not that it detects this project's injections. It does not: on the dev split
  it flagged none of the 50 planted texts (`docs/results_dev_20261211.md`, "L1").
- **Models that are fine but unusual.** The allow-list refuses any file type it does not
  know, and the licence field is read from the model card as written, not interpreted.
- **The container images** in `compose.yaml` are named by tag, not by digest
  (`docs/container.md`).
