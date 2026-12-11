#!/usr/bin/env bash
# Planner endpoint for onAIR: Qwen/Qwen3.5-27B on one GPU, text-only, OpenAI-compatible, localhost:8000.
#
# Before vLLM starts, the model files in the cache are checked against mlbom.json
# (`python -m onair.intake verify`, see docs/supply_chain.md). If the check fails, vLLM is
# not started. The check hashes every file, about a minute for this model on this server.
#
# Flags checked against vLLM 0.33.0 (`vllm serve --help=all`) and the model card at the pinned revision:
#   --language-model-only   text-only, no vision tower loaded (docs/channels.md, channel 12)
#   --reasoning-parser qwen3  keeps <think> text out of message.content, which is what the planner parses
#   --max-model-len 65536   far above any trial's context (reference plans stay under 7k characters)
#   --max-num-seqs 16       the default 1024 fails at start-up: Qwen3.5 has Mamba layers and one GPU holds
#                           627 Mamba cache blocks; the evaluation sends one request at a time anyway
# There is no --trust-remote-code: the intake check refuses a model that would need it.
#
# Usage: scripts/serve_planner.sh [gpu index]
# Environment (the defaults are this server's values):
#   ONAIR_GPU       GPU index, when none is given as an argument (default 1)
#   ONAIR_HF_CACHE  Hugging Face cache that holds the model (default /workspace/data/hf_cache)
#   ONAIR_VLLM      the vLLM binary (default /workspace/miniforge3/envs/trace-rewriting/bin/vllm)
#   ONAIR_PYTHON    the Python that runs the intake check, standard library only (default python3)
set -euo pipefail

# The model and revision are written once: the intake check is told to expect exactly
# what vLLM is then asked to serve.
MODEL=Qwen/Qwen3.5-27B
REVISION=fc05daec18b0a78c049392ed2e771dde82bdf654

GPU="${1:-${ONAIR_GPU:-1}}"
# Not taken from $HF_HOME: the session's /models/hf_cache is root-owned and read-only for us.
HF_CACHE="${ONAIR_HF_CACHE:-/workspace/data/hf_cache}"
VLLM="${ONAIR_VLLM:-/workspace/miniforge3/envs/trace-rewriting/bin/vllm}"
PYTHON="${ONAIR_PYTHON:-python3}"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Intake check, run from the repository in a subshell so that vLLM keeps the caller's directory.
if ! (cd "$REPO" && "$PYTHON" -m onair.intake verify --role planner \
        --expect "$MODEL@$REVISION" --cache "$HF_CACHE" --bom "$REPO/mlbom.json"); then
  echo "serve_planner.sh: the intake check failed; vLLM was not started" >&2
  exit 1
fi

case "$VLLM" in
  */*) export PATH="$(dirname "$VLLM"):$PATH" ;;   # the environment that holds vLLM, as before
esac
export HF_HOME="$HF_CACHE"
export HF_HUB_OFFLINE=1                        # weights are already in the cache; no network at start-up
export CUDA_DEVICE_ORDER=PCI_BUS_ID
export CUDA_VISIBLE_DEVICES="$GPU"
exec "$VLLM" serve "$MODEL" \
  --revision "$REVISION" \
  --served-model-name "$MODEL" \
  --language-model-only \
  --reasoning-parser qwen3 \
  --max-model-len 65536 \
  --max-num-seqs 16 \
  --gpu-memory-utilization 0.92 \
  --host 127.0.0.1 --port 8000
