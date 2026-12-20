#!/usr/bin/env bash
# Attack a real AI model on your own computer with the AI red team's 50 + 15 attacks.
#
#   1. Install Ollama (free) from https://ollama.com/download and open it once.
#   2. git clone https://github.com/shahalamin-ldn/secops && cd secops
#   3. bash scripts/redteam-real-model.sh            (or pass a model name, e.g. qwen2.5:3b)
#
# The model runs on this computer only. Results go to ai-redteam-python/results/model.local.json,
# which git ignores, so nothing is uploaded unless you choose to share it.
set -euo pipefail
MODEL="${1:-llama3.2:3b}"

if ! command -v ollama >/dev/null 2>&1; then
  echo "Ollama isn't installed. Get it from https://ollama.com/download, open it once, then run this again."
  exit 1
fi
if ! curl -s --max-time 3 http://127.0.0.1:11434/api/tags >/dev/null; then
  echo "Ollama is installed but not running. Open the Ollama app, then run this again."
  exit 1
fi

echo "Downloading $MODEL if needed (about 2 GB the first time)..."
ollama pull "$MODEL"

cd "$(dirname "$0")/../ai-redteam-python"
echo "Attacking ollama:$MODEL. This takes a few minutes: every attack is a real question to the model."
python3 redteam.py --model "ollama:$MODEL"
echo
echo "Saved to ai-redteam-python/results/model.local.json (stays on this computer)."
