#!/usr/bin/env bash
# Runs the TrustForge backend inside WSL/Ubuntu: Layers 1+3 on port 8000, Layer 2 on port 8001.
# Started by start-trustforge.bat. Stop with Ctrl+C.
cd "$(dirname "$0")/backend" || exit 1
rlim="$HOME/.local/share/prism-rlim"; tf="$HOME/.local/share/trustforge"
mkdir -p "$tf"
export PATH="$tf/tools/bin:$PATH"  # FFmpeg and Tesseract
export PYTHONDONTWRITEBYTECODE=1 HF_HUB_OFFLINE="${HF_HUB_OFFLINE:-1}" OMP_NUM_THREADS=4 PRISM_RLIM_TIMEOUT=110
export DATABASE_URL="sqlite:///$tf/trustforge.db" LAYER1_URL=http://127.0.0.1:8000/layer1 LAYER2_URL=http://127.0.0.1:8001
trap 'kill 0' EXIT
"$tf/app/bin/python" -m uvicorn render_app:render_app --host 127.0.0.1 --port 8000 &
PYTHONPATH="$rlim/mixed-libs:$tf/layer2-extra:$tf/layer2-media" "$rlim/translation/bin/python" -m uvicorn layer2.main:app --host 127.0.0.1 --port 8001 &
wait
