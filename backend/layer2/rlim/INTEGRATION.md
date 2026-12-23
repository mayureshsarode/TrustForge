# RLIM in this project

The rest of this folder is an unmodified copy of TrustForge `backend/layer2/rlim/`, including its
tests and evaluation records. Its README describes TrustForge's own Text Analyzer and Layer 3; in
this project the behaviour below applies instead.

## Flow

`layer2/shared/message_language.py` is the only caller. Modules 1 and 3 run in the same Layer 2
process and use its single `MessageInterpreter`: one `RLIMService`, one worker thread.

1. Plain English is recognised without a model and passed through RLIM as `bypassed`.
2. Anything else goes to RLIM with IndicLID, IndicXlit and IndicTrans2, once per message. The result
   is held in memory for up to 5 minutes, so Module 1 reuses the run Module 3 started.
3. Only `success` and `bypassed` give text to interpret. Other results, errors and timeouts mean
   "not resolved".

| Module | Resolved | Not resolved |
|---|---|---|
| 3: message versus QR | Compared in English; rupee amounts come from the original text | `not_assessed`, score `null`, QR and link findings kept |
| 1: text score | Translation is scored; English is scored exactly as before | `analysis_status: degraded`. Latin-script text keeps its score, other scripts get `null`. Link findings kept |

Layer 3 never reports "Safe" when either module could not resolve the message.
QR payloads, links and sender authentication always use the original input.

## Running it

- Install [requirements-cpu.txt](requirements-cpu.txt) in the Layer 2 environment only. It pins NumPy
  1.26.4 and is not part of the root `requirements.txt`. Models: see [README.md](README.md).
- Settings: `PRISM_RLIM_DIR`, `PRISM_RLIM_TIMEOUT` (default 75 s) and `HF_HUB_OFFLINE=1`, in `.env.example`.
- Without the models, English still works and Hindi/Marathi is reported as not assessed.
- One Layer 2 process holds one copy of the models (about 3.4 GiB for RLIM alone). Every extra Uvicorn
  worker, or a separate deployment of Module 1 or 3, holds another. Use one worker. Full Layer 2
  memory with FinBERT and Module 2 loaded has not been measured.
- When screenshot text is found, Layer 3 sends Module 1 the message and that text joined together.
  That is a different text, so it needs a second RLIM run (same models).

## Tests

    python -m pytest layer2/rlim/tests layer2/module1/tests layer2/module3 layer3/tests -q

`RLIM_TEST_REAL_MODELS=1` adds the real-model cases in `layer2/module3/tests/test_rlim_integration.py`.
