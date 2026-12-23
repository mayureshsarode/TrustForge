# PRISM regional language preprocessing

`RLIMService(model_dir).process(text)` returns a Pydantic `PreprocessingResult`. Reuse one service per worker. The service preserves the original input, extracts identifiers with code-point offsets, masks them for script and language routing, and processes each clause in order. Recognizable English can bypass model loading. Other English may require IndicLID. Native clauses use IndicTrans2. Romanized spans use selective IndicXlit conversion before translation. An unresolved clause withholds the whole English view.

## Interface and safeguards

- The existing `POST /analyze/text` calls RLIM once in the analyzer executor. URL analysis and Layer 1 verification use original input. Only `success` and `bypassed` authorize the English view for semantic inference. They describe preprocessing completion, with no guarantee of semantic equivalence.
- Entity restoration validates placeholders, original values and multiplicities. The translator also checks within-category order and residual digits. Different kinds may change position during translation. A single amount can precede or follow its payee. Same-kind order checks cannot prove that each payee still has the right amount.
- Targeted checks withhold suspected changes to time, negation, send direction and participants. Timing checks cover selected expressions. Coordinated negations and unverified named destinations may cause conservative abstentions. Unseen spellings, added or omitted qualifiers, pronouns, ambiguous dates, implicit negation and role changes remain possible. The `warnings` field describes detected problems. Script alone cannot distinguish Hindi and Marathi.
- Check `analysis_status`, `semantic_status`, and `model_status` before reading scores. Sentiment-only or unavailable models produce no semantic score. An independent suspicious URL can still supply 0.95. Otherwise a missing score is null. For unauthenticated text with no score, Layer 3 returns 422 for ambiguous, partial or unsupported input and 503 for other failures. The authenticated override retains numeric zero and a degraded status. History loses this detail. Dashboard error handling remains a separate integration issue.

## CPU runtime and artifacts

The measured Ubuntu WSL2 runtime uses CPython 3.12.3, PyTorch CPU, four OpenMP and MKL threads, and ONNX Runtime with one intra-op thread. [Runtime pins](requirements-cpu.txt) record the effective core packages. The existing environment places `mixed-libs` ahead of the translation environment for FastText, NumPy 1.26.4 and pandas 2.2.3. Keep that precedence. The backend root requirements target a lighter deployment and allow other NumPy versions. The pins describe this tested environment. A clean installation and a fully locked transitive build still need verification.

The default model root is `~/.local/share/prism-rlim`. Pass another directory to the service constructor when necessary. Provision these artifacts outside the repository.

| Artifact | Source and review |
| --- | --- |
| `ftn.bin`, `ftr.bin` | [IndicLID v1.0](https://github.com/AI4Bharat/IndicLID#license) native and Romanized FastText components. Upstream declares MIT for code and models. The service uses the two FastText classifiers plus local routing. |
| `indicxlit/indicxlit-{encoder,decoder}.int8.onnx`, `indicxlit/indicxlit-vocab.txt` | [Pinned community export](https://huggingface.co/wasi-master/indicxlit-onnx/tree/d9399ad9426d6e78ffd9a6b1792adb91e480776c). The [model card](https://huggingface.co/wasi-master/indicxlit-onnx) describes a dynamic int8 conversion of [AI4Bharat IndicXlit v1.0](https://github.com/AI4Bharat/IndicXlit) and declares MIT. Both graph SHA-256 values and the vocabulary Git blob ID matched the pinned repository metadata. Conversion equivalence and the export build were not independently reproduced. Retain applicable copyright and license notices when packaging. |
| Cached tokenizer, model code and weights | [IndicTrans2 Indic–English distilled 200M](https://huggingface.co/ai4bharat/indictrans2-indic-en-dist-200M), revision `d66a2122ad6d28184f3dc3797b652bd80ae3f65f`. The card declares MIT and requires account access acceptance. The adapter executes pinned repository code with `trust_remote_code=True`. Review it before deploying, prefetch in an authorized environment and use `HF_HUB_OFFLINE=1` for offline execution. |

SHA-256 fingerprints of the measured local artifacts follow.

```text
ffadd99123b7a148e4c7de4f77fad8766f818793d37e16b15b847fea01a30805  ftn.bin
b691f6c44ad1ba04e18d1d8c649ecd3f7f091075600c9d78f3ce5d6c930fa7bf  ftr.bin
c94cd7a2e048da5d6d7f3f46e00dce13a654cb4db7afdeb03d068d730da48ce8  indicxlit/indicxlit-encoder.int8.onnx
ba94caddf41ca54202f4a439677d7a3034f8ed9f32c3ae993d87c6cda3c3140d  indicxlit/indicxlit-decoder.int8.onnx
313b400545b4b08341ad10c33e2d73baaefb194c18e2d74bcdf00392efcdbea5  indicxlit/indicxlit-vocab.txt
```

## Operation and verification

Models load lazily into bounded process-local caches. Locks cover cache lookup and initialization to prevent duplicate loads during simultaneous first requests. They do not serialize inference. The Text Analyzer uses one executor worker by default. Cold initialization and long multi-clause requests can queue subsequent work. Each server process can retain another copy of the models. Measure full Layer 2 memory with other models and peak request load before sizing a deployment. Use one worker for an initial CPU demo and warm both script paths with representative text. Check the actual RLIM result because the application health route is static.

From `backend/` in the tested WSL environment, run the opt-in suite with local weights.

```bash
root="$HOME/.local/share/prism-rlim"
PYTHONPATH="$root/mixed-libs" HF_HUB_OFFLINE=1 OMP_NUM_THREADS=4 MKL_NUM_THREADS=4 \
  RLIM_MIXED_MODELS="$root" RLIM_INDICXLIT_DIR="$root/indicxlit" RLIM_TEST_INDIC_TRANS2=1 \
  "$root/translation/bin/python" -B -m pytest -q layer2/rlim/tests layer2/module1/tests
```

The API tests use a mock binary classifier. Run `python -m pytest -q layer3/tests` in the backend environment with its API and database libraries. See the [original evaluation](evaluation/REPORT.md) and [Phase 12 review](evaluation/PHASE12.md) for measurements and limitations.
