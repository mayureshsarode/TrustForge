# Phase 11 — RLIM CPU evaluation

## Results

| Measure | Result |
| --- | ---: |
| Automatic routing, exact language set on in-scope messages | 27/36 (75.0%) |
| In-scope messages with usable English output | 27/36 (75.0%) |
| Expected abstentions on ambiguous or unsupported controls | 5/5 |
| Ambiguous or unsupported outcomes across the full corpus | 14/41 (34.1%) |
| Annotated entity occurrences extracted from original inputs | 24/24 |
| Exact entity occurrences preserved in returned outputs | 20/20 |
| Material meaning preserved in returned translations, manual | 18/23 (78.3%) |
| Materially correct translation delivered across non-English and mixed inputs | 18/30 (60.0%) |
| Negation polarity preserved when output was returned, manual | 8/8 |
| Negation scope preserved when output was returned, manual | 7/8 (87.5%) |

| In-scope group | Correct routing | Usable output | Ambiguous | Unsupported |
| --- | ---: | ---: | ---: | ---: |
| English | 4/6 | 4/6 | 2 | 0 |
| Native Hindi | 6/6 | 6/6 | 0 | 0 |
| Native Marathi | 6/6 | 6/6 | 0 | 0 |
| Romanized Hindi | 4/6 | 4/6 | 2 | 0 |
| Romanized Marathi | 4/6 | 4/6 | 2 | 0 |
| Code-mixed | 3/6 | 3/6 | 2 | 1 |

The 41 cases yielded 23 translations, four unchanged English outputs, 11 ambiguous outcomes, and three unsupported outcomes. Eight supported messages were ambiguous, and one supported code-mixed message was reported unsupported. The two measured passes agreed on the full structured result for every case. No ordinary corpus case produced a model, translation, transliteration, or entity-validation failure status. A separate missing-artifact control returned `model_unavailable` and withheld English text.

Original entity values and offsets were valid in all cases. Sixteen entity-bearing messages returned English and preserved all annotated literals and counts, including repeated amounts. Three entity-bearing messages were withheld, containing the remaining four occurrences. The entity metric measures exact strings. It allows a harmless redundant currency prefix, as in M06, and does not establish that the translated instructions attach the entities to the right action.

Eight of the 14 negation-bearing messages returned text. All eight retained negative polarity, including one unchanged English message. RM06 lost the restriction to *right now*, broadening the prohibition. The other six messages were withheld.

### Manual meaning review

| Group | Returned translations judged correct | Returned translation issues |
| --- | ---: | --- |
| Native Hindi | 6/6 | H01 uses “change” for “update.” The requested action survives. |
| Native Marathi | 6/6 | M04 conveys the required payment for a prize without the noun “fee.” M06 retains the refund and exact amount with a redundant “Rs.” prefix. |
| Romanized Hindi | 2/4 | RH02 leaves `abhi` in the English output. RH06 interprets `dena` as a recipient named Dena. |
| Romanized Marathi | 2/4 | RM02 omits “immediately.” RM06 omits “right now” from a prohibition. |
| Code-mixed | 2/3 | C03 omits “now” from the instruction to open the KYC link. |

All four bypassed English outputs are identical to their source. The review used a single assessor and a small synthetic corpus. In particular, the quality percentages apply to these messages and are sensitive to how material changes are scored. The benchmark evaluates RLIM preprocessing. Scam classification requires a separate labeled evaluation.

### CPU and memory

| Measurement | Result |
| --- | ---: |
| First Romanized request in a fresh process, median (range) | 21.16 s (20.77–29.53 s) |
| Next native-script request, including native IndicLID load, median (range) | 14.09 s (13.56–15.22 s) |
| First two requests combined, median (range) | 35.25 s (34.33–44.75 s) |
| Warm translated requests, median / p95 (46 calls) | 771 ms / 1,422 ms |
| All warm requests, median / p95 (82 calls) | 426 ms / 1,233 ms |
| Peak RSS with all RLIM models loaded | 3,415.8 MiB (3.34 GiB) |

The first request loads Romanized IndicLID, IndicXlit, and IndicTrans2. The second loads native IndicLID. The all-request latency includes fast bypasses and abstentions. Translated-request latency is more representative of the cost of obtaining a translation.

The run used an Intel Core i5-13420H on WSL2 with four OpenMP and MKL threads configured. Runtime versions were Python 3.12.3, FastText 0.9.2, NumPy 1.26.4, ONNX Runtime 1.23.2, PyTorch 2.8.0+cpu, Transformers 4.55.4, and IndicTransToolkit 1.1.1. The RSS measurement covers the RLIM Python process. Full-service memory, contention, multiple workers, model redistribution licensing, and deployment feasibility remain open.

[Raw results](results.json) include the individual outputs, timings, model cache states, and the missing-model control.

## Method

The corpus contains 36 supported financial messages, six each in English, native Hindi, native Marathi, Romanized Hindi, Romanized Marathi, and code-mixed text. Five more messages test ambiguous and unsupported input. The messages are synthetic. Exact strings were checked against the existing RLIM and Text Analyzer test cases. Language sets, references, entity literals, and the intended scope of negation were recorded before inference. The corpus is available in [cases.jsonl](cases.jsonl).

- **Routing.** Compare the exact set of reported language tags with the annotated set on all 36 supported messages. A routing match may still be followed by a later processing failure. Score the five controls separately by their expected status and absence of English analysis text.
- **Processing.** Count `success` and `bypassed` as usable output. Report abstentions and failures by status over the whole corpus and over supported messages.
- **Entities.** Compare original entity metadata with annotator-specified occurrences and original slices. For returned text, compare the literal values and occurrence counts with the annotations and check for extra entities. Record withheld messages separately.
- **Meaning and negation.** One manual review checks returned translations against the source. A translation is correct when material meaning survives, including action, actor, recipient, timing, condition, polarity, and amount. Accept wording variations. Check what is negated, including scope and actor. English passthrough and withheld inputs have separate denominators.
- **Performance.** Measure serial calls to `RLIMService.process()` on WSL CPU. Three fresh processes run the same cold probes. The warm process loads the two IndicLID FastText models, IndicXlit ONNX sessions, and IndicTrans2, then runs two shuffled passes using seed 11. Warm p95 uses the nearest-rank method. Linux process peak RSS includes the Python runtime and all the resident RLIM models.

The [benchmark runner](benchmark.py) uses cached model artifacts with Hugging Face offline mode. From the backend directory in the existing WSL environment:

```bash
export PYTHONPATH="$HOME/.local/share/prism-rlim/mixed-libs"
"$HOME/.local/share/prism-rlim/translation/bin/python" -B -m layer2.rlim.evaluation.benchmark \
  --models "$HOME/.local/share/prism-rlim" --out layer2/rlim/evaluation/results.json
```

The elapsed time excludes Python startup, initial file imports before the service call, HTTP, and other PRISM services. Fresh processes may use a warm operating-system file cache. CPU and RSS figures apply to this host, these artifacts, and serial requests.
