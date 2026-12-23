# Phase 12 — RLIM architecture and evaluation review

## Scope and evidence

The comparison uses the original [41 synthetic cases](cases.jsonl), the same offline CPU artifacts, three fresh process starts and two shuffled passes per run. [Phase 11 report](REPORT.md) and [raw baseline](results.json) are preserved. Baseline SHA-256 is `eccdfac2650401994268d785bcae2f2e3a0cfa0717cf3937d39fa3de4f137615`.

The first review run identified which earlier failures remained. An additional 15 automatic-routing probes exposed a change from telling someone a PIN to entering it. A further safeguard addresses that action change. Both stages retain their own outputs. The initial corpus and the probes informed fixes, so both serve as regression evidence. A new blinded evaluation with independent Hindi and Marathi reviewers would be needed to estimate general accuracy.

| Stage | Benchmark | Additional probes |
| --- | --- | --- |
| Initial Phase 12 review | [Raw results](results_phase12_review.json) | [15 messages](phase12_probes_review.json) |
| Final Phase 12 implementation | [Raw results](results_phase12.json) | [15 messages](phase12_probes.json) |

## Before and after

| Metric | Phase 11 | Phase 12 review | Phase 12 final |
| --- | ---: | ---: | ---: |
| Exact language set on supported messages | 27/36 | 27/36 | 27/36 |
| English output on supported messages | 27/36 | 26/36 | 26/36 |
| Correct abstention on controls | 5/5 | 5/5 | 5/5 |
| Extracted occurrences | 24/24 | 24/24 | 24/24 |
| Exact occurrences in returned text | 20/20 | 19/19 | 19/19 |
| Manual meaning assessment of translations returned | 18/23 | 22/22 | 22/22 |
| Meaning preserved across all translation requests | 18/30 | 22/30 | 22/30 |
| Manual negation scope on returned messages | 7/8 | 8/8 | 8/8 |
| First Romanized request, median | 21.16 s | 21.27 s | 22.11 s |
| First two requests loading all model families, median | 35.25 s | 34.21 s | 35.90 s |
| Warm translated requests, median / p95 | 771 / 1,422 ms | 957 / 2,234 ms | 724 / 1,295 ms |
| Peak RSS of one RLIM process | 3,415.8 MiB | 3,396.6 MiB | 3,380.3 MiB |

The final run produced 22 translations, four English bypasses, 11 ambiguous messages, three unsupported messages, and one failed translation. It withheld six of 14 inputs containing negation. Five of 24 entity occurrences belong to withheld messages. All original slices matched. A separate missing-weights probe returned `model_unavailable` with no English output. Each pair of warm passes agreed on all structured responses. The two Phase 12 stages gave identical structured results on the original corpus.

Four manual assessments changed to correct. RH02 and C03 now include “now,” RM02 includes “immediately,” and RM06 keeps the restriction “don't send money now.” RH06 previously introduced a recipient called Dena and now withholds the translation after a transfer-direction warning. The other 36 cases kept their Phase 11 structured results. The manual review accepts the same minor wording differences as the baseline, including M06's redundant currency prefix. The 22/30 figure includes abstentions in its denominator.

The two Phase 12 runs differ in CPU timing despite identical outputs. These are serial service-call measurements on one host, with 44 warm translated calls in each rerun. Endpoint time, process startup, queueing, other models, multiple workers and concurrent load require separate measurement. Budget for material variation in latency.

## Additional probes and integration checks

Of the 15 additional probes, 11 returned translations, one passed through in English, and three withheld output. The first review returned “Instantly enter the UPI PIN” for “UPI PIN लगेच सांगा।” The final version withheld it. This was the only changed probe result. The other abstentions concerned an altered four-digit code and an unresolved mixed payment instruction. A two-payee probe preserved both associations, sending ₹४० to a@upi and ₹६० to b@upi. These exploratory probes have no independent reference labels.

The final Windows suite passed 190 tests including 12 Layer 3 cases. The WSL Layer 2 suite passed 195, including all 17 opt-in real-model tests skipped on Windows. Together they cover 207 distinct cases, 21 added in this review. Regression coverage includes concurrent first access to a mocked language model, corrupted digits, role and timing changes, entity reordering, and retention of URL evidence during degraded analysis. Both environments emitted a test-client dependency deprecation warning. The final WSL process verified all 15 CPU package pins.

## Architectural findings

The direct text path keeps original URL evidence and Layer 1 verification separate from translation. The analyzer calls one `RLIMService` instance per request, using the instance shared by the worker. It accepts only completed English text. The service combines script detection, two IndicLID classifiers, local clause cues and selective transliteration. Routing measurements therefore describe the combined service. Two English and three code-mixed cases still failed to resolve, including a three-language message flagged unsupported. Two examples in each Romanized group were ambiguous. Expanding a word list to force those cases through risks false certainty.

The updated guards compare residual digits, within-kind entity order, selected timing cues, negative counts, and transfer or disclosure wording. Four spelling corrections are restricted to already selected Romanized words. A clause that fails validation suppresses the entire English view. Mixed clauses can legitimately reorder amounts and recipients. Repeated values, entity roles, multiple instructions, indirect negations, and unseen temporal constructions still require contextual review. A named destination guard can reject a real name or miss a lowercase insertion.

The existing API keeps request fields and the legacy score keys. Inconclusive results require explicit consumer handling. A suspicious original URL can retain a numeric score even after translation fails. The current dashboard resets on HTTP errors and renders numeric responses without a degraded indicator. The authenticated path can display Safe despite incomplete semantic analysis, and history lacks separate status fields. The Layer 3 HTTP client has no timeout. These behaviors need consideration before a public deployment.

The local fine-tuned classifier directory is absent. The sentiment fallback supplies no scam score. The real-model API test uses the actual preprocessing stack and a mock binary classifier. Layer 3 tests stub upstream calls, storage, reporting and the brain. Neither these tests nor the translation review measure scam detection.

## Reproduction

Use the [runtime and model notes](../README.md). From the backend directory, use a new output path to retain the reviewed runs.

```bash
root="$HOME/.local/share/prism-rlim"
PYTHONPATH="$root/mixed-libs" OMP_NUM_THREADS=4 MKL_NUM_THREADS=4 \
  "$root/translation/bin/python" -B -m layer2.rlim.evaluation.benchmark \
  --models "$root" --out layer2/rlim/evaluation/new_run.json
cd layer2/rlim/evaluation
python summarize.py results.json results_phase12_review.json results_phase12.json
```

The summary script checks source identity, one result per case per pass, repeatability, exact routing sets, extraction and literal counts, statuses, and timing. Manual meaning judgments use the Phase 11 criteria. Reproduce the additional probes by passing the `original_text` field of each saved record to `RLIMService.process` in order with the same model root.
