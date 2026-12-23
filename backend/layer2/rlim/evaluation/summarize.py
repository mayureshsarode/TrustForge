"""Recompute automatic metrics from one or more saved benchmark runs."""

import argparse
from collections import Counter
import json
from math import ceil
from pathlib import Path
from statistics import median


def summarize(cases, data):
    samples = data["samples"]
    messages = {}
    runs = Counter()
    for sample in samples:
        key, result = sample["id"], sample["result"]
        runs[sample["run"], key] += 1
        if result["original_text"] != cases[key]["text"] or messages.setdefault(key, result) != result:
            raise ValueError(f"Source or structured response differs for {key}")
    if not samples or any(runs[run, key] != 1 for run in {s["run"] for s in samples} for key in cases):
        raise ValueError("Each measured pass must contain each case exactly once")

    supported = [key for key, case in cases.items() if not case["expected_abstention"]]
    controls = cases.keys() - set(supported)
    translated = [s["latency_ms"] for s in samples if s["result"]["status"] == "success"]
    counts = Counter()
    for key, result in messages.items():
        expected = Counter(cases[key]["entities"])
        actual = Counter(e["value"] for e in result["entities"])
        counts["annotated"] += expected.total()
        counts["extracted"] += (actual & expected).total()
        counts["unexpected"] += (actual - expected).total()
        text = result["english_analysis_text"]
        if text is not None:
            counts["in_returned_messages"] += expected.total()
            counts["exact_multiplicity"] += sum(n for value, n in expected.items() if text.count(value) == n)

    return {
        "supported": len(supported),
        "exact_routes": sum(set(messages[k]["detection"]["languages"]) == set(cases[k]["languages"])
                            for k in supported),
        "supported_outputs": sum(messages[k]["status"] in {"success", "bypassed"} for k in supported),
        "controls": len(controls),
        "correct_abstentions": sum(messages[k]["status"] == cases[k]["expected_abstention"]
                                   and messages[k]["english_analysis_text"] is None for k in controls),
        "statuses": Counter(r["status"] for r in messages.values()),
        "entities": counts,
        "first_request_ms": median(run[0]["latency_ms"] for run in data["cold_runs"]),
        "first_two_ms": median(sum(p["latency_ms"] for p in run[:2]) for run in data["cold_runs"]),
        "warm_translation_median_ms": median(translated) if translated else None,
        "warm_translation_p95_ms": sorted(translated)[ceil(len(translated) * 0.95) - 1] if translated else None,
        "peak_mib": max(data["peak_mib"], *(p["peak_mib"] for run in data["cold_runs"] for p in run)),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", nargs="+", type=Path)
    args = parser.parse_args()
    lines = Path(__file__).with_name("cases.jsonl").read_text(encoding="utf-8").splitlines()
    corpus = {case["id"]: case for case in map(json.loads, lines)}
    for path in args.results:
        print(path.name, json.dumps(summarize(corpus, json.loads(path.read_text(encoding="utf-8"))), indent=2))
