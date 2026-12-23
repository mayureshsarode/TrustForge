"""
Sends labelled messages to a running TrustForge backend and reports how many scams it caught.

    python evaluation/run_messages.py evaluation/messages_v1.tsv http://127.0.0.1:8000

A message counts as flagged when the app shows Medium, High or Critical risk (25 or more). "Not verified" is not
a warning, so a scam shown that way counts as missed; genuine ones are also counted separately.
"""
import csv
import json
import sys
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor


def check(url: str, text: str) -> dict:
    body = urllib.parse.urlencode({"input_type": "message", "text": text}).encode()
    with urllib.request.urlopen(url + "/layer3/brain/orchestrate", body, timeout=180) as response:
        return json.load(response)


def main(path: str, url: str) -> None:
    sys.stdout.reconfigure(encoding="utf-8")
    with open(path, encoding="utf-8") as file:
        rows = list(csv.DictReader(file, delimiter="\t", quoting=csv.QUOTE_NONE))
    started = time.time()
    with ThreadPoolExecutor(3) as pool:
        results = list(pool.map(lambda row: check(url, row["text"]), rows))

    groups: dict[str, dict[str, int]] = {}
    for row, result in zip(rows, results):
        score, scam = result["threat_probability"], row["label"] == "scam"
        flagged = score is not None and score >= 25
        for name in ("all", row["lang"]):
            group = groups.setdefault(name, dict.fromkeys(("tp", "fn", "fp", "tn", "genuine_not_verified"), 0))
            group[("tp" if flagged else "fn") if scam else ("fp" if flagged else "tn")] += 1
            group["genuine_not_verified"] += not scam and score is None
        if flagged != scam:
            print(f"WRONG {row['label']:8}{row['lang']} {'not verified' if score is None else score}: {row['text'][:110]}")
    for name, g in groups.items():
        total = g["tp"] + g["fn"] + g["fp"] + g["tn"]
        precision = g["tp"] / max(1, g["tp"] + g["fp"])
        recall = g["tp"] / max(1, g["tp"] + g["fn"])
        print(f"{name}: accuracy {(g['tp'] + g['tn']) / total:.1%}  precision {precision:.1%}  recall {recall:.1%}  "
              f"F1 {2 * precision * recall / max(1e-9, precision + recall):.1%}  {g}")
    print(f"{len(rows)} messages in {time.time() - started:.0f} s")


if __name__ == "__main__":
    main(*sys.argv[1:3])
