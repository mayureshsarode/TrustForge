"""
Trains TrustForge's own scam-message model and measures it on real messages it has never seen.

    python evaluation/train_message_model.py

Data (CC BY 4.0, put in evaluation/data/, not stored in Git):
  huggingface.co/datasets/rajehsravi332/kavach-india-scam-sms          real + synthetic; own real test file
  huggingface.co/datasets/Ridham115/indian-scam-sms-synthetic-audited  synthetic Indian messages, training only

Characters and words (TF-IDF) with logistic regression: small, fast on a CPU, and it copes with spelling
variants and Hinglish. "scam" is the positive class; genuine messages and ordinary advertising are negative.
The threshold is chosen on the validation file only; the test file is used once, for the final numbers.
"""
import csv
import json
import sys
from pathlib import Path

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, roc_auc_score
from sklearn.pipeline import make_pipeline, make_union

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from layer2.shared.message_model import MODEL_PATH, add_model_opinion, normalise  # noqa: E402
from layer2.shared.scam_detector import detect_scam  # noqa: E402

LANGUAGES = {"en", "hi", "hinglish", "mr_en"}


def kavach(name: str) -> tuple[list[str], list[int], list[str]]:
    texts, labels, sources = [], [], []
    for line in (HERE / "data" / f"{name}.jsonl").read_text(encoding="utf-8").splitlines():
        row = json.loads(line)
        answer = row["completion"]
        verdict = (json.loads(answer) if isinstance(answer, str) else answer)["verdict"]
        if verdict == "suspicious":
            continue
        texts.append(normalise(row["prompt"].split("Message:", 1)[1]))
        labels.append(int(verdict == "scam"))
        sources.append(row["source"])
    return texts, labels, sources


def report(name: str, truth, scores, threshold: float) -> dict:
    truth, guess = np.array(truth), np.array(scores) >= threshold
    tn, fp, fn, tp = (int(n) for n in confusion_matrix(truth, guess, labels=[0, 1]).ravel())
    precision, recall = tp / max(1, tp + fp), tp / max(1, tp + fn)
    result = {
        "messages": len(truth), "accuracy": round((tp + tn) / len(truth), 4), "precision": round(precision, 4),
        "recall": round(recall, 4), "f1": round(2 * precision * recall / max(1e-9, precision + recall), 4),
        "false_alarm_rate": round(fp / max(1, fp + tn), 4), "roc_auc": round(float(roc_auc_score(truth, scores)), 4),
        "scams_caught": tp, "scams_missed": fn, "false_alarms": fp, "correctly_passed": tn,
    }
    print(name, result)
    return result


def main() -> None:
    texts, labels, _ = kavach("train_combined")
    held_out = [kavach(name) for name in ("val_real", "test_real", "synthetic_test")]
    unseen = {t for part in held_out for t in part[0]}
    with open(HERE / "data" / "synthetic_audited.csv", encoding="utf-8", newline="") as file:
        for row in csv.DictReader(file):
            if row["language"] in LANGUAGES:
                texts.append(normalise(row["text"]))
                labels.append(int(row["label"] == "scam"))
    # Nothing that also appears in a held-out file may be learned
    train = {t: y for t, y in zip(texts, labels) if t not in unseen}
    print("training messages:", len(train), "scams:", sum(train.values()))

    model = make_pipeline(
        make_union(TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), min_df=3, max_features=60000, sublinear_tf=True),
                   TfidfVectorizer(token_pattern=r"(?u)\S+", ngram_range=(1, 2), min_df=2, max_features=30000, sublinear_tf=True)),
        LogisticRegression(alpha=1 / 8, max_iter=2000, class_weight="balanced"),
    )
    model.fit(list(train), list(train.values()))

    def score(part):
        return model.predict_proba(part[0])[:, 1]

    val_scores, val_truth = score(held_out[0]), np.array(held_out[0][1])
    # Few false alarms matter most: the lowest threshold that keeps them at 5% on validation
    threshold = float(round(np.quantile(val_scores[val_truth == 0], 0.95), 3))
    # Inside the app the model works next to the rules, so there it must be more certain (3%)
    alert_threshold = float(round(np.quantile(val_scores[val_truth == 0], 0.97), 3))
    MODEL_PATH.parent.mkdir(exist_ok=True)
    joblib.dump({"model": model, "threshold": threshold, "alert_threshold": alert_threshold}, MODEL_PATH, compress=3)
    results = {
        "training_messages": len(train), "threshold": threshold,
        "validation_real": report("validation (real)", val_truth, val_scores, threshold),
        "test_real": report("TEST (real, unseen)", held_out[1][1], score(held_out[1]), threshold),
        "test_synthetic_indian": report("test (synthetic Indian)", held_out[2][1], score(held_out[2]), threshold),
    }
    for version in ("messages_v1", "messages_v2"):
        with open(HERE / f"{version}.tsv", encoding="utf-8") as file:
            rows = list(csv.DictReader(file, delimiter="\t", quoting=csv.QUOTE_NONE))
        for lang in ("en", "hi", "mr"):
            part = [r for r in rows if r["lang"] == lang]
            report(f"{version} {lang}", [int(r["label"] == "scam") for r in part],
                   model.predict_proba([normalise(r["text"]) for r in part])[:, 1], threshold)

    raw, truth = [], []
    for line in (HERE / "data" / "test_real.jsonl").read_text(encoding="utf-8").splitlines():
        row = json.loads(line)
        raw.append(row["prompt"].split("Message:", 1)[1].strip())
        truth.append(int(json.loads(row["completion"])["verdict"] == "scam"))
    rules = [detect_scam(text) for text in raw]
    results["test_real_rules_only"] = report("TEST rules only", truth, [r["score"] for r in rules], 0.35)
    both = [add_model_opinion({**r, "checked_by": []}, text)["score"] for r, text in zip(rules, raw)]
    results["test_real_rules_and_model"] = report("TEST rules + model", truth, both, 0.35)

    (HERE / "message_model_results.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print("saved", MODEL_PATH, MODEL_PATH.stat().st_size // 1024, "KB")


if __name__ == "__main__":
    main()
