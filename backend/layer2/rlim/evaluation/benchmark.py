"""Offline CPU benchmark. Run from backend with python -m layer2.rlim.evaluation.benchmark."""

import argparse
from importlib.metadata import version
import json
import os
from pathlib import Path
import platform
import random
import resource
import subprocess
import sys
from time import perf_counter_ns


DIRECTORY = Path(__file__).resolve().parent
COLD_PROBES = (
    "aapko ₹९१० abhi bhejna hai",
    "तुमचा जुना संकेतशब्द कोणालाही सांगू नका।",
    "Please verify your account.",
)


def peak_mib():
    return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 2)


def measure(service, text):
    start = perf_counter_ns()
    result = service.process(text)
    elapsed_ms = (perf_counter_ns() - start) / 1_000_000
    return result, round(elapsed_ms, 3)


def cache_state():
    from layer2.rlim.indicxlit import _load_model as xlit
    from layer2.rlim.language import _load_fasttext
    from layer2.rlim.translation import _load_model as trans

    return {"fasttext": _load_fasttext.cache_info().currsize,
            "onnx": xlit.cache_info().currsize, "translation": trans.cache_info().currsize}


def cold_run(model_dir):
    from layer2.rlim import RLIMService

    service = RLIMService(model_dir)
    probes = []
    for text in COLD_PROBES:
        result, elapsed = measure(service, text)
        probes.append({"text": text, "status": result.status, "languages": result.detection.languages,
                       "latency_ms": elapsed, "peak_mib": peak_mib(), "resident_caches": cache_state()})
    return probes


def warm_run(model_dir, repeat):
    from layer2.rlim import RLIMService

    cases = [json.loads(line) for line in (DIRECTORY / "cases.jsonl").read_text(encoding="utf-8").splitlines()]
    service = RLIMService(model_dir)
    for text in COLD_PROBES:
        service.process(text)
    if cache_state() != {"fasttext": 2, "onnx": 1, "translation": 1}:
        raise RuntimeError(f"Warm-up did not load all model families: {cache_state()}")

    order = random.Random(11)
    samples = []
    for run in range(1, repeat + 1):
        shuffled = order.sample(cases, len(cases))
        for case in shuffled:
            result, elapsed = measure(service, case["text"])
            samples.append({"id": case["id"], "run": run, "latency_ms": elapsed,
                            "result": result.model_dump(mode="json")})
        print(f"Warm pass {run}/{repeat} complete", flush=True)

    peak = peak_mib()
    missing = DIRECTORY / "nonexistent-model-directory"
    if missing.exists():
        raise RuntimeError("Missing model control directory must be absent")
    result, elapsed = measure(RLIMService(missing), cases[6]["text"])
    return {"samples": samples, "peak_mib": peak, "resident_caches": cache_state(),
            "missing_model_control": {"latency_ms": elapsed, "result": result.model_dump(mode="json")}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--models", type=Path, required=True)
    parser.add_argument("--repeat", type=int, default=2)
    parser.add_argument("--cold-runs", type=int, default=3)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--cold-worker", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()

    os.environ["HF_HUB_OFFLINE"] = "1"
    os.environ.setdefault("OMP_NUM_THREADS", "4")
    os.environ.setdefault("MKL_NUM_THREADS", "4")
    if args.cold_worker:
        print("METRICS " + json.dumps(cold_run(args.models), ensure_ascii=False))
        return
    if args.out is None or args.repeat < 1 or args.cold_runs < 1:
        parser.error("Specify --out and positive numbers of runs")

    cold = []
    for run in range(1, args.cold_runs + 1):
        process = subprocess.run(
            [sys.executable, "-B", "-m", "layer2.rlim.evaluation.benchmark",
             "--models", str(args.models), "--cold-worker"],
            capture_output=True, text=True, encoding="utf-8", check=True,
        )
        line = next(line for line in process.stdout.splitlines() if line.startswith("METRICS "))
        cold.append(json.loads(line.removeprefix("METRICS ")))
        print(f"Cold process {run}/{args.cold_runs} complete", flush=True)

    cpu = next((line.split(": ", 1)[1] for line in Path("/proc/cpuinfo").read_text().splitlines()
                if line.startswith("model name") and ": " in line), "unknown")
    versions = {name: version(name) for name in (
        "fasttext-wheel", "numpy", "onnxruntime", "torch", "transformers", "IndicTransToolkit",
    )}
    metadata = {"platform": platform.release(), "python": platform.python_version(), "cpu": cpu,
                "logical_cpus": len(os.sched_getaffinity(0)), "versions": versions,
                "omp_threads": os.environ["OMP_NUM_THREADS"], "mkl_threads": os.environ["MKL_NUM_THREADS"]}
    results = {"environment": metadata, "cold_runs": cold, **warm_run(args.models, args.repeat)}
    args.out.write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Results saved to {args.out}")


if __name__ == "__main__":
    main()
