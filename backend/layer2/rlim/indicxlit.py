"""CPU inference for the wasi-master/indicxlit-onnx export of IndicXlit v1.0.

Use revision d9399ad9426d6e78ffd9a6b1792adb91e480776c and onnxruntime 1.23.2.
The two English-to-Indic graphs and vocabulary are loaded locally on first use.
"""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path
from threading import Lock


_LOAD_LOCK = Lock()


class TransliterationUnavailable(RuntimeError):
    """Optional transliteration runtime or model files could not be loaded."""


@lru_cache(maxsize=1)
def _load_model(directory: Path):
    try:
        import numpy as np
        import onnxruntime as ort

        options = ort.SessionOptions()
        options.intra_op_num_threads = 1
        encoder, decoder = (
            ort.InferenceSession(
                str(directory / f"indicxlit-{kind}.int8.onnx"),
                options,
                providers=["CPUExecutionProvider"],
            )
            for kind in ("encoder", "decoder")
        )
        rows = (directory / "indicxlit-vocab.txt").read_text(encoding="utf-8").splitlines()
        source = [row[2:] for row in rows if row.startswith("s\t")]
        target = [row[2:] for row in rows if row.startswith("t\t")]
        return np, encoder, decoder, {word: i for i, word in enumerate(source)}, target
    except Exception as exc:
        raise TransliterationUnavailable("IndicXlit runtime or files unavailable") from exc


class IndicXlitTransliterator:
    """Greedy word decoding using the export's single-step attention cache."""

    def __init__(self, model_dir: Path):
        self.model_dir = model_dir

    def transliterate(self, text: str, *, language: str) -> str:
        if language not in {"hi", "mr"} or not re.fullmatch("[a-zA-Z]{1,48}", text):
            raise ValueError("Expected a single Romanized Hindi or Marathi word")
        with _LOAD_LOCK:
            np, encoder, decoder, source, target = _load_model(self.model_dir)
        ids = [source[f"__{language}__"], *(source[c] for c in text.lower()), source["</s>"]]
        cross_k, cross_v = encoder.run(None, {"src": np.array([ids], dtype=np.int64)})
        # The exported decoder has six layers, four attention heads and head size 64.
        keys = values = np.empty((6, 1, 4, 0, 64), dtype=np.float32)
        eos = target.index("</s>")
        token = eos
        output = []
        for position in range(64):
            scores, keys, values = decoder.run(None, {
                "token": np.array([[token]], dtype=np.int64),
                "pos": np.array([position], dtype=np.int64),
                "self_k": keys,
                "self_v": values,
                "cross_k": cross_k,
                "cross_v": cross_v,
            })
            token = int(scores.argmax())
            if token == eos:
                return "".join(output)
            output.append(target[token])
        raise ValueError("IndicXlit word exceeded the decoding limit")
