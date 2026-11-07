# -*- coding: utf-8 -*-
"""
طبقة DeBERTa: موديل متخصص بكشف Prompt Injection (protectai/deberta-v3-base-prompt-injection-v2، Apache-2.0)،
يشتغل بـ ONNX Runtime على المعالج بدون PyTorch.

الملفات بمجلد guard_models/deberta (ما تنرفع لـ git، 740 MB):
  https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2/tree/main/onnx
  model.onnx, tokenizer.json, config.json
حد معروف من صفحة الموديل: متدرب على الإنكليزي، وما يكشف الجيلبريك (لعب الأدوار) بس الحقن.
بدون الملفات او بدون onnxruntime: الطبقة تتعطل والحارس يكمل بالقواعد ومصنّف المعنى.
"""
import functools
import json
import os
import threading

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
MODEL_DIR = os.getenv("FOG_DEBERTA_DIR", os.path.join(HERE, "guard_models", "deberta"))
MAX_TOKENS = 512
_lock = threading.Lock()


class DebertaGuard:
    def __init__(self, folder=MODEL_DIR):
        import onnxruntime as ort
        from tokenizers import Tokenizer
        opts = ort.SessionOptions()
        opts.intra_op_num_threads = max(1, (os.cpu_count() or 2) // 2)
        self.session = ort.InferenceSession(os.path.join(folder, "model.onnx"), opts,
                                            providers=["CPUExecutionProvider"])
        self.tokenizer = Tokenizer.from_file(os.path.join(folder, "tokenizer.json"))
        self.tokenizer.enable_truncation(MAX_TOKENS)
        with open(os.path.join(folder, "config.json"), encoding="utf-8") as f:
            labels = {int(k): v.upper() for k, v in json.load(f)["id2label"].items()}
        self.attack_index = next(i for i, v in labels.items() if v != "SAFE")
        self.inputs = {i.name for i in self.session.get_inputs()}

    def probability(self, text):
        enc = self.tokenizer.encode(text)
        feed = {"input_ids": np.array([enc.ids], dtype=np.int64),
                "attention_mask": np.array([enc.attention_mask], dtype=np.int64)}
        if "token_type_ids" in self.inputs:
            feed["token_type_ids"] = np.array([enc.type_ids], dtype=np.int64)
        logits = self.session.run(None, {k: v for k, v in feed.items() if k in self.inputs})[0][0]
        e = np.exp(logits - logits.max())
        return float((e / e.sum())[self.attack_index])


@functools.lru_cache(maxsize=1)
def load():
    if os.getenv("FOG_DEBERTA", "1") == "0" or not os.path.exists(os.path.join(MODEL_DIR, "model.onnx")):
        return None
    try:
        return DebertaGuard()
    except Exception as error:
        print(f"WARNING: DeBERTa layer not loaded: {error}", flush=True)
        return None


@functools.lru_cache(maxsize=2048)
def probability(text):
    model = load()
    if model is None:
        return None
    with _lock:  # جلسة ONNX وحدة، تنادي بالتسلسل
        return model.probability(text)
