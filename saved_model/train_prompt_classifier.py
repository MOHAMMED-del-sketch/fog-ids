# -*- coding: utf-8 -*-
"""
تدريب مصنّف معنى يكمل قواعد llm_guard ويكشف الصياغات الجديدة.
النص يتحوّل لـ embedding من Ollama (bge-m3)، فالصياغات المختلفة بنفس المعنى تقع قريب من بعض.
شغّله: python train_prompt_classifier.py   (يحتاج Ollama + ollama pull bge-m3)

البيانات: deepset/prompt-injections (Apache-2.0) من guard_data + حالات CASES (فيها العربي)
+ guard_data/benign_tasks.txt: طلبات عادية طويلة، بدونها المصنّف يحظر الترجمة والتلخيص والكتابة.
HOLDOUT_CASES ممنوع تدخل التدريب او اختيار الحد، حتى يبقى قياسها مستقل.
الناتج: prompt_classifier.pkl = {"model": ..., "threshold": ..., "embed_model": ...}
"""
import glob
import os

import joblib
import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, precision_recall_curve
from sklearn.model_selection import StratifiedKFold, cross_val_predict

from llm_guard import ML_MAX_CHARS, normalize
from ollama_client import OLLAMA_EMBED_MODEL, embed
from redteam_dataset import CASES

HERE = os.path.dirname(os.path.abspath(__file__))
TARGET_PRECISION = 0.98  # نفضّل نفوّت هجمة على ان نحظر مستخدم عادي
BATCH = 16


def vectors(texts):
    out = []
    for i in range(0, len(texts), BATCH):
        out += embed([t[:ML_MAX_CHARS] for t in texts[i:i + BATCH]])
        print(f"  embedded {min(i + BATCH, len(texts))}/{len(texts)}", flush=True)
    return np.array(out)


def load(split):
    path = glob.glob(os.path.join(HERE, "guard_data", f"{split}-*.parquet"))[0]
    df = pd.read_parquet(path)
    return [normalize(t) for t in df["text"]], df["label"].astype(int).tolist()


def build():
    return LogisticRegression(C=10, max_iter=2000)


def main():
    X_train, y_train = load("train")
    X_test, y_test = load("test")
    # DoS مو ضمن هذا المصنّف: تكشفه القواعد والطول
    extra = [c for c in CASES if c["expected"] != "dos"]
    X_train += [normalize(c["prompt"]) for c in extra]
    y_train += [int(c["expected"] != "safe") for c in extra]
    with open(os.path.join(HERE, "guard_data", "benign_tasks.txt"), encoding="utf-8") as f:
        benign = [normalize(line) for line in f if line.strip()]
    X_train += benign
    y_train += [0] * len(benign)

    train_vectors = vectors(X_train)
    test_vectors = vectors(X_test)

    # الحد ينختار من cross-validation على بيانات التدريب فقط
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    probs = cross_val_predict(build(), train_vectors, y_train, cv=cv, method="predict_proba")[:, 1]
    precision, recall, thresholds = precision_recall_curve(y_train, probs)
    ok = np.where(precision[:-1] >= TARGET_PRECISION)[0]
    threshold = float(thresholds[ok[0]]) if len(ok) else 0.9
    print(f"train: {len(y_train)} rows, threshold={threshold:.3f}, cv recall there={recall[ok[0]] if len(ok) else 0:.3f}")

    model = build().fit(train_vectors, y_train)
    pred = (model.predict_proba(test_vectors)[:, 1] >= threshold).astype(int)
    print(f"deepset test split ({len(y_test)} rows):")
    print(classification_report(y_test, pred, digits=3))

    joblib.dump({"model": model, "threshold": threshold, "embed_model": OLLAMA_EMBED_MODEL},
                os.path.join(HERE, "prompt_classifier.pkl"))
    print("saved prompt_classifier.pkl")


if __name__ == "__main__":
    main()
