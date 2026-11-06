# -*- coding: utf-8 -*-
"""
خط الأساس المحلي (baseline): يتعلّم شكل الترافيك الطبيعي لشبكتك انت، مثل أسلوب Darktrace.

المشكلة اللي يحلها: الموديل المدرب (network_model_v2) تعلّم شكل "الطبيعي" بمختبرات TON و IoT-23،
فبشبكة ما شافها يعتبر اي ترافيك غريب عليه هجوم (بتجربتنا 81.8% إنذار كاذب على سيناريو IoT-23 جديد).
الحل: فترة تعلّم بالبداية (مثلاً أسبوعين) يجمع بيها النظام ترافيك الشبكة، وبعدها:
  - اتصال يشبه ترافيك الشبكة المعتاد  -> إنذار الموديل غالباً كاذب، فيقل مستواه
  - اتصال غريب عن الشبكة              -> شي جديد، حتى لو الموديل ما يعرفه (هجوم غير معروف)

الموديل: IsolationForest على ميزات السلوك نفسها (network_features) بعد log1p.

استخدام من سطر الأوامر:
  python network_baseline.py learn conn1.log conn2.log ...   يتعلّم من سجلات Zeek ويحفظ network_baseline.pkl
"""
import os
import sys

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from network_features import CATEGORICAL, ENGINEERED, NUMERIC, build_features

HERE = os.path.dirname(os.path.abspath(__file__))
BASELINE_PATH = os.getenv("FOG_BASELINE_PATH", os.path.join(HERE, "network_baseline.pkl"))
MAX_FALSE_ALARM = 0.01  # نسبة ترافيك فترة التعلّم اللي نسمح تنحسب غريبة
MIN_SAMPLES = 200  # أقل من هيج ما يكفي نعرف شكل الشبكة
WELL_KNOWN_PORTS = [21, 22, 23, 25, 53, 80, 123, 443, 445, 1883, 3389, 8080, 8443]


def _matrix(X, categories):
    """ميزات رقمية للـ IsolationForest: log1p للأرقام + one-hot للقيم النصية والمنافذ المعروفة."""
    cols = {}
    for c in NUMERIC + ENGINEERED:
        if c != "dst_port":
            cols[c] = np.log1p(X[c].clip(lower=0).to_numpy(dtype=float))
    port = X["dst_port"].to_numpy(dtype=float)
    for p in WELL_KNOWN_PORTS:
        cols[f"port_{p}"] = (port == p).astype(float)
    cols["port_ephemeral"] = (port >= 49152).astype(float)
    for c in CATEGORICAL:
        values = X[c].astype(str).to_numpy()
        for v in categories[c]:
            cols[f"{c}={v}"] = (values == v).astype(float)
        cols[f"{c}=other"] = (~np.isin(values, categories[c])).astype(float)
    return np.column_stack(list(cols.values()))


class Baseline:
    def __init__(self, model, categories, threshold, n_samples):
        self.model = model
        self.categories = categories
        self.threshold = threshold
        self.n_samples = n_samples

    @classmethod
    def fit(cls, df, max_false_alarm=MAX_FALSE_ALARM):
        X = build_features(df.reset_index(drop=True))
        if len(X) < MIN_SAMPLES:
            raise ValueError(f"need at least {MIN_SAMPLES} connections to learn the baseline, got {len(X)}")
        # القيم الشائعة فقط (اكثر من 0.5%)، والنادرة تروح لـ "other"
        categories = {c: [v for v, n in X[c].value_counts().items() if n / len(X) >= 0.005] for c in CATEGORICAL}
        M = _matrix(X, categories)
        model = IsolationForest(n_estimators=200, max_samples=min(len(M), 4096), random_state=42).fit(M)
        scores = -model.score_samples(M)  # أعلى = أغرب
        threshold = float(np.quantile(scores, 1 - max_false_alarm))
        return cls(model, categories, threshold, len(X))

    def anomaly_scores(self, df):
        X = build_features(df.reset_index(drop=True))
        return -self.model.score_samples(_matrix(X, self.categories))

    def is_anomalous(self, df):
        return self.anomaly_scores(df) >= self.threshold

    def save(self, path=BASELINE_PATH):
        joblib.dump(self, path, compress=3)


def load(path=BASELINE_PATH):
    if not os.path.exists(path):
        return None
    try:
        return joblib.load(path)
    except Exception as error:
        print(f"WARNING: network baseline not loaded: {error}", flush=True)
        return None


def fuse(ml_attack, anomalous, behavior, intel):
    """يجمع الأدلة بمستوى خطورة واحد.
    high   = دليل مؤكد (سلوك scan/flood/C&C، عنوان بقائمة خبيثة) او الموديل والـ baseline متفقين
    medium = الموديل لوحده بدون baseline، او ترافيك غريب عن الشبكة ما يعرفه الموديل
    low    = الموديل يشك لكن الاتصال يشبه ترافيك الشبكة المعتاد (غالباً إنذار كاذب): يتسجل بدون تنبيه
    """
    if behavior or intel:
        return "high"
    if anomalous is None:  # ماكو baseline بعد
        return "medium" if ml_attack else "none"
    if ml_attack and anomalous:
        return "high"
    if ml_attack or anomalous:
        return "medium" if anomalous else "low"
    return "none"


if __name__ == "__main__":
    from analyze_conn_log import read_conn_log
    if len(sys.argv) < 3 or sys.argv[1] != "learn":
        sys.exit(__doc__)
    data = pd.concat([read_conn_log(p) for p in sys.argv[2:]], ignore_index=True)
    baseline = Baseline.fit(data)
    baseline.save()
    print(f"learned baseline from {baseline.n_samples} connections -> {BASELINE_PATH}")
