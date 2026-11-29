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

from network_features import CATEGORICAL, ENGINEERED, NUMERIC, build_features, build_features_fast

HERE = os.path.dirname(os.path.abspath(__file__))
BASELINE_PATH = os.getenv("FOG_BASELINE_PATH", os.path.join(HERE, "network_baseline.pkl"))
MAX_FALSE_ALARM = 0.01  # نسبة ترافيك فترة التعلّم اللي نسمح تنحسب غريبة
MIN_SAMPLES = 200  # أقل من هيج ما يكفي نعرف شكل الشبكة
PREFILTER = 0.02  # نسبة الأغرب اللي تنشال من بيانات التعلّم قبل التدريب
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


NOVELTY_MARGIN = 1.0  # بمقياس log1p: قيمة اكبر من اعلى قيمة شفناها بـ ~2.7 مرة، او بروتوكول/خدمة ما شفناها ابداً


class Baseline:
    def __init__(self, model, categories, threshold, n_samples, low=None, high=None):
        self.model = model
        self.categories = categories
        self.threshold = threshold
        self.n_samples = n_samples
        # نطاق كل ميزة وقت التعلّم. IsolationForest ما يقسم على ميزة كانت ثابتة بالتدريب، فلو شبكتك كلها UDP
        # وفجأة اجا TCP ما يشوفه غريب. فحص "الجديد كلياً" يغطي هذا العمى
        self.low, self.high = low, high

    def novel(self, M):
        if self.low is None:
            return np.zeros(len(M), dtype=bool)
        return ((M < self.low - NOVELTY_MARGIN) | (M > self.high + NOVELTY_MARGIN)).any(axis=1)

    @classmethod
    def fit(cls, df, max_false_alarm=MAX_FALSE_ALARM, prefilter=PREFILTER):
        X = build_features(df.reset_index(drop=True))
        if len(X) < MIN_SAMPLES:
            raise ValueError(f"need at least {MIN_SAMPLES} connections to learn the baseline, got {len(X)}")
        # القيم الشائعة فقط (اكثر من 0.5%)، والنادرة تروح لـ "other"
        categories = {c: [v for v, n in X[c].value_counts().items() if n / len(X) >= 0.005] for c in CATEGORICAL}
        M = _matrix(X, categories)
        M_all = M
        if prefilter:
            # فلتر سلامة: حتى بعد ما نشيل اللي يشك بيه الموديل والمراقب، الأغرب 2% من فترة التعلّم ممكن يكونن
            # هجوم ما يعرفه احد. نشيلهن قبل ما يتعلّم "الطبيعي"، حتى ما يدخلن بخط الأساس
            pre = IsolationForest(n_estimators=100, max_samples=min(len(M), 4096), random_state=7).fit(M)
            s = -pre.score_samples(M)
            M = M[s < np.quantile(s, 1 - prefilter)]
        model = IsolationForest(n_estimators=200, max_samples=min(len(M), 4096), random_state=42).fit(M)
        # الحد على كل بيانات التعلّم (مو المفلترة): لو انحسب بعد ما نشيل الأغرب 2% ينزل، والإنذار الكاذب يصير ~3%
        # بدل 1% (قسناها على IoT-23). الموديل يتعلّم من المفلترة، والحد يحافظ على نسبة الإنذار المطلوبة
        scores = -model.score_samples(M_all)  # أعلى = أغرب
        threshold = float(np.quantile(scores, 1 - max_false_alarm))
        low, high = np.quantile(M, 0.001, axis=0), np.quantile(M, 0.999, axis=0)
        return cls(model, categories, threshold, len(X), low, high)

    def anomaly_scores(self, df):
        """درجة الغرابة؛ الاتصال الجديد كلياً (برة كل اللي انشاف) ياخذ درجة فوق الحد."""
        df = df.reset_index(drop=True)
        X = build_features_fast(df.to_dict("records")) if len(df) <= 64 else build_features(df)
        M = _matrix(X, self.categories)
        scores = -self.model.score_samples(M)
        return np.where(self.novel(M), np.maximum(scores, self.threshold + 0.1), scores)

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


def fuse(ml_attack, anomalous, behavior, intel, signature=None):
    """يجمع الأدلة بمستوى خطورة واحد.
    high   = دليل مؤكد (سلوك scan/flood/C&C، عنوان بقائمة خبيثة، توقيع Suricata حديث) او الموديل والـ baseline متفقين
    medium = الموديل لوحده بدون baseline، او ترافيك غريب عن الشبكة ما يعرفه الموديل
    low    = الموديل يشك لكن الاتصال يشبه ترافيك الشبكة المعتاد (غالباً إنذار كاذب): يتسجل بدون تنبيه
    """
    if behavior or intel or signature:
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
