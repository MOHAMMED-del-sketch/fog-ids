# -*- coding: utf-8 -*-
"""
تدريب طبقة الـ ML بالـ WAF (waf.py). شغّله: python train_waf_model.py

البيانات (شوف DATA.md):
  waf_data/fwaf/goodqueries.txt  ~1.3M مسار/query سليم من سجلات سيرفرات حقيقية
  waf_data/fwaf/badqueries.txt   ~48K هجوم (SQLi، XSS، traversal، command injection...)
  github.com/faizann24/Fwaf-Machine-Learning-driven-Web-Application-Firewall
  التصنيفات بيها ضوضاء (هجمات بملف السليم وبالعكس)، لهذا القواعد هي الطبقة الأولى والموديل يكمّل.
  + طلبات FOG الحقيقية (fog_benign): بدونها الموديل ما شاف شكل مسارات هذا الـ API.
الموديل للـ URL بس: قيم جسم JSON القصيرة برة توزيعه (جربناها)، فالجسم تحميه قواعد waf.py.

الناتج: waf_model.pkl = {"weights": {ngram: وزن}, "bias", "ngram_sizes", "review_threshold", "block_threshold"}
"""
import os
import random
import time

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split

import mlops
from waf import Scorer, match_rules, ngrams, normalize

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "waf_data", "fwaf")
GOOD_SAMPLE = 300_000  # 1.3M ما يضيف دقة تُذكر، بس يطوّل التدريب
MAX_FEATURES = 50_000
BLOCK_FALSE_ALARM = 0.0005  # حظر: 1 من كل 2000 طلب سليم كحد أقصى
REVIEW_FALSE_ALARM = 0.005  # مراجعة (بدون حظر): 1 من كل 200


def read_lines(name):
    with open(os.path.join(DATA, name), encoding="utf-8", errors="replace") as f:
        return [line.rstrip("\n") for line in f if line.strip()]


def fog_benign(n=20_000, seed=0):
    """URLs تشبه استخدام FOG الحقيقي: مسارات الـ API و query بقيمها (أسماء، حالات، تواريخ، بحث المحللين)."""
    rng = random.Random(seed)
    paths = ["/alerts", "/incidents", "/audit", "/labels", "/users", "/whoami", "/baseline/status", "/metrics",
             "/threat-intel/status", "/redteam/cases", "/security/events", "/audit/verify", "/soc", "/ui",
             "/static/soc.js", "/static/app.css", "/docs", "/openapi.json", "/reports"]
    params = {"limit": lambda: str(rng.choice([10, 20, 50, 100, 500])),
              "source": lambda: rng.choice(["network", "phishing", "llm", "waf"]),
              "min_severity": lambda: rng.choice(["low", "medium", "high"]),
              "status": lambda: rng.choice(["open", "closed", "investigating"]),
              "incident_id": lambda: str(rng.randint(1, 99999)),
              "since": lambda: f"2026-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}T{rng.randint(0, 23):02d}:00:00Z"}
    words = ["false positive", "checked with the owner", "backup job", "scanner from IT", "closed after review",
             "printer", "camera on floor 2", "known device", "vpn", "patched", "ticket 4412", "user travelling",
             "تم التحقق", "انذار كاذب", "جهاز معروف", "alice", "bob.smith", "analyst-02", "o'brien", "admin@corp.local"]
    out = []
    for _ in range(n):
        kind = rng.random()
        if kind < 0.75:
            path = rng.choice(paths)
            keys = rng.sample(list(params), rng.randint(1, 3))
            out.append(path + "?" + "&".join(f"{k}={params[k]()}" for k in keys))
        elif kind < 0.9:
            out.append(f"/alerts?q={rng.choice(words)}&limit={params['limit']()}")
        else:
            out.append(f"/users/{rng.choice(words[14:19])}/rotate" if rng.random() < 0.5
                       else f"/incidents/{rng.randint(1, 9999)}/status")
    return out


def main():
    t0 = time.time()
    rng = random.Random(42)
    good = read_lines("goodqueries.txt")
    good = rng.sample(good, min(GOOD_SAMPLE, len(good)))
    bad = read_lines("badqueries.txt")
    good = [normalize(x) for x in good]
    bad = [normalize(x) for x in bad]
    overlap = set(good) & set(bad)  # نفس النص بالملفين = تصنيف غلط بأحدهم: نشيله من الاثنين
    # بملف السليم هجمات حقيقية (union select، |id|، win.ini). كل اللي تطابق قاعدة شفناها بعيننا هجوم
    mislabeled = {x for x in good if match_rules(x)}
    good = list({x for x in good if x not in overlap and x not in mislabeled})
    bad = list({x for x in bad if x not in overlap})
    fog = [normalize(x) for x in fog_benign()]
    print(f"good {len(good)} · bad {len(bad)} · fog benign {len(fog)} · dropped {len(overlap)} conflicting "
          f"+ {len(mislabeled)} attacks labeled good")

    texts = good + fog + bad
    y = np.array([0] * (len(good) + len(fog)) + [1] * len(bad))
    is_fog = np.array([False] * len(good) + [True] * len(fog) + [False] * len(bad))
    idx = np.arange(len(texts))
    train, rest = train_test_split(idx, test_size=0.2, stratify=y, random_state=42)
    val, test = train_test_split(rest, test_size=0.5, stratify=y[rest], random_state=42)

    sizes = (1, 2, 3)
    vec = TfidfVectorizer(analyzer=lambda s: ngrams(s, sizes), binary=True, use_idf=False, norm="l2",
                          max_features=MAX_FEATURES, min_df=3, dtype=np.float32)
    X_train = vec.fit_transform([texts[i] for i in train])
    model = LogisticRegression(C=10, class_weight="balanced", max_iter=2000, solver="liblinear")
    model.fit(X_train, y[train])
    weights = {g: float(model.coef_[0][j]) for g, j in vec.vocabulary_.items()}
    bundle = {"weights": weights, "bias": float(model.intercept_[0]), "ngram_sizes": list(sizes)}

    def scores(ids):
        return model.predict_proba(vec.transform([texts[i] for i in ids]))[:, 1]

    val_scores = scores(val)
    val_good = val_scores[y[val] == 0]
    bundle["block_threshold"] = max(0.9, float(np.quantile(val_good, 1 - BLOCK_FALSE_ALARM)))
    bundle["review_threshold"] = max(0.5, float(np.quantile(val_good, 1 - REVIEW_FALSE_ALARM)))
    scorer = Scorer(bundle)

    # التشغيل يحسب بقاموس بدل sklearn: لازم نفس الرقم بالضبط
    check = test[:2000]
    gap = np.abs(np.array([scorer.score(texts[i]) for i in check]) - scores(check)).max()
    assert gap < 1e-4, f"runtime scorer differs from sklearn by {gap}"

    test_scores = scores(test)
    rules = np.array([match_rules(texts[i]) is not None for i in test])
    ml_block = test_scores >= bundle["block_threshold"]
    t_bad, t_good, t_fog = y[test] == 1, (y[test] == 0) & ~is_fog[test], is_fog[test]
    report = {
        "rules_recall": rules[t_bad].mean(), "rules_false_alarms": rules[t_good].mean(),
        "ml_recall": ml_block[t_bad].mean(), "ml_false_alarms": ml_block[t_good].mean(),
        "combined_recall": (rules | ml_block)[t_bad].mean(), "combined_false_alarms": (rules | ml_block)[t_good].mean(),
        "fog_requests_blocked": (rules | ml_block)[t_fog].mean(),
        "review_rate_benign": ((test_scores >= bundle["review_threshold"]) & ~ml_block)[~t_bad].mean(),
    }
    report = {k: round(float(v), 5) for k, v in report.items()}
    sample = [texts[i] for i in test[:5000]]
    t1 = time.perf_counter()
    for s in sample:
        scorer.score(s)
    report["ml_microseconds_per_request"] = round((time.perf_counter() - t1) / len(sample) * 1e6, 1)
    report.update(block_threshold=round(bundle["block_threshold"], 4),
                  review_threshold=round(bundle["review_threshold"], 4))
    for k, v in report.items():
        print(f"  {k:30s} {v}")

    path = os.path.join(HERE, "waf_model.pkl")
    joblib.dump(bundle, path, compress=3)
    version = mlops.record("waf", path, report, ["Fwaf goodqueries/badqueries", "fog_benign"],
                           notes=f"char 1-3 grams, {len(weights)} features, LR C=10")
    print(f"saved {path} (registry v{version}) in {time.time() - t0:.0f}s")


if __name__ == "__main__":
    main()
