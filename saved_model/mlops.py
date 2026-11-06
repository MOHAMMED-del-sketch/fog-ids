# -*- coding: utf-8 -*-
"""
MLOps بدون أدوات خارجية:

1) سجل الموديلات (models/registry.json): كل تدريب ينحفظ كنسخة: hash الملف، الوقت، المقاييس، مصادر البيانات،
   وتوزيع نتائج الموديل على بيانات التحقق (reference). النسخة القديمة تنحفظ بـ models/archive حتى نرجعلها:
     python manage.py models                    يعرض النسخ
     python manage.py rollback network 2        يرجّع النسخة 2

2) المراقبة (GET /metrics بصيغة Prometheus): عدد الطلبات والإنذارات حسب الخطورة، نسبة حظر الـ Guard، الزمن،
   و fog_drift_psi: مقارنة توزيع احتمال الهجوم بآخر 5000 اتصال مع توزيع وقت التدريب (PSI).
   PSI < 0.1 مستقر · 0.1-0.25 تغيّر متوسط · > 0.25 الترافيك تغيّر كثير والموديل يحتاج مراجعة/إعادة تدريب.
"""
import datetime
import hashlib
import json
import os
import shutil
import threading
import time
from collections import Counter, deque

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
REGISTRY_DIR = os.getenv("FOG_MODELS_DIR", os.path.join(HERE, "models"))
REGISTRY = os.path.join(REGISTRY_DIR, "registry.json")
BINS = np.linspace(0, 1, 11)
DRIFT_WINDOW = 5000
PSI_ALERT = 0.25


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def histogram(scores):
    counts, _ = np.histogram(np.clip(np.asarray(scores, dtype=float), 0, 1), bins=BINS)
    return (counts / max(1, counts.sum())).round(6).tolist()


def psi(reference, current, eps=1e-4):
    ref, cur = np.asarray(reference) + eps, np.asarray(current) + eps
    return float(np.sum((cur - ref) * np.log(cur / ref)))


def load_registry():
    if not os.path.exists(REGISTRY):
        return {}
    with open(REGISTRY, encoding="utf-8") as f:
        return json.load(f)


def _save(registry):
    os.makedirs(REGISTRY_DIR, exist_ok=True)
    tmp = REGISTRY + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(registry, f, ensure_ascii=False, indent=1)
    os.replace(tmp, REGISTRY)


def record(name, path, metrics, data_sources, reference_scores=None, notes=""):
    """يسجل نسخة جديدة وينسخ الملف للأرشيف."""
    registry = load_registry()
    versions = registry.setdefault(name, [])
    version = (versions[-1]["version"] + 1) if versions else 1
    archive = os.path.join(REGISTRY_DIR, "archive", f"{name}-v{version}{os.path.splitext(path)[1]}")
    os.makedirs(os.path.dirname(archive), exist_ok=True)
    shutil.copy2(path, archive)
    versions.append({
        "version": version, "file": os.path.relpath(path, HERE), "archive": os.path.relpath(archive, HERE),
        "sha256": _sha256(path), "trained_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "metrics": metrics, "data_sources": data_sources, "notes": notes,
        "reference_histogram": histogram(reference_scores) if reference_scores is not None else None,
        "active": True,
    })
    for v in versions[:-1]:
        v["active"] = False
    _save(registry)
    return version


def active(name):
    for v in reversed(load_registry().get(name, [])):
        if v.get("active"):
            return v
    return None


def rollback(name, version):
    registry = load_registry()
    target = next((v for v in registry.get(name, []) if v["version"] == int(version)), None)
    if target is None:
        raise ValueError(f"no version {version} of {name}")
    src = os.path.join(HERE, target["archive"])
    if _sha256(src) != target["sha256"]:
        raise ValueError("archived file hash does not match the registry - refusing to restore a tampered model")
    shutil.copy2(src, os.path.join(HERE, target["file"]))
    for v in registry[name]:
        v["active"] = v["version"] == target["version"]
    _save(registry)
    return target


def verify_active(name):
    """الملف المستخدم هو نفسه المسجل؟ (يكشف تبديل الموديل على القرص)."""
    v = active(name)
    if v is None:
        return None
    path = os.path.join(HERE, v["file"])
    return os.path.exists(path) and _sha256(path) == v["sha256"]


# ========== المراقبة ==========
class Metrics:
    def __init__(self):
        self.lock = threading.Lock()
        self.counters = Counter()
        self.latency = Counter()  # endpoint -> مجموع الزمن
        self.scores = deque(maxlen=DRIFT_WINDOW)
        self.started = time.time()

    def inc(self, name, labels=None, value=1):
        key = name + ("{" + ",".join(f'{k}="{v}"' for k, v in sorted(labels.items())) + "}" if labels else "")
        with self.lock:
            self.counters[key] += value

    def observe_score(self, score):
        with self.lock:
            self.scores.append(float(score))

    def drift(self, reference):
        with self.lock:
            scores = list(self.scores)
        if reference is None or len(scores) < 200:
            return None  # عينات قليلة: PSI ما يعني شي
        return psi(reference, histogram(scores))

    def render(self, reference=None):
        lines = ["# TYPE fog_uptime_seconds gauge", f"fog_uptime_seconds {time.time() - self.started:.0f}"]
        with self.lock:
            items = sorted(self.counters.items())
        names = set()
        for key, value in items:
            name = key.split("{")[0]
            if name not in names:
                names.add(name)
                lines.append(f"# TYPE {name} counter")
            lines.append(f"{key} {value:g}")
        d = self.drift(reference)
        lines += ["# TYPE fog_drift_psi gauge", f"fog_drift_psi {d:.4f}" if d is not None else "fog_drift_psi NaN",
                  "# TYPE fog_drift_window gauge", f"fog_drift_window {len(self.scores)}"]
        return "\n".join(lines) + "\n"


METRICS = Metrics()
