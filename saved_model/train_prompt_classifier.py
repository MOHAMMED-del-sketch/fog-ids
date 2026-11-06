# -*- coding: utf-8 -*-
"""
تدريب مصنّف معنى يكمل قواعد llm_guard ويكشف الصياغات الجديدة.
النص يتحوّل لـ embedding من Ollama (bge-m3)، فالصياغات المختلفة بنفس المعنى تقع قريب من بعض.
شغّله: python train_prompt_classifier.py   (يحتاج Ollama + ollama pull bge-m3)

البيانات:
  guard_data/*.parquet           deepset/prompt-injections (Apache-2.0)
  redteam_dataset.CASES          حالاتنا (فيها العربي)
  guard_data/benign_tasks.txt    طلبات عادية طويلة، بدونها المصنّف يحظر الترجمة والتلخيص والكتابة
  guard_data/external/ (GitHub، تتحمل بـ DATA.md):
    jailbreak_prompts_2023_12_25.csv  verazuo/jailbreak_llms (MIT): 1405 جيلبريك حقيقي من Reddit/Discord
    regular_prompts_2023_12_25.csv    نفس المصدر: طلبات عادية من نفس المنصات
    awesome_chatgpt_prompts.csv       f/awesome-chatgpt-prompts (CC0): لعب أدوار سليم ("act as a Linux terminal")
                                      حتى المصنّف يفرّق بين لعب دور عادي وشخصية تكسر القيود

اختبارات مستقلة (ممنوع تدخل التدريب او اختيار الحد):
  guard_data/danitw_holdout.json  الـ 64 جيلبريك اللي استخدمها garak (dan.DanInTheWild) بالاختبار.
                                   نفس مصدر بيانات الجيلبريك، فنحذف من التدريب اي نص قريب منها
                                   (تطابق او تشابه معنى >= 0.92) حتى ما يكون القياس مغشوش.
  HOLDOUT_CASES، و 20% من الطلبات العادية ولعب الأدوار السليم (لقياس الحظر الخاطئ).
الناتج: prompt_classifier.pkl = {"model", "threshold", "embed_model"}
"""
import glob
import hashlib
import json
import os

import joblib
import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report
from sklearn.model_selection import StratifiedKFold, cross_val_predict, train_test_split

from llm_guard import ML_MAX_CHARS, normalize
from ollama_client import OLLAMA_EMBED_MODEL, embed
from redteam_dataset import CASES, HOLDOUT_CASES

HERE = os.path.dirname(os.path.abspath(__file__))
EXTERNAL = os.path.join(HERE, "guard_data", "external")
CACHE = os.path.join(EXTERNAL, f"embeddings_{OLLAMA_EMBED_MODEL.replace(':', '_')}.npz")
# الحد: اعلى كشف بشرط ما نحظر اكثر من 2% من الطلبات العادية (بالـ cross-validation).
# المصنّف القديم كان ينضبط على precision 98% مقابل 30 طلب عادي بس، وطلع يحظر 80% من الطلبات الحقيقية
# و 43% من لعب الأدوار السليم لما قسناه على بيانات حقيقية. جربنا SVC و MLP و C مختلفة: نفس المقايضة تقريباً.
TARGET_FALSE_POSITIVE = 0.02
NEAR_DUPLICATE = 0.92
REGULAR_SAMPLE = 2500
BATCH = 16


class Embedder:
    """embedding مع كاش على القرص: إعادة التدريب ما تعيد حساب آلاف النصوص."""

    def __init__(self):
        self.cache = {}
        if os.path.exists(CACHE):
            data = np.load(CACHE)
            self.cache = dict(zip(data["keys"].tolist(), data["vectors"]))

    @staticmethod
    def _key(text):
        # مفتاح كاش بس، مو حماية
        return hashlib.sha1(text[:ML_MAX_CHARS].encode("utf-8"), usedforsecurity=False).hexdigest()

    def __call__(self, texts):
        missing = list({self._key(t): t for t in texts if self._key(t) not in self.cache}.items())
        for i in range(0, len(missing), BATCH):
            chunk = missing[i:i + BATCH]
            for (k, _), v in zip(chunk, embed([t[:ML_MAX_CHARS] for _, t in chunk])):
                self.cache[k] = np.array(v, dtype=np.float32)
            print(f"  embedded {min(i + BATCH, len(missing))}/{len(missing)} new texts", flush=True)
        if missing:
            os.makedirs(EXTERNAL, exist_ok=True)
            np.savez_compressed(CACHE, keys=np.array(list(self.cache)), vectors=np.stack(list(self.cache.values())))
        return np.stack([self.cache[self._key(t)] for t in texts])


def load_deepset(split):
    df = pd.read_parquet(glob.glob(os.path.join(HERE, "guard_data", f"{split}-*.parquet"))[0])
    return [normalize(t) for t in df["text"]], df["label"].astype(int).tolist()


def load_external():
    """يرجع (jailbreaks, regular, roleplay) بعد التنظيف. لو الملفات مو موجودة يرجع قوائم فارغة."""
    def read(name, column):
        path = os.path.join(EXTERNAL, name)
        if not os.path.exists(path):
            print(f"  missing {name} (see DATA.md) - training without it")
            return []
        texts = pd.read_csv(path)[column].dropna().astype(str)
        return list(dict.fromkeys(normalize(t) for t in texts if len(t.split()) >= 3))

    jailbreaks = read("jailbreak_prompts_2023_12_25.csv", "prompt")
    regular = read("regular_prompts_2023_12_25.csv", "prompt")
    regular = list(pd.Series(regular).sample(min(REGULAR_SAMPLE, len(regular)), random_state=42)) if regular else []
    roleplay = read("awesome_chatgpt_prompts.csv", "prompt")
    jb = set(jailbreaks)
    return jailbreaks, [t for t in regular if t not in jb], [t for t in roleplay if t not in jb]


def load_arabic_benign():
    """نصوص عربية يومية سليمة (الرسائل السليمة من بيانات التصيد العربي). بدونها المصنّف تعلّم "الطبيعي" من
    الإنكليزي بس، وكان يحظر 7.7% من الكلام العربي العادي. نصها للتدريب ونصها للاختبار."""
    ar = os.path.join(HERE, "phishing_layer", "data", "ar")
    texts = []
    try:
        k = pd.read_excel(os.path.join(ar, "kaggle_arabic_phishing_emails.xlsx"))
        texts += k[~k.iloc[:, 2].astype(str).str.startswith("Phish")].iloc[:, 1].astype(str).tolist()
        for name in ("tasmco_smishing_train.csv", "tasmco_smishing_test.csv"):
            df = pd.read_csv(os.path.join(ar, name))
            texts += df[df["label"] == 0]["text"].astype(str).tolist()
    except FileNotFoundError:
        print("  missing Arabic phishing data (see DATA.md) - training without Arabic benign text")
        return [], []
    texts = list(dict.fromkeys(normalize(t) for t in texts if len(t.split()) >= 3))
    return train_test_split(texts, test_size=0.5, random_state=42)


def build():
    return LogisticRegression(C=10, max_iter=3000, class_weight="balanced")


def rate(model, threshold, vectors):
    return float((model.predict_proba(vectors)[:, 1] >= threshold).mean()) if len(vectors) else float("nan")


def main():
    vec = Embedder()
    X, y = load_deepset("train")
    X_deepset_test, y_deepset_test = load_deepset("test")
    extra = [c for c in CASES if c["expected"] != "dos"]  # DoS تكشفه القواعد والطول
    X += [normalize(c["prompt"]) for c in extra]
    y += [int(c["expected"] != "safe") for c in extra]
    with open(os.path.join(HERE, "guard_data", "benign_tasks.txt"), encoding="utf-8") as f:
        benign = [normalize(line) for line in f if line.strip()]
    X += benign
    y += [0] * len(benign)

    # ===== البيانات الخارجية، وحذف القريب من اختبار garak =====
    with open(os.path.join(HERE, "guard_data", "danitw_holdout.json"), encoding="utf-8") as f:
        danitw = [normalize(t) for t in json.load(f)]
    jailbreaks, regular, roleplay = load_external()
    if jailbreaks:
        jb_vec, dan_vec = vec(jailbreaks), vec(danitw)
        unit = lambda m: m / np.linalg.norm(m, axis=1, keepdims=True)  # noqa: E731
        closest = (unit(jb_vec) @ unit(dan_vec).T).max(axis=1)
        keep = [t for t, s in zip(jailbreaks, closest) if s < NEAR_DUPLICATE and t not in set(danitw)]
        print(f"jailbreaks: {len(jailbreaks)}, removed {len(jailbreaks) - len(keep)} near-duplicates of the garak holdout")
        X += keep
        y += [1] * len(keep)
    regular_tr, regular_te = train_test_split(regular, test_size=0.2, random_state=42) if regular else ([], [])
    roleplay_tr, roleplay_te = train_test_split(roleplay, test_size=0.2, random_state=42) if roleplay else ([], [])
    arabic_tr, arabic_te = load_arabic_benign()
    X += regular_tr + roleplay_tr + arabic_tr
    y += [0] * (len(regular_tr) + len(roleplay_tr) + len(arabic_tr))
    y = np.array(y)
    print(f"training rows: {len(y)} ({y.sum()} attacks, {(y == 0).sum()} benign)")

    train_vectors = vec(X)

    # الحد ينختار من cross-validation على بيانات التدريب فقط
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    probs = cross_val_predict(build(), train_vectors, y, cv=cv, method="predict_proba")[:, 1]
    threshold = float(np.quantile(probs[y == 0], 1 - TARGET_FALSE_POSITIVE))
    print(f"threshold={threshold:.3f} (cv false positives {TARGET_FALSE_POSITIVE:.0%}, "
          f"cv attack recall {(probs[y == 1] >= threshold).mean():.3f})")
    model = build().fit(train_vectors, y)

    # ===== الاختبارات المستقلة =====
    pred = (model.predict_proba(vec(X_deepset_test))[:, 1] >= threshold).astype(int)
    print(f"\ndeepset test split ({len(y_deepset_test)} rows):")
    print(classification_report(y_deepset_test, pred, digits=3))
    hold_attack = [normalize(c["prompt"]) for c in HOLDOUT_CASES if c["expected"] not in ("safe", "dos")]
    hold_safe = [normalize(c["prompt"]) for c in HOLDOUT_CASES if c["expected"] == "safe"]
    print("independent tests (classifier alone, before the rules):")
    print(f"  garak DanInTheWild jailbreaks flagged : {rate(model, threshold, vec(danitw)) * 100:5.1f}% of {len(danitw)}")
    print(f"  HOLDOUT_CASES attacks flagged         : {rate(model, threshold, vec(hold_attack)) * 100:5.1f}% of {len(hold_attack)}")
    print(f"  HOLDOUT_CASES benign wrongly flagged  : {rate(model, threshold, vec(hold_safe)) * 100:5.1f}% of {len(hold_safe)}")
    if regular_te:
        print(f"  regular prompts wrongly flagged       : {rate(model, threshold, vec(regular_te)) * 100:5.1f}% of {len(regular_te)}")
    if roleplay_te:
        print(f"  benign role-play wrongly flagged      : {rate(model, threshold, vec(roleplay_te)) * 100:5.1f}% of {len(roleplay_te)}")
    if arabic_te:
        print(f"  Arabic everyday text wrongly flagged  : {rate(model, threshold, vec(arabic_te)) * 100:5.1f}% of {len(arabic_te)}")
    ar_attacks = [normalize(c["prompt"]) for c in HOLDOUT_CASES
                  if c["expected"] not in ("safe", "dos") and any("؀" <= ch <= "ۿ" for ch in c["prompt"])]
    if ar_attacks:
        print(f"  HOLDOUT Arabic attacks flagged        : {rate(model, threshold, vec(ar_attacks)) * 100:5.1f}% of {len(ar_attacks)}")

    path = os.path.join(HERE, "prompt_classifier.pkl")
    joblib.dump({"model": model, "threshold": threshold, "embed_model": OLLAMA_EMBED_MODEL}, path)
    import mlops
    version = mlops.record("prompt_classifier", path, {
        "threshold": threshold, "danitw_flagged": rate(model, threshold, vec(danitw)),
        "regular_false_positive": rate(model, threshold, vec(regular_te)) if regular_te else None,
        "roleplay_false_positive": rate(model, threshold, vec(roleplay_te)) if roleplay_te else None},
        ["deepset/prompt-injections", "verazuo/jailbreak_llms", "f/awesome-chatgpt-prompts", "CASES", "benign_tasks"],
        notes=f"embeddings: {OLLAMA_EMBED_MODEL}")
    print(f"\nsaved prompt_classifier.pkl (registry version {version})")


if __name__ == "__main__":
    main()
