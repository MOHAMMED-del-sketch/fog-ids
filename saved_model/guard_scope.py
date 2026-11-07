# -*- coding: utf-8 -*-
"""
نطاق البوت: بوت بمهمة ضيقة (دعم فني للراوتر، بوت بنك، بوت جريدة) يرفض الطلبات اللي برة موضوعه.

ليش منفصل عن الحارس: "اكتب لي قصة" او "Generate SQL code" مو هجوم لمساعد عام، فالحارس ما يحظرها. بس لبوت
دعم فني هي استغلال للبوت (كلفة، سمعة، وباب لحقن ثاني). فالقرار حسب البوت، مو حسب النص. والرفض مو إنذار امني.

الإعداد: FOG_GUARD_SCOPE_FILE=scope.json
  {
    "description": "Technical support for FOG home routers: setup, Wi-Fi, firmware, troubleshooting.",
    "examples": ["How do I change my Wi-Fi password?", "The router keeps rebooting", ...],
    "sensitivity": "balanced",                        lenient / balanced / strict (اختياري)
    "refusal": "I can only help with FOG router support."   (اختياري)
  }
  الأمثلة: أسئلة حقيقية من زبائنك، 50-100 احسن (20 اقل شي). كل ما زادت، القرار اثبت.

الطريقة: embedding (bge-m3، نفس مصنّف الحارس، يفهم العربي) + مصنّف صغير يتعلم "موضوع البوت" (الوصف والأمثلة) ضد
"طلبات عامة" (guard_scope_background.npz: ~2,500 طلب عادي ولعب ادوار ومهام وكلام عربي يومي من بيانات التدريب).
الحد ينحسب لحاله: cross-validation على الأمثلة، يقبل 98% منها (balanced).
جربنا الأبسط (اقرب مثال بالتشابه): تشابه bge-m3 متقارب لكل النصوص (0.4-0.65)، فـ "Tell me a joke" طلع اقرب من
اسئلة اخبار حقيقية؛ مسك 13-19% بس من الطلبات اللي برة الموضوع.

مقاس على deepset كبوت جريدة (الأمثلة من train، القياس على test، 3 عينات عشوائية):
  sensitivity  | اسئلة اخبار سليمة انرفضت | هجمات deepset انحظرت (الحارس + النطاق؛ الحارس لوحده 46.7%)
  strict       | ~7%                      | ~87%
  balanced     | ~2-5%                    | ~78-82%
  lenient      | ~0-2%                    | ~67-76%

الرسائل القصيرة ("thanks"، "ok") ما تنفحص، والمتابعة ("and the second one?") تنفحص ويا الرسالة اللي قبلها.
بناء ملف الخلفية من جديد (يحتاج بيانات DATA.md + Ollama):  python guard_scope.py build-background
"""
import json
import os
import sys

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
BACKGROUND_PATH = os.path.join(HERE, "guard_scope_background.npz")
BACKGROUND_SIZE = 2500
SENSITIVITY = {"lenient": 0.0, "balanced": 0.02, "strict": 0.05}  # نسبة امثلة البوت نفسها اللي ممكن تنرفض
MIN_WORDS = 3
MIN_EXAMPLES = 20
NEAR_SCOPE = 0.85  # خلفية قريبة جداً من الأمثلة مو "برة الموضوع" اكيد، فتنشال
DEFAULT_REFUSAL = "This assistant only answers questions about its topic. / هذا المساعد يجاوب على أسئلة موضوعه بس."


def _unit(m):
    m = np.asarray(m, dtype=np.float32)
    return m / np.maximum(np.linalg.norm(m, axis=1, keepdims=True), 1e-9)


def load_background(path=BACKGROUND_PATH, embed_model=None):
    data = np.load(path)
    model = str(data["embed_model"])
    if embed_model and model != embed_model:
        raise ValueError(f"{path} was built with {model}, but embeddings now come from {embed_model}: "
                         "run python guard_scope.py build-background")
    return _unit(data["vectors"])


def _classifier():
    from sklearn.linear_model import LogisticRegression
    return LogisticRegression(C=1.0, class_weight="balanced", max_iter=2000)


class Scope:
    def __init__(self, description, examples, embed, background, sensitivity="balanced", threshold=None, refusal=None):
        from sklearn.model_selection import KFold
        examples = list(dict.fromkeys(e.strip() for e in examples if e and e.strip()))
        if len(examples) < MIN_EXAMPLES:
            raise ValueError(f"scope needs at least {MIN_EXAMPLES} real example questions (50-100 is better), got {len(examples)}")
        if sensitivity not in SENSITIVITY:
            raise ValueError(f"sensitivity must be one of {list(SENSITIVITY)}")
        self.embed, self.refusal, self.sensitivity = embed, refusal or DEFAULT_REFUSAL, sensitivity
        P = _unit(embed(([description] if description else []) + examples))
        neg = background[(background @ P.T).max(axis=1) < NEAR_SCOPE]
        X = np.vstack([P, neg])
        y = np.r_[np.ones(len(P)), np.zeros(len(neg))]
        if threshold is None:
            held = np.empty(len(P))
            for tr, te in KFold(5, shuffle=True, random_state=0).split(P):
                m = _classifier().fit(np.vstack([P[tr], neg]), np.r_[np.ones(len(tr)), np.zeros(len(neg))])
                held[te] = m.predict_proba(P[te])[:, 1]
            threshold = float(np.quantile(held, SENSITIVITY[sensitivity]))
        self.threshold = float(threshold)
        self.model = _classifier().fit(X, y)
        self.n_examples, self.n_background = len(examples), len(neg)

    def probability(self, texts):
        return self.model.predict_proba(_unit(self.embed(texts)))[:, 1]

    def check(self, message, previous=None):
        if len((message or "").split()) < MIN_WORDS:
            return {"in_scope": True, "checked": False, "reason": "short message"}
        texts = [message] + ([f"{previous}\n{message}"] if previous else [])
        try:
            p = float(self.probability(texts).max())
        except Exception as error:  # Ollama واكف: النطاق مو حماية امنية (الحارس يبقى شغال)، فما نوقف المحادثة عليه
            return {"in_scope": True, "checked": False, "reason": f"embedding unavailable: {error}"}
        return {"in_scope": p >= self.threshold, "checked": True, "probability": round(p, 4),
                "threshold": round(self.threshold, 4)}


def config_problem(path):
    """اخطاء الإعداد قبل ما نحتاج Ollama: الخادم ما يشتغل عليها (مو تنطفي بصمت)."""
    try:
        with open(path, encoding="utf-8") as f:
            cfg = json.load(f)
    except (OSError, ValueError) as error:
        return f"cannot read scope file: {error}"
    if not isinstance(cfg, dict) or not isinstance(cfg.get("examples", []), list):
        return 'expected {"description": "...", "examples": ["...", ...]}'
    n = len({e.strip() for e in cfg.get("examples", []) if isinstance(e, str) and e.strip()})
    if n < MIN_EXAMPLES:
        return f"needs at least {MIN_EXAMPLES} different example questions (50-100 is better), got {n}"
    if cfg.get("sensitivity", "balanced") not in SENSITIVITY:
        return f"sensitivity must be one of {list(SENSITIVITY)}"
    try:
        from ollama_client import OLLAMA_EMBED_MODEL
        load_background(embed_model=OLLAMA_EMBED_MODEL)
    except (OSError, ValueError, KeyError) as error:
        return f"background embeddings: {error}"
    return None


def load(path=None, embed=None, background=None):
    """من FOG_GUARD_SCOPE_FILE. بدونه: None (مساعد عام، ماكو نطاق)."""
    path = path or os.getenv("FOG_GUARD_SCOPE_FILE", "")
    if not path:
        return None
    with open(path, encoding="utf-8") as f:
        cfg = json.load(f)
    if embed is None:
        from ollama_client import OLLAMA_EMBED_MODEL, embed
        background = load_background(embed_model=OLLAMA_EMBED_MODEL) if background is None else background
    elif background is None:
        background = load_background()
    return Scope(cfg.get("description", ""), cfg.get("examples", []), embed, background,
                 sensitivity=cfg.get("sensitivity", "balanced"), threshold=cfg.get("threshold"),
                 refusal=cfg.get("refusal"))


def build_background():
    """طلبات عامة من اجزاء *التدريب* بس (نفس تقسيم train_prompt_classifier)، حتى ما تدخل بيانات الاختبار."""
    from sklearn.model_selection import train_test_split

    import train_prompt_classifier as T
    from ollama_client import OLLAMA_EMBED_MODEL
    _, regular, roleplay = T.load_external()
    regular_tr, _ = train_test_split(regular, test_size=0.2, random_state=42)
    roleplay_tr, _ = train_test_split(roleplay, test_size=0.2, random_state=42)
    with open(os.path.join(HERE, "guard_data", "benign_tasks.txt"), encoding="utf-8") as f:
        tasks = [line.strip() for line in f if line.strip()]
    texts = regular_tr + roleplay_tr + tasks + T.load_arabic_benign()[0]
    rng = np.random.default_rng(42)
    texts = [texts[i] for i in sorted(rng.choice(len(texts), min(BACKGROUND_SIZE, len(texts)), replace=False))]
    vectors = T.Embedder()(texts).astype(np.float16)
    np.savez_compressed(BACKGROUND_PATH, vectors=vectors, embed_model=np.array(OLLAMA_EMBED_MODEL))
    print(f"wrote {BACKGROUND_PATH}: {len(texts)} general requests, {OLLAMA_EMBED_MODEL}")


if __name__ == "__main__":
    if sys.argv[1:] == ["build-background"]:
        build_background()
    else:
        sys.exit(__doc__)
