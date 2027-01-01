import os
import sys
import joblib
from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, Field
from typing import Literal

HERE = os.path.dirname(os.path.abspath(__file__))
# ollama_client و security و storage موجودين بالمجلد الأعلى (saved_model)
sys.path.insert(0, os.path.dirname(HERE))
from llm_guard import guarded_chat, load_secrets  # noqa: E402
from ollama_client import OLLAMA_MODEL, ask_ollama  # noqa: E402
from text_utils import clean_text, is_arabic  # noqa: E402
import email_analysis  # noqa: E402

import management  # noqa: E402
import security  # noqa: E402
import storage  # noqa: E402
from management import router as management_router  # noqa: E402
from security import require  # noqa: E402
from threat_intel import ThreatIntel  # noqa: E402

app = FastAPI(title="FOG IDS - Phishing Email Detector", **security.docs_config())
security.install(app)
app.include_router(management_router)
# موديلين: "en" و "ar" (من train_phishing_model.py)
models = joblib.load(os.path.join(HERE, "phishing_model_v3.pkl"))
PROTECTED_SECRETS = load_secrets()
INTEL = ThreatIntel()
PHISHING, SUSPICIOUS = 0.70, 0.40


class EmailData(BaseModel):
    subject: str = Field(default="", max_length=1000)
    body: str = Field(default="", max_length=100000)
    sender: str = Field(default="", max_length=500)  # "PayPal <service@paypa1.com>"
    raw: str | None = Field(default=None, max_length=400000)  # الإيميل الكامل (.eml) بالترويسات


class Report(BaseModel):
    subject: str = Field(default="", max_length=1000)
    body: str = Field(max_length=100000)
    label: Literal["phishing", "legit"] = "phishing"


class ChatMessage(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(max_length=8000)


class ChatRequest(BaseModel):
    message: str = Field(max_length=8000)
    history: list[ChatMessage] = Field(default_factory=list, max_length=50)


def text_probability(subject, body):
    raw = subject + " " + body
    if not clean_text(raw):
        return None, None
    language = "ar" if is_arabic(raw) else "en"
    return float(models[language].predict_proba([clean_text(raw)])[0][1]), language


def verdict_for(p):
    return "PHISHING" if p >= PHISHING else "SUSPICIOUS" if p >= SUSPICIOUS else "SAFE"


@app.post("/predict")
def predict(data: EmailData, user=Depends(require("analyst"))):
    """النص + الترويسات + الروابط + المرفقات. الأدلة برة النص تكشف اللي يكتب كلام عادي."""
    analysis = email_analysis.analyze(data.subject, data.body, data.sender, data.raw, INTEL)
    p_text, language = text_probability(analysis["subject"], analysis["body"])
    if p_text is None and not analysis["indicators"]:
        # الموديل يعطي نتيجة عالية للنص الفارغ، فنرفضه بدل ما نحكم عليه
        raise HTTPException(status_code=400, detail="Email subject and body are empty.")
    p_text = p_text or 0.0
    # noisy-OR: كل دليل مستقل يرفع الاحتمال
    p = 1 - (1 - p_text) * (1 - analysis["score"])
    verdict = verdict_for(p)
    result = {
        "verdict": verdict,
        "phishing_probability": f"{p*100:.1f}%",
        "is_threat": verdict != "SAFE",
        "language": language or "unknown",
        "text_probability": f"{p_text*100:.1f}%",
        "indicators": analysis["indicators"],
    }
    if verdict != "SAFE":
        sender = analysis["sender"] or "unknown sender"
        result.update(storage.get_store().record_alert(
            "phishing", verdict.lower(), "high" if verdict == "PHISHING" else "medium", sender,
            {"subject": analysis["subject"][:1000], "body": analysis["body"][:storage.MAX_TEXT],
             "probability": round(p, 4), "indicators": [i["indicator"] for i in analysis["indicators"]]}))
    return result


def check_phishing_label(payload):
    """فحص آلي قبل المراجعة: "سليم" لإيميل بيه أدلة تصيد قوية = محاولة تسميم محتملة، فيترفض."""
    p_text, _ = text_probability(payload.get("subject", ""), payload["body"])
    analysis = email_analysis.analyze(payload.get("subject", ""), payload["body"], payload.get("sender", ""),
                                      intel=INTEL)
    reasons, warnings = [], []
    if payload["label"] == "legit":
        if (p_text or 0) >= 0.9:
            reasons.append(f"the text model is {p_text * 100:.0f}% sure this is phishing")
        if analysis["score"] >= 0.5:
            reasons.append("strong phishing indicators: " + ", ".join(i["indicator"] for i in analysis["indicators"]))
    elif (p_text or 0) < 0.05 and not analysis["indicators"]:
        warnings.append("nothing in this email looks like phishing - double check before approving")
    return {"block": bool(reasons), "reasons": reasons, "warnings": warnings,
            "text_probability": round(p_text or 0, 4), "indicator_score": analysis["score"]}


management.AUTO_CHECKS["phishing_label"] = check_phishing_label


@app.post("/report")
def report(data: Report, user=Depends(require("viewer"))):
    """زر "بلّغ عن رسالة" للموظفين. البلاغ ينتظر موافقة admin (أربع عيون) قبل ما يدخل التدريب،
    حتى ما يقدر حساب واحد يسمّم الموديل ببلاغات مزورة."""
    result = management.propose("phishing_label", None, {"subject": data.subject, "body": data.body,
                                                         "label": data.label, "reporter": user["name"]}, user)
    return {**result, "thanks": "شكراً، البلاغ راح يدخل بالتدريب بعد المراجعة"}


@app.get("/reports")
def reports(limit: int = 100, user=Depends(require("analyst"))):
    return storage.get_store().list_reports(min(limit, 1000))


@app.post("/chat")
def chat(data: ChatRequest, user=Depends(require("analyst"))):
    history = [{"role": item.role, "content": item.content} for item in data.history]
    return {**guarded_chat(data.message, history, ask_ollama, PROTECTED_SECRETS), "model": OLLAMA_MODEL}


@app.get("/")
def home():
    return {"status": "Phishing API running"}
