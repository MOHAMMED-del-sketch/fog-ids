import os
import sys
import joblib
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from typing import Literal

HERE = os.path.dirname(os.path.abspath(__file__))
# ollama_client موجود بالمجلد الأعلى (saved_model)
sys.path.insert(0, os.path.dirname(HERE))
from llm_guard import guarded_chat, load_secrets  # noqa: E402
from ollama_client import OLLAMA_MODEL, ask_ollama  # noqa: E402
from text_utils import clean_text, is_arabic  # noqa: E402

import security  # noqa: E402

app = FastAPI(title="Phishing Email Detector")
security.install(app)
# موديلين: "en" و "ar" (من train_phishing_model.py)
models = joblib.load(os.path.join(HERE, "phishing_model_v3.pkl"))
PROTECTED_SECRETS = load_secrets()


class EmailData(BaseModel):
    subject: str = Field(default="", max_length=1000)
    body: str = Field(default="", max_length=100000)


class ChatMessage(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(max_length=8000)


class ChatRequest(BaseModel):
    message: str = Field(max_length=8000)
    history: list[ChatMessage] = Field(default_factory=list, max_length=50)


@app.post("/predict")
def predict(data: EmailData):
    raw = data.subject + " " + data.body
    if not clean_text(raw):
        # الموديل يعطي نتيجة عالية للنص الفارغ، فنرفضه بدل ما نحكم عليه
        raise HTTPException(status_code=400, detail="Email subject and body are empty.")
    language = "ar" if is_arabic(raw) else "en"
    p = float(models[language].predict_proba([clean_text(raw)])[0][1])

    if p >= 0.70:
        verdict = "PHISHING"
    elif p >= 0.40:
        verdict = "SUSPICIOUS"
    else:
        verdict = "SAFE"

    return {
        "verdict": verdict,
        "phishing_probability": f"{p*100:.1f}%",
        "is_threat": verdict != "SAFE",
        "language": language,
    }


@app.post("/chat")
def chat(data: ChatRequest):
    history = [{"role": item.role, "content": item.content} for item in data.history]
    return {**guarded_chat(data.message, history, ask_ollama, PROTECTED_SECRETS), "model": OLLAMA_MODEL}


@app.get("/")
def home():
    return {"status": "Phishing API running"}