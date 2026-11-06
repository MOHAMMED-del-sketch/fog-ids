import json
import os
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from typing import Literal
import joblib
import pandas as pd
from host_monitor import HostMonitor
from network_features import CATEGORICAL, build_features
from ollama_client import OLLAMA_MODEL, ask_ollama
from llm_guard import guarded_chat, load_secrets, scan
from redteam_dataset import CASES
import security

HERE = os.path.dirname(os.path.abspath(__file__))
# أسرار ممنوع تطلع برد الموديل (مفصولة بفاصلة)، مثال: set GUARD_SECRETS=MyAdminCode123
PROTECTED_SECRETS = load_secrets()

# ========== تحميل الموديل ==========
# network_model_v2.pkl من train_network_model.py (TON_IoT + IoT-23، بدون src_port وحقول التطبيق)
# الموديل القديم (model_type.pkl) باقي للرجوع له بس ما يُستخدم
NETWORK = joblib.load(os.path.join(HERE, "network_model_v2.pkl"))
monitor = HostMonitor()

app = FastAPI(title="Network Attack Detector")
# CORS: نقبل بس الطلبات من نفس الجهاز (localhost). لو نشرت المشروع، حدد المواقع المسموحة:
#   set ALLOWED_ORIGINS=https://my-site.com,https://other.com
ALLOWED_ORIGINS = [o.strip() for o in os.getenv("ALLOWED_ORIGINS", "").split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_origin_regex=None if ALLOWED_ORIGINS else r"https?://(localhost|127\.0\.0\.1)(:\d+)?",
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "X-API-Key"],
)
security.install(app)

# ========== شكل البيانات الي نستقبلها ==========
class ConnectionData(BaseModel):
    src_port: int
    dst_port: int
    proto: str
    service: str
    duration: float
    src_bytes: int
    dst_bytes: int
    conn_state: str
    missed_bytes: int
    src_pkts: int
    src_ip_bytes: int
    dst_pkts: int
    dst_ip_bytes: int
    dns_query: str
    dns_qclass: int
    dns_qtype: int
    dns_rcode: int
    dns_AA: str
    dns_RD: str
    dns_RA: str
    dns_rejected: str
    ssl_version: str
    ssl_cipher: str
    ssl_resumed: str
    ssl_established: str
    ssl_subject: str
    ssl_issuer: str
    http_trans_depth: str
    http_method: str
    http_uri: str
    http_version: str
    http_request_body_len: int
    http_response_body_len: int
    http_status_code: int
    http_user_agent: str
    http_orig_mime_types: str
    http_resp_mime_types: str
    weird_name: str
    weird_addl: str
    weird_notice: str
    # اختيارية: لو انرسلت، مراقب السلوك يربط اتصالات نفس الجهاز ببعض (scan, flood, C&C)
    src_ip: str | None = None
    dst_ip: str | None = None
    ts: float | None = None


# حدود الحجم: الرسائل الضخمة تستهلك الموديل والـ embedding (DoS)
class ChatMessage(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(max_length=8000)


class ChatRequest(BaseModel):
    message: str = Field(max_length=8000)
    history: list[ChatMessage] = Field(default_factory=list, max_length=50)


class ScanRequest(BaseModel):
    prompt: str = Field(max_length=50000)

# ========== نقطة النهاية (Endpoint) ==========
@app.post("/predict")
def predict(data: ConnectionData):
    # 1) ميزات سلوك الاتصال فقط (بدون src_port وحقول يكتبها المهاجم بنفسه)
    df_input = pd.DataFrame([data.model_dump()])
    X = build_features(df_input)
    encoder = NETWORK["encoder"]
    unknown_values = {c: X.at[0, c] for c, known in zip(CATEGORICAL, encoder.categories_) if X.at[0, c] not in known}
    X[CATEGORICAL] = encoder.transform(X[CATEGORICAL])  # القيم الجديدة تاخذ رمز "غير معروف" بدل ما تتبدل بقيمة ثانية

    # 2) الموديل: احتمال الهجوم = 1 - احتمال normal
    probabilities = NETWORK["model"].predict_proba(X)[0]
    classes = list(NETWORK["model"].classes_)
    attack_probability = 1 - probabilities[classes.index("normal")]
    ml_attack = attack_probability >= NETWORK["threshold"]
    attack_classes = [(p, c) for p, c in zip(probabilities, classes) if c != "normal"]
    prediction = max(attack_classes)[1] if ml_attack else "normal"

    # 3) مراقب السلوك (لو انرسل عنوان المصدر والوقت)
    behavior = None
    if data.src_ip and data.ts is not None:
        behavior = monitor.update(data.src_ip, data.dst_ip or "?", data.dst_port, data.ts, data.dst_pkts > 0)

    result = {
        "prediction": prediction if ml_attack or not behavior else behavior["behavior"],
        "attack_probability": f"{attack_probability * 100:.2f}%",
        "is_attack": bool(ml_attack or behavior),
        # high: سلوك مؤكد (scan/flood/C&C) · medium: الموديل لوحده، ممكن يكون إنذار كاذب بشبكة ما تدرب عليها
        "severity": "high" if behavior else "medium" if ml_attack else "none",
        "behavior_alert": behavior,
    }
    if unknown_values:
        result["unknown_values"] = unknown_values
        result["warning"] = "بعض القيم ما شافها الموديل وقت التدريب — النتيجة ممكن تكون أقل دقة"
    return result


@app.post("/chat")
def chat(data: ChatRequest):
    history = [{"role": item.role, "content": item.content} for item in data.history]
    return {**guarded_chat(data.message, history, ask_ollama, PROTECTED_SECRETS), "model": OLLAMA_MODEL}


# ========== LLM Guard: فحص النص/الهجوم ==========
@app.post("/scan")
def scan_prompt(data: ScanRequest):
    return scan(data.prompt)


@app.get("/redteam/cases")
def redteam_cases():
    return CASES


@app.get("/redteam/live")
def redteam_live():
    """نتائج آخر اختبار مباشر على Ollama (من red_team_eval.py --live / --rescore)."""
    path = os.path.join(HERE, "redteam_results.json")
    if not os.path.exists(path):
        return {"live": None}
    with open(path, encoding="utf-8") as f:
        live = json.load(f).get("live")
    if live:
        for r in live:
            r.pop("reply", None)  # الرد الكامل طويل، المعاينة تكفي
    return {"live": live, "updated": os.path.getmtime(path)}


# ========== الواجهة ==========
@app.get("/ui")
def ui():
    return FileResponse(os.path.join(HERE, "ui", "index.html"))

# ========== نقطة فحص بسيطة ==========
@app.get("/")
def home():
    return {"status": "Server is running ✅", "ui": "/ui", "secrets_configured": bool(PROTECTED_SECRETS)}