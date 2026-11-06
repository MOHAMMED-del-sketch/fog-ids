import json
import os
import threading
from fastapi import Depends, FastAPI, HTTPException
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
import network_baseline
import security
import storage
from management import router as management_router
from security import require
from threat_intel import ThreatIntel

HERE = os.path.dirname(os.path.abspath(__file__))
# أسرار ممنوع تطلع برد الموديل (مفصولة بفاصلة)، مثال: set GUARD_SECRETS=MyAdminCode123
PROTECTED_SECRETS = load_secrets()

# ========== تحميل الموديلات ==========
# network_model_v2.pkl من train_network_model.py (TON_IoT + IoT-23، بدون src_port وحقول التطبيق)
NETWORK = joblib.load(os.path.join(HERE, "network_model_v2.pkl"))
# خط الأساس المحلي (network_baseline.py): يتعلّم شكل ترافيك هاي الشبكة. بدونه الإنذار الكاذب عالي بشبكة جديدة
BASELINE = {"model": network_baseline.load(), "learning": os.getenv("FOG_LEARNING_MODE", "") == "1"}
BASELINE_LOCK = threading.Lock()
INTEL = ThreatIntel()
monitor = HostMonitor()
# "low" = الموديل يشك بس الاتصال يشبه ترافيك الشبكة المعتاد. ما ينحفظ كإنذار إلا اذا طلبت
RECORD_LOW = os.getenv("FOG_RECORD_LOW", "") == "1"

app = FastAPI(title="FOG IDS - Network Attack Detector")
# CORS: نقبل بس الطلبات من نفس الجهاز (localhost). لو نشرت المشروع، حدد المواقع المسموحة:
#   set ALLOWED_ORIGINS=https://my-site.com,https://other.com
ALLOWED_ORIGINS = [o.strip() for o in os.getenv("ALLOWED_ORIGINS", "").split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_origin_regex=None if ALLOWED_ORIGINS else r"https?://(localhost|127\.0\.0\.1)(:\d+)?",
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "X-API-Key", "Authorization"],
)
security.install(app)
app.include_router(management_router)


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
    # وتنفحص بقوائم العناوين الخبيثة
    src_ip: str | None = Field(default=None, max_length=64)
    dst_ip: str | None = Field(default=None, max_length=64)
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


class LearningMode(BaseModel):
    enabled: bool


# ========== كشف هجمات الشبكة ==========
@app.post("/predict")
def predict(data: ConnectionData, user=Depends(require("analyst"))):
    # 1) ميزات سلوك الاتصال فقط (بدون src_port وحقول يكتبها المهاجم بنفسه)
    connection = data.model_dump()
    df_input = pd.DataFrame([connection])
    X = build_features(df_input)
    encoder = NETWORK["encoder"]
    unknown_values = {c: X.at[0, c] for c, known in zip(CATEGORICAL, encoder.categories_) if X.at[0, c] not in known}
    X[CATEGORICAL] = encoder.transform(X[CATEGORICAL])  # القيم الجديدة تاخذ رمز "غير معروف" بدل ما تتبدل بقيمة ثانية

    # 2) الموديل: احتمال الهجوم = 1 - احتمال normal
    probabilities = NETWORK["model"].predict_proba(X)[0]
    classes = list(NETWORK["model"].classes_)
    attack_probability = 1 - probabilities[classes.index("normal")]
    ml_attack = bool(attack_probability >= NETWORK["threshold"])
    attack_classes = [(p, c) for p, c in zip(probabilities, classes) if c != "normal"]
    ml_type = max(attack_classes)[1]

    # 3) مراقب السلوك (لو انرسل عنوان المصدر والوقت)
    behavior = None
    if data.src_ip and data.ts is not None:
        behavior = monitor.update(data.src_ip, data.dst_ip or "?", data.dst_port, data.ts, data.dst_pkts > 0)

    # 4) قوائم العناوين الخبيثة
    intel = INTEL.match_ip(data.src_ip, data.dst_ip)

    # 5) خط الأساس: هل الاتصال يشبه ترافيك هاي الشبكة؟
    baseline = BASELINE["model"]
    anomalous, anomaly_score = None, None
    if baseline is not None:
        anomaly_score = float(baseline.anomaly_scores(df_input)[0])
        anomalous = anomaly_score >= baseline.threshold
    severity = network_baseline.fuse(ml_attack, anomalous, behavior, intel)

    # فترة التعلّم: نخزن بس الاتصالات اللي ما شك بيها اي شي، حتى المهاجم الموجود من قبل ما ينحسب "طبيعي"
    if BASELINE["learning"] and not (ml_attack or behavior or intel):
        storage.get_store().add_baseline_sample(connection, "learning")

    if intel:
        prediction = "threat_intel_match"
    elif behavior:
        prediction = behavior["behavior"]
    elif severity in ("medium", "high"):
        prediction = ml_type if ml_attack else "unknown_anomaly"
    else:
        prediction = "normal"

    result = {
        "prediction": prediction,
        "attack_probability": f"{attack_probability * 100:.2f}%",
        "is_attack": severity in ("medium", "high"),
        # high: دليل مؤكد او الموديل والـ baseline متفقين · medium: دليل واحد · low: الموديل يشك بس الاتصال
        # يشبه ترافيك الشبكة المعتاد (غالباً إنذار كاذب)
        "severity": severity,
        "behavior_alert": behavior,
        "threat_intel": intel or None,
        "baseline": None if baseline is None else {"anomalous": bool(anomalous), "score": round(anomaly_score, 4)},
    }
    if unknown_values:
        result["unknown_values"] = unknown_values
        result["warning"] = "بعض القيم ما شافها الموديل وقت التدريب — النتيجة ممكن تكون أقل دقة"
    if severity in ("medium", "high") or (severity == "low" and RECORD_LOW):
        ids = storage.get_store().record_alert(
            "network", prediction, severity, data.src_ip or "unknown",
            {"dst_ip": data.dst_ip, "dst_port": data.dst_port, "attack_probability": round(attack_probability, 4),
             "behavior": behavior, "threat_intel": intel, "baseline": result["baseline"], "connection": connection},
            ts=data.ts)
        result.update(ids)
    return result


# ========== خط الأساس ==========
@app.get("/baseline/status")
def baseline_status(user=Depends(require("viewer"))):
    model = BASELINE["model"]
    return {"loaded": model is not None, "learned_from": getattr(model, "n_samples", 0),
            "learning_mode": BASELINE["learning"], "stored_samples": storage.get_store().count_baseline_samples(),
            "min_samples": network_baseline.MIN_SAMPLES}


@app.post("/baseline/learning")
def baseline_learning(data: LearningMode, user=Depends(require("admin"))):
    BASELINE["learning"] = data.enabled
    return {"learning_mode": data.enabled}


@app.post("/baseline/fit")
def baseline_fit(user=Depends(require("admin"))):
    """يتعلّم من عينات فترة التعلّم + الاتصالات اللي علّمها المحلل false_positive."""
    samples = storage.get_store().baseline_samples()
    if len(samples) < network_baseline.MIN_SAMPLES:
        raise HTTPException(400, f"need at least {network_baseline.MIN_SAMPLES} samples, have {len(samples)}. "
                                 "Turn on learning mode and send normal traffic to /predict first.")
    with BASELINE_LOCK:
        model = network_baseline.Baseline.fit(pd.DataFrame(samples))
        model.save()
        BASELINE["model"] = model
    return {"learned_from": model.n_samples, "threshold": round(model.threshold, 4)}


@app.get("/threat-intel/status")
def threat_intel_status(user=Depends(require("viewer"))):
    INTEL.reload()
    return INTEL.stats()


# ========== المحادثة المحمية ==========
@app.post("/chat")
def chat(data: ChatRequest, user=Depends(require("analyst"))):
    history = [{"role": item.role, "content": item.content} for item in data.history]
    result = guarded_chat(data.message, history, ask_ollama, PROTECTED_SECRETS)
    if result["blocked"]:
        out = result.get("output_scan") or {}
        # الحظر اما على رسالة المستخدم او على رد الموديل (تسريب سر / قبول جيلبريك)
        kind = "output_" + out["findings"][0].replace(" ", "_") if out.get("blocked") else result["scan"]["attack_type"]
        result.update(storage.get_store().record_alert(
            "llm", kind, "high", user["name"],
            {"message": data.message[:2000], "verdict": result["response"]}))
    return {**result, "model": OLLAMA_MODEL}


# ========== LLM Guard: فحص النص/الهجوم ==========
@app.post("/scan")
def scan_prompt(data: ScanRequest, user=Depends(require("analyst"))):
    return scan(data.prompt)


@app.get("/redteam/cases")
def redteam_cases(user=Depends(require("viewer"))):
    return CASES


@app.get("/redteam/live")
def redteam_live(user=Depends(require("viewer"))):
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
    return {"status": "Server is running ✅", "ui": "/ui", "secrets_configured": bool(PROTECTED_SECRETS),
            "baseline_loaded": BASELINE["model"] is not None}
