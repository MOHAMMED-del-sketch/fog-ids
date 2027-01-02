import ipaddress
import json
import os
import threading
import time
from collections import Counter
from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from typing import Literal
import joblib
import numpy as np
import pandas as pd
from host_monitor import make_monitor
from network_features import CATEGORICAL, FEATURES, MODEL_FEATURES, build_features, build_features_fast, no_traffic
from ollama_client import OLLAMA_MODEL, ask_ollama
from llm_guard import guarded_chat, load_secrets, scan
from redteam_dataset import CASES
import guard_scope
import management
import mlops
import network_baseline
import notifier
import security
import signatures
import site_risk
import storage
import waf
from management import router as management_router
from mlops import METRICS
from security import require
import threat_intel
from threat_intel import ThreatIntel

HERE = os.path.dirname(os.path.abspath(__file__))
# أسرار ممنوع تطلع برد الموديل (مفصولة بفاصلة)، مثال: set GUARD_SECRETS=MyAdminCode123
PROTECTED_SECRETS = load_secrets()


class ScopeHolder:
    """نطاق البوت (guard_scope.py) من FOG_GUARD_SCOPE_FILE. غلط بالإعداد (JSON، امثلة قليلة) = الخادم ما يشتغل.
    Ollama واكف وقت التشغيل = ينبني اول ما يرجع (المحادثة نفسها تحتاج Ollama اصلاً)."""

    def __init__(self, path=None):
        self.path = os.getenv("FOG_GUARD_SCOPE_FILE", "") if path is None else path
        self.scope = None
        self.lock = threading.Lock()
        if self.path:
            problem = guard_scope.config_problem(self.path)
            if problem:
                raise SystemExit(f"refusing to start - {self.path}: {problem}")
            self.get()

    def get(self):
        if not self.path or self.scope is not None:
            return self.scope
        with self.lock:
            if self.scope is None:
                try:
                    self.scope = guard_scope.load(self.path)
                    print(f"guard scope: {self.scope.n_examples} examples, sensitivity {self.scope.sensitivity}", flush=True)
                except Exception as error:  # الإعداد انفحص فوق، فالباقي embedding (مثلاً Ollama واكف): نعيد بالطلب الجاي
                    print(f"WARNING: guard scope not built yet (embeddings unavailable): {error}", flush=True)
        return self.scope


SCOPE = ScopeHolder()

# ========== تحميل الموديلات ==========
# network_model_v2.pkl من train_network_model.py (TON_IoT + IoT-23، بدون src_port وحقول التطبيق)
NETWORK = joblib.load(os.path.join(HERE, "network_model_v2.pkl"))
NETWORK_REF = (mlops.active("network") or {}).get("reference_histogram")
if mlops.verify_active("network") is False:
    print("WARNING: network_model_v2.pkl does not match models/registry.json - the model file was changed!", flush=True)
# خط الأساس المحلي (network_baseline.py): يتعلّم شكل ترافيك هاي الشبكة. بدونه الإنذار الكاذب عالي بشبكة جديدة
BASELINE = {"model": network_baseline.load(), "learning": os.getenv("FOG_LEARNING_MODE", "") == "1",
            "last_fit": None, "last_fit_note": None}
BASELINE_LOCK = threading.Lock()
WINDOW_DAYS = float(os.getenv("FOG_BASELINE_WINDOW_DAYS", "7"))  # نافذة متحركة: آخر 7 ايام بس
REFIT_HOURS = float(os.getenv("FOG_BASELINE_REFIT_HOURS", "24"))  # 0 = التحديث يدوي فقط
INTEL_REFRESH_HOURS = float(os.getenv("FOG_INTEL_REFRESH_HOURS", "24"))  # قوائم التهديدات؛ 0 = يدوي فقط
FEEDBACK_SHARE = 0.10  # عينات المحللين ما تتجاوز 10% من بيانات خط الأساس، حتى لو انوافق عليها
INTEL = ThreatIntel()
monitor = make_monitor()
SIGNATURES = signatures.make_evidence()  # إنذارات Suricata الحديثة لكل عنوان (/signatures/batch)
# "low" = الموديل يشك بس الاتصال يشبه ترافيك الشبكة المعتاد. ما ينحفظ كإنذار إلا اذا طلبت
RECORD_LOW = os.getenv("FOG_RECORD_LOW", "") == "1"
MAX_BATCH = 1000

# ========== سياسة القرار: 3 مستويات بدل عتبة وحدة ==========
# الموديل الحالي (بدون dst_port، TON + IoT-23 + UWF) ثابت بين 0.5 و 0.92: على IoT-23 1-1 (ما شافها) بـ 0.85
# الكشف 97.8% والإنذار الكاذب 9.5%. الموديل القديم بنفس العتبة كان ينزل لـ 57%، فلا تغيرها بدون قياس.
#   p < REVIEW             -> allow
#   REVIEW <= p < BLOCK    -> allow، بس الاتصال وميزاته ينكتبن بملف مراجعة (المنطقة الرمادية: هجمات فائتة محتملة)
#   p >= BLOCK             -> الموديل لوحده يكفي كدليل هجوم (block)
# السلوك والقوائم الخبيثة وخط الأساس يبقون يرفعون الخطورة مثل قبل (network_baseline.fuse).
REVIEW_THRESHOLD = float(os.getenv("FOG_REVIEW_THRESHOLD", "0.50"))
BLOCK_THRESHOLD = float(os.getenv("FOG_BLOCK_THRESHOLD", "0.85"))
if not 0 < REVIEW_THRESHOLD <= BLOCK_THRESHOLD <= 1:
    raise SystemExit(f"refusing to start - need 0 < FOG_REVIEW_THRESHOLD <= FOG_BLOCK_THRESHOLD <= 1 "
                     f"(got {REVIEW_THRESHOLD}, {BLOCK_THRESHOLD})")
# strict = "action" يرجع block للي يطبّق الحظر (WAF/firewall) · monitor = نكشف ونسجل نفس الشي بس action دايماً allow
ENFORCEMENT_MODE = os.getenv("FOG_ENFORCEMENT_MODE", "strict").strip().lower()
if ENFORCEMENT_MODE not in ("strict", "monitor"):
    raise SystemExit(f"refusing to start - FOG_ENFORCEMENT_MODE must be strict or monitor (got {ENFORCEMENT_MODE!r})")
# ملف JSON lines للمنطقة الرمادية. فارغ = ما نكتب
REVIEW_LOG = os.getenv("FOG_REVIEW_LOG", os.path.join(HERE, "network_data", "gray_zone.jsonl"))
REVIEW_LOCK = threading.Lock()

app = FastAPI(title="FOG IDS - Network Attack Detector", **security.docs_config())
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
# الترتيب: الأخير يلف اللي قبله. فالطلب يمر: security (حد الطلبات، حجم الجسم) -> waf (قواعد ثم ML) -> المسار
waf.install(app)
security.install(app)
app.include_router(management_router)


# ========== شكل البيانات الي نستقبلها ==========
class ConnectionData(BaseModel):
    """حقول Zeek conn.log. حقول DNS/HTTP/SSL اختيارية (الموديل ما يستخدمها، وما موجودة بـ conn.log)."""
    src_port: int = 0
    dst_port: int
    proto: str = Field(max_length=10)
    service: str = Field(default="-", max_length=50)
    duration: float = 0.0
    src_bytes: int = 0
    dst_bytes: int = 0
    conn_state: str = Field(default="-", max_length=10)
    missed_bytes: int = 0
    src_pkts: int = 0
    src_ip_bytes: int = 0
    dst_pkts: int = 0
    dst_ip_bytes: int = 0
    dns_query: str = "-"
    dns_qclass: int = 0
    dns_qtype: int = 0
    dns_rcode: int = 0
    dns_AA: str = "-"
    dns_RD: str = "-"
    dns_RA: str = "-"
    dns_rejected: str = "-"
    ssl_version: str = "-"
    ssl_cipher: str = "-"
    ssl_resumed: str = "-"
    ssl_established: str = "-"
    ssl_subject: str = "-"
    ssl_issuer: str = "-"
    http_trans_depth: str = "-"
    http_method: str = "-"
    http_uri: str = "-"
    http_version: str = "-"
    http_request_body_len: int = 0
    http_response_body_len: int = 0
    http_status_code: int = 0
    http_user_agent: str = "-"
    http_orig_mime_types: str = "-"
    http_resp_mime_types: str = "-"
    weird_name: str = "-"
    weird_addl: str = "-"
    weird_notice: str = "-"
    # اختيارية: لو انرسلت، مراقب السلوك يربط اتصالات نفس الجهاز ببعض (scan, flood, C&C)
    # وتنفحص بقوائم العناوين الخبيثة
    src_ip: str | None = Field(default=None, max_length=64)
    dst_ip: str | None = Field(default=None, max_length=64)
    ts: float | None = None


class Batch(BaseModel):
    connections: list[ConnectionData] = Field(max_length=MAX_BATCH)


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


class FitRequest(BaseModel):
    force: bool = False  # تدريب رغم وجود حوادث خطيرة مفتوحة (ينسجل بالتدقيق)


FAST_PATH_ROWS = 64  # تحت هذا العدد: ميزات بدون pandas وترميز بقاموس (نفس النتيجة، اسرع بكثير للطلب المفرد)
CATEGORY_CODES = [{v: float(i) for i, v in enumerate(cats)} for cats in NETWORK["encoder"].categories_]
# ترتيب الأعمدة لازم يطابق التدريب. الموديل (HistGradientBoosting) ما يحتاج scaler، فالمعالجة كلها
# build_features + الـ encoder المحفوظ. ملف موديل بميزات مختلفة = الخادم ما يشتغل بدل نتائج غلط بصمت
_TRAINED_FEATURES = getattr(NETWORK["model"], "feature_names_in_", None)
if _TRAINED_FEATURES is not None and list(_TRAINED_FEATURES) != MODEL_FEATURES:
    raise SystemExit(f"refusing to start - network model features {list(_TRAINED_FEATURES)} != {MODEL_FEATURES} "
                     "(retrain: python train_network_model.py)")
NUMERIC_FEATURES = [c for c in FEATURES if c not in CATEGORICAL]


def model_score(df):
    small = len(df) <= FAST_PATH_ROWS
    X = build_features_fast(df.to_dict("records")) if small else build_features(df)
    # duration=Infinity مقبول بـ JSON و pydantic، بس الموديل يرفض inf (خطأ 500). نعامله مثل القيمة المفقودة
    X[NUMERIC_FEATURES] = X[NUMERIC_FEATURES].replace([np.inf, -np.inf], 0.0)
    encoder = NETWORK["encoder"]
    unknown = [{c: X.at[i, c] for c, known in zip(CATEGORICAL, encoder.categories_) if X.at[i, c] not in known}
               for i in X.index]
    # القيم الجديدة تاخذ رمز "غير معروف" (-1) بدل ما تتبدل بقيمة ثانية، مثل OrdinalEncoder بالتدريب
    if small:
        for c, codes in zip(CATEGORICAL, CATEGORY_CODES):
            X[c] = [codes.get(v, -1.0) for v in X[c]]
    else:
        X[CATEGORICAL] = encoder.transform(X[CATEGORICAL])
    proba = NETWORK["model"].predict_proba(X[MODEL_FEATURES])
    classes = list(NETWORK["model"].classes_)
    normal = classes.index("normal")
    attack_types = [max((p, c) for p, c in zip(row, classes) if c != "normal")[1] for row in proba]
    # اتصال بدون حزم ولا بايتات: ما بيه سلوك يحكم عليه الموديل (network_features.no_traffic)
    scores = np.where(no_traffic(X).values, 0.0, 1 - proba[:, normal])
    return scores, attack_types, unknown, X


def model_tier(p):
    return "block" if p >= BLOCK_THRESHOLD else "review" if p >= REVIEW_THRESHOLD else "allow"


def log_gray_zone(conn, p, attack_type, features):
    """سطر لكل اتصال بالمنطقة الرمادية. فشل الكتابة (قرص ممتلي، صلاحيات) ما يوقف الكشف."""
    if not REVIEW_LOG:
        return
    line = json.dumps({"ts": time.time(), "conn_ts": conn.get("ts"), "src_ip": conn.get("src_ip"),
                       "dst_ip": conn.get("dst_ip"), "attack_probability": round(p, 4),
                       "likely_type": attack_type, "features": features, "connection": conn},
                      ensure_ascii=False, default=str)
    try:
        with REVIEW_LOCK:
            os.makedirs(os.path.dirname(REVIEW_LOG) or ".", exist_ok=True)
            with open(REVIEW_LOG, "a", encoding="utf-8") as f:
                f.write(line + "\n")
    except OSError as error:
        print(f"WARNING: gray-zone log not written: {error}", flush=True)


NAME_LOOKBACK_SECONDS = 6 * 3600  # الموبايل يحفظ جواب DNS لساعات، فالاتصال ممكن يجي بعد السؤال بوقت


def _names_for(conns, store):
    """{(src_ip, dst_ip): {"domain", "source"}}. فشل القاعدة ما يوقف الكشف: الإنذار ينكتب بدون اسم."""
    pairs = [(c.get("src_ip"), c.get("dst_ip")) for c in conns if c.get("dst_ip")]
    if not pairs:
        return {}
    oldest = min((c.get("ts") or time.time()) for c in conns)
    try:
        return store.names_for(pairs, oldest - NAME_LOOKBACK_SECONDS)
    except Exception as error:  # noqa: BLE001
        print(f"WARNING: site name lookup failed: {error}", flush=True)
        return {}


# ========== كشف هجمات الشبكة ==========
def analyze_connections(connections):
    df = pd.DataFrame(connections)
    scores, types, unknown, X = model_score(df)
    baseline = BASELINE["model"]
    anomaly = baseline.anomaly_scores(df) if baseline is not None else [None] * len(df)
    store = storage.get_store()
    muted = store.muted_signatures()
    # اسم الموقع لكل اتصال ممكن يطلع إنذار، باستعلام واحد للدفعة (من dns.log/ssl.log عبر /sites/batch)
    # + الاتصالات اللي ما انرد عليها: مراقب السلوك ما يحسب عنوان سأل الجهاز DNS عن اسمه كهدف فحص
    suspect = [i for i, c in enumerate(connections) if c.get("dst_ip") and (
        scores[i] >= BLOCK_THRESHOLD or (anomaly[i] is not None and anomaly[i] >= baseline.threshold)
        or c["dst_pkts"] <= 0)]
    names = _names_for([connections[i] for i in suspect], store)
    for i in suspect:  # ماكو اسم = نتذكر هالشي هم، حتى ما نسأل القاعدة مرة ثانية لنفس الاتصال
        names.setdefault((connections[i].get("src_ip"), connections[i].get("dst_ip")), None)
    results = []
    for i, conn in enumerate(connections):
        attack_probability = float(scores[i])
        METRICS.observe_score(attack_probability)
        tier = model_tier(attack_probability)
        ml_attack = tier == "block"  # المنطقة الرمادية وحدها ما ترفع إنذار
        if tier == "review":
            log_gray_zone(conn, attack_probability, types[i], X.iloc[i].to_dict())
        behavior = None
        if conn.get("src_ip") and conn.get("ts") is not None:
            resolved = names.get((conn["src_ip"], conn.get("dst_ip")))
            named = bool(resolved and resolved["source"] == "dns")
            behavior = monitor.update(conn["src_ip"], conn.get("dst_ip") or "?", conn["dst_port"], conn["ts"],
                                      conn["dst_pkts"] > 0, named=named,
                                      known=named and site_risk.first_party(resolved["domain"]))
        intel = INTEL.match_ip(conn.get("src_ip"), conn.get("dst_ip"))
        signature = SIGNATURES.match(conn.get("src_ip"), conn.get("dst_ip"), conn.get("ts"), muted)
        anomalous = None if anomaly[i] is None else bool(anomaly[i] >= baseline.threshold)
        severity = network_baseline.fuse(ml_attack, anomalous, behavior, intel, signature)
        confirmed = bool(behavior or intel or signature)
        key = (conn.get("src_ip"), conn.get("dst_ip"))
        if severity != "none" and key not in names and conn.get("dst_ip"):
            names.update(_names_for([conn], store))  # إنذار من السلوك او القوائم بس: نجيب اسمه هسه
            names.setdefault(key, None)
        site = names.get(key)
        # تخمين الموديل لوحده على خدمة Apple/Google/Microsoft نفسها = غالباً إنذار كاذب (ترافيك الموبايل العادي).
        # بس اذا الاسم من جواب DNS: الاسم بـ TLS (SNI) البرنامج الخبيث يقدر يكتب بيه apple.com وهو رايح لمكان ثاني
        trusted_site = bool(site and site["source"] == "dns" and site_risk.first_party(site["domain"]))
        if severity == "medium" and not confirmed and trusted_site:
            severity = "low"
        # فترة التعلّم: نخزن بس الاتصالات اللي ما شك بيها اي شي، حتى المهاجم الموجود من قبل ما ينحسب "طبيعي"
        if BASELINE["learning"] and tier == "allow" and not (behavior or intel or signature):
            store.add_baseline_sample(conn, "learning")
        if intel:
            prediction = "threat_intel_match"
        elif signature:
            prediction = "signature_match"
        elif behavior:
            prediction = behavior["behavior"]
        elif severity in ("medium", "high"):
            prediction = types[i] if ml_attack else "unknown_anomaly"
        else:
            prediction = "normal"
        is_attack = severity in ("medium", "high")
        decision = "block" if is_attack else "review" if tier == "review" else "allow"
        result = {
            "prediction": prediction,
            "attack_probability": f"{attack_probability * 100:.2f}%",
            "is_attack": is_attack,
            # decision = حكم السياسة · action = اللي يطبّقه الـ WAF/firewall (بوضع monitor ما نحظر شي)
            "decision": decision,
            "action": "block" if decision == "block" and ENFORCEMENT_MODE == "strict" else "allow",
            "enforcement_mode": ENFORCEMENT_MODE,
            # high: دليل مؤكد او الموديل والـ baseline متفقين · medium: دليل واحد · low: الموديل يشك بس الاتصال
            # يشبه ترافيك الشبكة المعتاد (غالباً إنذار كاذب)
            "severity": severity,
            "behavior_alert": behavior,
            "threat_intel": intel or None,
            "signature": signature,
            "baseline": None if anomalous is None else {"anomalous": anomalous, "score": round(float(anomaly[i]), 4)},
            "domain": site["domain"] if site else None,
            # confirmed = دليل مؤكد (قائمة خبيثة، توقيع، سلوك) · guess = تخمين الموديل او خط الأساس بس
            "evidence": "confirmed" if confirmed else "guess" if severity != "none" else None,
        }
        if severity == "low" and trusted_site and ml_attack:
            result["note"] = f"تخمين الموديل لوحده على {site['domain']}: خدمة معروفة، فانحسب منخفض"
        if unknown[i]:
            result["unknown_values"] = unknown[i]
            result["warning"] = "بعض القيم ما شافها الموديل وقت التدريب — النتيجة ممكن تكون أقل دقة"
        METRICS.inc("fog_network_predictions_total", {"severity": severity})
        if severity in ("medium", "high") or (severity == "low" and RECORD_LOW):
            result.update(store.record_alert(
                "network", prediction, severity, conn.get("src_ip") or "unknown",
                {"dst_ip": conn.get("dst_ip"), "dst_port": conn["dst_port"],
                 "attack_probability": round(attack_probability, 4), "behavior": behavior, "threat_intel": intel,
                 "signature": signature, "baseline": result["baseline"], "domain": result["domain"],
                 "domain_source": site["source"] if site else None, "evidence": result["evidence"],
                 "connection": conn},
                ts=conn.get("ts"), domain=result["domain"]))
        results.append(result)
    return results


@app.post("/predict")
def predict(data: ConnectionData, user=Depends(require("analyst"))):
    return analyze_connections([data.model_dump()])[0]


@app.post("/predict/batch")
def predict_batch(data: Batch, user=Depends(require("analyst"))):
    """لجامع سجلات Zeek (zeek_collector.py): لحد 1000 اتصال بطلب واحد."""
    results = analyze_connections([c.model_dump() for c in data.connections])
    return {"count": len(results), "alerts": sum(r["is_attack"] for r in results),
            "review": sum(r["decision"] == "review" for r in results),
            "results": [r for r in results if r["severity"] != "none" or r["decision"] == "review"]}


class SignatureAlert(BaseModel):
    """إنذار Suricata بعد ما يحوّله suricata_collector.py (signatures.parse_eve)."""
    ts: float | None = None
    src_ip: str = Field(max_length=64)
    dst_ip: str | None = Field(default=None, max_length=64)
    src_port: int = 0
    dst_port: int = 0
    proto: str = Field(default="-", max_length=10)
    signature: str = Field(max_length=300)
    signature_id: int = 0
    category: str = Field(default="", max_length=200)
    severity: int = Field(default=3, ge=1, le=3)


class SignatureBatch(BaseModel):
    alerts: list[SignatureAlert] = Field(max_length=MAX_BATCH)


@app.post("/signatures/batch")
def signatures_batch(data: SignatureBatch, user=Depends(require("analyst"))):
    """لجامع Suricata: كل إنذار ينسجل بحادثة الشبكة مال الجهاز، وعنوانه يصير دليل للاتصالات اللي بعده."""
    store = storage.get_store()
    recorded, results, muted, silenced = 0, [], store.muted_signatures(), Counter()
    for a in data.alerts:
        alert = a.model_dump()
        # الأدمن سكّت هذي القاعدة لهذا الجهاز: لا إنذار ولا دليل على باقي اتصالاته، بس نعدّها
        if (alert["src_ip"], alert["signature"]) in muted:
            silenced[(alert["src_ip"], alert["signature"])] += 1
            continue
        severity = signatures.SEVERITY[alert["severity"]]
        SIGNATURES.remember(alert)
        METRICS.inc("fog_signature_alerts_total", {"severity": severity})
        if severity == "low" and not RECORD_LOW:
            continue
        kind = f"signature: {alert['signature']}"[:100]
        results.append(store.record_alert("network", kind, severity, alert["src_ip"], {
            "dst_ip": alert["dst_ip"], "dst_port": alert["dst_port"], "proto": alert["proto"],
            "signature": alert["signature"], "signature_id": alert["signature_id"], "category": alert["category"],
            "engine": "suricata"}, ts=alert["ts"]))
        recorded += 1
    for (entity, signature), hits in silenced.items():
        store.count_muted(entity, signature, hits)
    return {"count": len(data.alerts), "recorded": recorded, "muted": sum(silenced.values()), "results": results}


# ========== المواقع اللي تفتحها الأجهزة (site_risk.py) ==========
class SiteVisit(BaseModel):
    """اسم موقع من سجلات Zeek (dns.log query، ssl.log و quic.log server_name، http.log host) يرسله zeek_collector.py."""
    ts: float | None = None
    src_ip: str = Field(max_length=64)
    domain: str = Field(max_length=253)
    source: Literal["dns", "tls", "http", "quic"] = "dns"
    # العنوان اللي راح له الجهاز (جواب DNS او طرف اتصال TLS/HTTP): إنذارات الشبكة تعرف منه اسم الموقع
    ips: list[str] = Field(default_factory=list, max_length=20)
    repeat: bool = False  # نفس زيارة قبل شوية بس عنوان جديد: نحفظ العنوان بس، ما تنحسب زيارة


class SiteBatch(BaseModel):
    visits: list[SiteVisit] = Field(max_length=MAX_BATCH)


def _site_row(row):
    """درجة الخطورة تنحسب من جديد وقت العرض: لو القوائم الخبيثة تحدثت، الموقع القديم يبين خطير هسه.
    ويا اسم التطبيق والموقع الأصلي (cdn.cnn.com -> cnn.com) وهل هو خدمة خلفية."""
    return {**row, **site_risk.assess(row["domain"], INTEL), **site_risk.describe(row["domain"])}


def _group_sites(rows):
    """سطر لكل (جهاز، تطبيق او موقع أصلي): edition.cnn.com و cdn.cnn.com = cnn.com، و i.instagram.com
    و scontent.cdninstagram.com = Instagram. الخطورة = أخطر اسم بالمجموعة، والأسماء تنعرض داخلها."""
    groups = {}
    for r in rows:
        key = (r["src_ip"], r["app"] or r["site"])
        g = groups.get(key)
        if g is None:
            g = groups[key] = {"src_ip": r["src_ip"], "site": r["site"], "app": r["app"], "background": True,
                               "visits": 0, "first_ts": r["first_ts"], "last_ts": r["last_ts"], "risk": "none",
                               "score": -1, "reasons": [], "names": []}
        g["visits"] += r["visits"]
        g["first_ts"], g["last_ts"] = min(g["first_ts"], r["first_ts"]), max(g["last_ts"], r["last_ts"])
        g["background"] = g["background"] and r["background"]
        g["names"].append({"domain": r["domain"], "visits": r["visits"], "risk": r["risk"]})
        if r["score"] > g["score"]:
            g.update(risk=r["risk"], score=r["score"], reasons=r["reasons"])
    out = sorted(groups.values(), key=lambda g: -g["last_ts"])
    for g in out:
        g["names"] = sorted(g["names"], key=lambda n: -n["visits"])[:20]
    return out


@app.post("/sites/batch")
def sites_batch(data: SiteBatch, user=Depends(require("analyst"))):
    """لجامع Zeek: كل اسم ينفحص وينحفظ. الموقع اللي بقائمة خبيثة = إنذار high بحادثة الشبكة مال الجهاز."""
    store = storage.get_store()
    rows, names, flagged = [], [], []
    for v in data.visits:
        domain = site_risk.normalize(v.domain)
        if not domain:
            continue  # عنوان IP، اسم محلي، استعلام عكسي
        ts = v.ts or time.time()
        for ip in v.ips:
            try:
                names.append({"ts": ts, "src_ip": v.src_ip, "ip": str(ipaddress.ip_address(ip)), "domain": domain,
                              "source": v.source})
            except ValueError:
                continue
        if v.repeat:
            continue
        risk = site_risk.assess(domain, INTEL)
        rows.append({"ts": ts, "src_ip": v.src_ip, "domain": domain, "source": v.source, "score": risk["score"]})
        METRICS.inc("fog_site_visits_total", {"risk": risk["risk"]})
        if risk["risk"] == "high":
            flagged.append(store.record_alert("network", "malicious_site", "high", v.src_ip, {
                "domain": domain, "source": v.source, "reasons": risk["reasons"]}, ts=ts, domain=domain))
    store.add_site_visits(rows)
    store.add_ip_names(names)
    return {"count": len(data.visits), "stored": len(rows), "alerts": len(flagged), "results": flagged}


@app.get("/sites")
def list_sites(hours: float = 24, src_ip: str | None = None, risky: bool = False, limit: int = 300,
               group: bool = False, background: bool = True, user=Depends(require("viewer"))):
    """المواقع اللي فتحها كل جهاز خلال آخر hours ساعة. risky=true: بس اللي بيها علامة خطورة (low وفوك).
    group=true: سطر لكل تطبيق او موقع أصلي. background=false: يخفي خدمات الآيفون والإعلانات والـ CDN،
    الا إذا بيها خطورة (الإخفاء للعرض بس، الفحص والإنذار يبقون على كل اسم)."""
    since = time.time() - min(max(hours, 0.1), 24 * 90) * 3600
    limit = min(max(limit, 1), 2000)
    store = storage.get_store()
    # التجميع يقلّل الأسطر، فنجيب اكثر حتى يبقى عدد زين بعد الجمع والإخفاء
    rows = [_site_row(s) for s in store.list_sites(since, src_ip=src_ip or None, min_score=20 if risky else 0,
                                                   limit=2000 if group or not background else limit)]
    sites = _group_sites(rows) if group else rows
    if not background:
        sites = [s for s in sites if not s["background"] or s["risk"] != "none"]
    return {"since": since, "devices": store.site_devices(since), "sites": sites[:limit]}


@app.get("/changes")
def changes(user=Depends(require("viewer"))):
    """رقمين بس (آخر إنذار وآخر زيارة موقع): اللوحة تسأل كل ثانيتين وتحدّث نفسها لما يتغيرون."""
    return storage.get_store().latest_ids()


@app.get("/sites/check")
def check_site(domain: str, user=Depends(require("viewer"))):
    """فحص يدوي لاسم موقع (بدون ما ينحفظ)."""
    name = site_risk.normalize(domain.split("//")[-1].split("/")[0].split(":")[0])
    if not name:
        raise HTTPException(400, "not a public site name (give a name like example.com)")
    return {"domain": name, **site_risk.assess(name, INTEL)}


# ========== الأربع عيون: فحص وتطبيق "إنذار كاذب" للشبكة ==========
def check_network_sample(payload):
    """ترفض العينة اذا تشبه هجوم معروف: الموديل متأكد، عنوان بقائمة خبيثة، او الجهاز عنده حادثة خطيرة مفتوحة."""
    conn = payload["connection"]
    reasons = []
    p = float(model_score(pd.DataFrame([conn]))[0][0])
    if p >= 0.9:
        reasons.append(f"the trained model is {p * 100:.0f}% sure this is an attack")
    if INTEL.match_ip(conn.get("src_ip"), conn.get("dst_ip")):
        reasons.append("an address is on a threat-intel list")
    if SIGNATURES.match(conn.get("src_ip"), conn.get("dst_ip"), conn.get("ts")):
        reasons.append("a Suricata signature fired on this address around that time")
    if conn.get("src_ip") and any(i["entity"] == conn["src_ip"] for i in storage.get_store().list_incidents(
            status="open", source="network", min_severity="high")):
        reasons.append(f"{conn['src_ip']} has an open high-severity incident")
    return {"block": bool(reasons), "reasons": reasons, "attack_probability": round(p, 4)}


management.AUTO_CHECKS["network_false_positive"] = check_network_sample
management.APPLIERS["network_false_positive"] = lambda payload, store: store.add_baseline_sample(
    payload["connection"], "feedback")


# ========== خط الأساس ==========
def open_high_incidents():
    return storage.get_store().list_incidents(status="open", source="network", min_severity="high")


def fit_baseline(force=False):
    """نافذة متحركة: عينات آخر WINDOW_DAYS. يتجمد اذا اكو حادثة خطيرة مفتوحة (حتى ما يتعلّم الهجوم كطبيعي)."""
    store = storage.get_store()
    if open_high_incidents() and not force:
        return None, "frozen: open high-severity network incidents - close them or use force"
    samples = store.baseline_samples(since=time.time() - WINDOW_DAYS * 86400)
    learned = [c for c, origin in samples if origin == "learning"]
    feedback = [c for c, origin in samples if origin == "feedback"]
    feedback = feedback[-max(1, int(len(learned) * FEEDBACK_SHARE)):] if feedback else []
    rows = learned + feedback
    if len(rows) < network_baseline.MIN_SAMPLES:
        return None, (f"need at least {network_baseline.MIN_SAMPLES} samples in the last {WINDOW_DAYS:g} days, "
                      f"have {len(rows)}")
    with BASELINE_LOCK:
        model = network_baseline.Baseline.fit(pd.DataFrame(rows))
        model.save()
        BASELINE["model"], BASELINE["last_fit"] = model, time.time()
    return model, f"learned from {len(learned)} learning + {len(feedback)} approved feedback samples"


def _maintenance():
    """كل ساعة: مدة الاحتفاظ، تنظيف عينات خط الأساس القديمة، وتحديث خط الأساس كل REFIT_HOURS."""
    while True:
        time.sleep(3600)
        try:
            store = storage.get_store()
            store.purge()
            store.prune_baseline(time.time() - 2 * WINDOW_DAYS * 86400)
            applied = management.apply_due_labels(store)  # موافقات admin الوحيد اللي خلص قفلها الزمني
            if applied:
                print(f"time-locked labels applied: {applied}", flush=True)
            drift = METRICS.drift(NETWORK_REF)
            if drift is not None and drift > mlops.PSI_ALERT:
                notifier.notify("model_drift", f"network traffic drifted from training data (PSI {drift:.2f} > "
                                f"{mlops.PSI_ALERT}): review alerts and consider retraining", {"psi": drift})
            due = REFIT_HOURS > 0 and BASELINE["learning"] and (
                BASELINE["last_fit"] is None or time.time() - BASELINE["last_fit"] > REFIT_HOURS * 3600)
            if due:
                _, BASELINE["last_fit_note"] = fit_baseline()
                print(f"baseline auto-refit: {BASELINE['last_fit_note']}", flush=True)
        except Exception as error:
            print(f"WARNING: maintenance failed: {error}", flush=True)
        _refresh_threat_intel()


def _refresh_threat_intel():
    """قوائم التهديدات (abuse.ch, OpenPhish) تتغير كل يوم: بدون تحديث تصير قديمة وما تكشف السيرفرات الجديدة."""
    try:
        results = threat_intel.refresh_if_due(INTEL_REFRESH_HOURS)
    except Exception as error:
        print(f"WARNING: threat-intel refresh failed: {error}", flush=True)
        return
    if results is None:
        return
    failed = {k: v for k, v in results.items() if not isinstance(v, int)}
    print(f"threat-intel refresh: {results}", flush=True)
    if failed:
        notifier.notify("threat_intel_stale", "threat-intel feeds could not be updated; detection uses the old lists "
                        f"(check internet access and write permission on the threat_intel folder): {failed}", failed)


threading.Thread(target=_maintenance, daemon=True, name="fog-maintenance").start()


@app.get("/baseline/status")
def baseline_status(user=Depends(require("viewer"))):
    model = BASELINE["model"]
    return {"loaded": model is not None, "learned_from": getattr(model, "n_samples", 0),
            "learning_mode": BASELINE["learning"], "stored_samples": storage.get_store().count_baseline_samples(),
            "window_days": WINDOW_DAYS, "auto_refit_hours": REFIT_HOURS, "last_fit": BASELINE["last_fit"],
            "last_fit_note": BASELINE["last_fit_note"], "frozen": bool(open_high_incidents()),
            "min_samples": network_baseline.MIN_SAMPLES}


@app.post("/baseline/learning")
def baseline_learning(data: LearningMode, user=Depends(require("admin"))):
    BASELINE["learning"] = data.enabled
    return {"learning_mode": data.enabled}


@app.post("/baseline/fit")
def baseline_fit(data: FitRequest | None = None, user=Depends(require("admin"))):
    model, note = fit_baseline(force=bool(data and data.force))
    if model is None:
        raise HTTPException(409 if note.startswith("frozen") else 400, note)
    BASELINE["last_fit_note"] = note
    return {"learned_from": model.n_samples, "threshold": round(model.threshold, 4), "note": note}


@app.get("/threat-intel/status")
def threat_intel_status(user=Depends(require("viewer"))):
    INTEL.reload()
    return INTEL.stats()


# ========== المحادثة المحمية ==========
@app.post("/chat")
def chat(data: ChatRequest, user=Depends(require("analyst"))):
    history = [{"role": item.role, "content": item.content} for item in data.history]
    result = guarded_chat(data.message, history, ask_ollama, PROTECTED_SECRETS, scope=SCOPE.get())
    METRICS.inc("fog_guard_chats_total", {"blocked": str(result["blocked"]).lower(),
                                          "off_topic": str(bool(result.get("off_topic"))).lower()})
    # برة الموضوع مو هجوم: رفض مهذب بدون إنذار امني (لو كان هجوم، الحارس قبله كان حظره وسجّله)
    if result["blocked"] and not result.get("off_topic"):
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
    result = scan(data.prompt)
    METRICS.inc("fog_guard_scans_total", {"verdict": result["verdict"]})
    scope = SCOPE.get()
    if scope is not None:
        result["scope"] = scope.check(data.prompt)
    return result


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


# ========== المراقبة ==========
@app.get("/metrics", response_class=PlainTextResponse)
def metrics(user=Depends(require("viewer"))):
    """Prometheus: حط مفتاح viewer بـ bearer_token بإعدادات scrape."""
    return METRICS.render(NETWORK_REF)


# ========== الواجهات ==========
app.mount("/static", StaticFiles(directory=os.path.join(HERE, "ui")), name="static")


@app.get("/ui")
def ui():
    return FileResponse(os.path.join(HERE, "ui", "index.html"))


@app.get("/soc")
def soc():
    return FileResponse(os.path.join(HERE, "ui", "soc.html"))


# ========== نقطة فحص بسيطة ==========
@app.get("/")
def home():
    return {"status": "Server is running ✅", "ui": "/ui", "soc": "/soc", "secrets_configured": bool(PROTECTED_SECRETS),
            "baseline_loaded": BASELINE["model"] is not None}


def _redis_ping():
    import redis
    client = redis.Redis.from_url(os.environ["FOG_REDIS_URL"], socket_connect_timeout=2, socket_timeout=2)
    try:
        client.ping()
    finally:
        client.close()


@app.get("/health")
def health():
    """للـ Docker / Load Balancer: 200 لو القاعدة (و Redis لو منضبط) ترد، و 503 لو لا.
    بدون تفاصيل الخطأ: الـ endpoint مفتوح بدون دخول."""
    checks = {}
    try:
        storage.get_store().ping()
        checks["database"] = "ok"
    except Exception:
        checks["database"] = "down"
    if os.getenv("FOG_REDIS_URL"):
        try:
            _redis_ping()
            checks["redis"] = "ok"
        except Exception:
            checks["redis"] = "down"
    healthy = all(v == "ok" for v in checks.values())
    return JSONResponse({"status": "ok" if healthy else "unhealthy", "checks": checks},
                        status_code=200 if healthy else 503)
