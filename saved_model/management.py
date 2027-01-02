# -*- coding: utf-8 -*-
"""
Endpoints مشتركة بين api.py و phishing_api.py: الدخول و MFA، المستخدمين، الإنذارات والحوادث، الموافقات، التدقيق.

مبدأ الأربع عيون (maker-checker) ضد تسميم التدريب:
  analyst يقترح "هذا إنذار كاذب" -> فحص آلي -> ينتظر بـ /labels -> admin ثاني (مو نفس الشخص، وبـ MFA) يوافق
  -> بس هسه يدخل خط الأساس او تدريب التصيد. الفحص الآلي يرفض العينة اذا تشبه هجوم معروف
  (الموديل متأكد إنها هجوم، عنوان بقائمة خبيثة، إيميل بيه أدلة تصيد قوية)، والموافقة عليها تحتاج override صريح ينسجل.
"""
import time
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

import os

import fog_crypto
import notifier
import security
import signatures
import storage
from security import require

router = APIRouter()
SINGLE_ADMIN_MODE = os.getenv("FOG_SINGLE_ADMIN_MODE", "") == "1"
MUTE_DAYS = float(os.getenv("FOG_MUTE_DAYS", "30"))  # مدة إسكات قاعدة Suricata لجهاز واحد
TIMELOCK_HOURS = float(os.getenv("FOG_TIMELOCK_HOURS", "24"))
# api.py و phishing_api.py يسجلون هنا الفحص الآلي وتطبيق الموافقة لكل نوع، حتى ما يصير import دائري
AUTO_CHECKS = {}  # kind -> fn(payload) -> {"block": bool, "reasons": [...]}
APPLIERS = {}  # kind -> fn(payload, store)


class Feedback(BaseModel):
    label: Literal["true_positive", "false_positive"]


class BatchFeedback(Feedback):
    alert_ids: list[int] = Field(min_length=1, max_length=500)


class Mute(BaseModel):
    alert_id: int
    confirm: bool = False  # لازم للقواعد الخطيرة (برامج خبيثة، استغلال ثغرات)


class Review(BaseModel):
    override: bool = False  # موافقة رغم إن الفحص الآلي رفض (تنسجل بالتدقيق)


class IncidentStatus(BaseModel):
    status: Literal["open", "investigating", "closed"]


class NewUser(BaseModel):
    name: str = Field(min_length=2, max_length=100, pattern=r"^[\w.@-]+$")
    role: Literal["viewer", "analyst", "admin"]


class TokenRequest(BaseModel):
    code: str | None = Field(default=None, max_length=10)


class Code(BaseModel):
    code: str = Field(max_length=10)


# ========== الدخول و MFA ==========
@router.post("/auth/token")
def auth_token(data: TokenRequest, user=Depends(require("viewer", need_mfa=False))):
    """يبدل مفتاح API طويل العمر بتوكن 15 دقيقة. مع كود TOTP الصحيح، التوكن يفتح عمليات admin."""
    if user["via"] != "api-key":
        raise HTTPException(400, "use your personal API key to get a token")
    store = storage.get_store()
    secret = store.get_user(user["name"])["totp_secret"]
    mfa = False
    if secret:
        attempt = security.mfa_attempt(user["name"])
        if attempt is None:
            raise HTTPException(429, "too many wrong codes - MFA locked for 15 minutes")
        if not fog_crypto.verify_totp(secret, data.code):
            if attempt >= security.MFA_MAX_FAILURES:
                notifier.notify("mfa_locked", f"MFA locked for '{user['name']}' after repeated wrong codes "
                                "(someone may have their API key)", {"name": user["name"]}, user["name"])
            raise HTTPException(401, "wrong or missing authenticator code")
        security.mfa_succeeded(user["name"])
        mfa = True
    token = fog_crypto.issue_token(user["name"], user["role"], mfa, store.security_epoch())
    return {"token": token, "expires_in": fog_crypto.TOKEN_TTL_SECONDS, "mfa": mfa}


@router.post("/auth/mfa/enroll")
def mfa_enroll(user=Depends(require("viewer", need_mfa=False))):
    store = storage.get_store()
    if user["via"] not in ("api-key", "token"):
        raise HTTPException(400, "MFA enrollment is for local users")
    current = store.get_user(user["name"])
    if current["totp_secret"] and not user.get("mfa"):
        # والا اللي سرق المفتاح يسجل جهازه هو بدل جهاز صاحب الحساب
        raise HTTPException(403, "MFA already enrolled: re-enrolling needs a token with MFA")
    secret = fog_crypto.new_totp_secret()
    store.set_setting(f"pending_totp:{user['name']}", fog_crypto.encrypt(secret))
    return {"secret": secret, "otpauth_uri": fog_crypto.totp_uri(secret, user["name"]),
            "next": "add it to your authenticator app, then POST /auth/mfa/confirm with a code"}


@router.post("/auth/mfa/confirm")
def mfa_confirm(data: Code, user=Depends(require("viewer", need_mfa=False))):
    store = storage.get_store()
    pending = store.get_setting(f"pending_totp:{user['name']}")
    if not pending:
        raise HTTPException(400, "start with /auth/mfa/enroll")
    secret = fog_crypto.decrypt(pending)
    if not fog_crypto.verify_totp(secret, data.code):
        raise HTTPException(401, "wrong code")
    store.set_totp(user["name"], secret)
    store.set_setting(f"pending_totp:{user['name']}", "")
    return {"mfa": "enabled"}


@router.post("/keys/rotate")
def rotate_own_key(user=Depends(require("viewer", need_mfa=False))):
    store = storage.get_store()
    if user["via"] not in ("api-key", "token"):
        raise HTTPException(400, "only local users have API keys")
    if store.get_user(user["name"])["totp_secret"] and not user.get("mfa"):
        raise HTTPException(403, "rotating your key needs a token with MFA")
    return {"name": user["name"], "api_key": store.rotate_key(user["name"]),
            "note": "the old key stopped working - save this one now"}


@router.post("/keys/revoke-all")
def revoke_all(user=Depends(require("admin"))):
    """زر الطوارئ عند الشك بتسريب: كل المفاتيح والتوكنات تبطل (عدا اللي ضغط الزر، حتى ما ينقفل النظام)."""
    revoked = storage.get_store().revoke_all_keys(except_name=user["name"])
    notifier.notify("kill_switch", f"{user['name']} revoked all API keys and tokens ({len(revoked)} users)",
                    {"revoked": revoked}, user["name"])
    return {"revoked": revoked, "note": "every other user needs a new key: POST /users/{name}/rotate"}


@router.get("/whoami")
def whoami(user=Depends(require("viewer", need_mfa=False))):
    return user


# ========== المستخدمين ==========
@router.get("/users")
def list_users(user=Depends(require("admin"))):
    return storage.get_store().list_users()


@router.post("/users")
def create_user(data: NewUser, user=Depends(require("admin", allow_bootstrap=True))):
    if user.get("bootstrap") and data.role != "admin":
        raise HTTPException(403, "the bootstrap token can only create the first admin")
    try:
        key = storage.get_store().add_user(data.name, data.role)
    except Exception as error:
        raise HTTPException(400, f"could not create user: {type(error).__name__}")
    if user.get("bootstrap"):
        security.consume_bootstrap()
    if data.role == "admin":
        notifier.notify("admin_created", f"new admin '{data.name}' created by {user['name']}",
                        {"name": data.name, "via": user.get("via")}, user["name"])
    return {"name": data.name, "role": data.role, "api_key": key,
            "note": "save this key now - it is stored hashed and cannot be shown again. "
                    "Admins: enroll MFA next (POST /auth/mfa/enroll)."}


@router.post("/users/{name}/disable")
def disable_user(name: str, user=Depends(require("admin"))):
    if not storage.get_store().set_user_active(name, False):
        raise HTTPException(404, "user not found")
    return {"name": name, "active": False}


@router.post("/users/{name}/rotate")
def rotate_user_key(name: str, user=Depends(require("admin"))):
    key = storage.get_store().rotate_key(name)
    if not key:
        raise HTTPException(404, "user not found")
    return {"name": name, "api_key": key}


# ========== الإنذارات والحوادث ==========
@router.get("/alerts")
def list_alerts(limit: int = 100, source: str | None = None, min_severity: str | None = None,
                incident_id: int | None = None, after_id: int | None = None, user=Depends(require("viewer"))):
    """after_id: بس الإنذارات اللي انكتبت بعد هذا الرقم (اللوحة تسأل عن الجديد فوراً)."""
    if min_severity and min_severity not in storage.SEVERITY_RANK:
        raise HTTPException(400, "min_severity must be none/low/medium/high")
    return storage.get_store().list_alerts(min(limit, 1000), source, min_severity, incident_id, after_id)


@router.get("/incidents")
def list_incidents(limit: int = 100, status: str | None = None, source: str | None = None,
                   user=Depends(require("viewer"))):
    store = storage.get_store()
    rows = store.list_incidents(min(limit, 1000), status, source)
    breakdown = store.incident_breakdown([r["id"] for r in rows])
    return [{**r, **breakdown[r["id"]]} for r in rows]


@router.post("/incidents/{incident_id}/status")
def set_incident_status(incident_id: int, data: IncidentStatus, user=Depends(require("analyst"))):
    if not storage.get_store().set_incident_status(incident_id, data.status):
        raise HTTPException(404, "incident not found")
    return {"incident_id": incident_id, "status": data.status}


def propose(kind, alert_id, payload, user):
    """يدخل التصنيف لقائمة الانتظار بعد الفحص الآلي. ما يأثر على التدريب لحد ما admin ثاني يوافق."""
    # نوع ما عنده فحص بهذي الخدمة (مثلاً تصنيف تصيد انرسل لخدمة الشبكة) = مرفوض، حتى ما يلتف أحد على الفحص
    missing = {"block": True, "reasons": [f"no automatic check for '{kind}' in this service - submit it through "
                                          "the service that owns it"]}
    check = AUTO_CHECKS[kind](payload) if kind in AUTO_CHECKS else missing
    label_id = storage.get_store().propose_label(kind, alert_id, payload, user["name"], check)
    return {"label_id": label_id, "status": "pending_review", "auto_check": check}


@router.post("/alerts/{alert_id}/feedback")
def alert_feedback(alert_id: int, data: Feedback, user=Depends(require("analyst"))):
    store = storage.get_store()
    alert = store.get_alert(alert_id)
    if alert is None:
        raise HTTPException(404, "alert not found")
    result = _propose_feedback(alert, data.label, user)
    store.set_feedback(alert_id, data.label, user["name"])
    return {"alert_id": alert_id, "feedback": data.label, **result}


@router.post("/alerts/feedback/batch")
def alert_feedback_batch(data: BatchFeedback, user=Depends(require("analyst"))):
    """جواب واحد على إنذارات متشابهة (السؤال الفوري باللوحة). ينحفظ على الكل، بس عينة وحدة تروح للمراجعة:
    مئات الاتصالات المتشابهة ما تغرق قائمة الموافقات ولا تاخذ وزن زايد بالتدريب."""
    store = storage.get_store()
    ids = sorted(set(data.alert_ids))
    sample = store.get_alert(ids[-1])
    if sample is None:
        raise HTTPException(404, "alert not found")
    result = _propose_feedback(sample, data.label, user)
    return {"count": store.set_feedback_many(ids, data.label, user["name"]), "feedback": data.label, **result}


def _propose_feedback(alert, label, user):
    """يقترح عينة تدريب إذا الإنذار بيه بيانات تصلح، وإلا الجواب ينحفظ بس."""
    alert_id, detail = alert["id"], alert["detail"] or {}
    if alert["source"] == "network" and label == "false_positive" and detail.get("connection") \
            and not detail.get("signature"):  # "كاذب" هنا حكم على التوقيع (ينسكت بـ /mutes)، مو عينة تدريب للموديل
        return propose("network_false_positive", alert_id, {"connection": detail["connection"]}, user)
    if alert["source"] == "phishing" and detail.get("body") is not None:
        return propose("phishing_label", alert_id, {
            "subject": detail.get("subject", ""), "body": detail["body"],
            "label": "legit" if label == "false_positive" else "phishing"}, user)
    return {"status": "recorded", "note": "this feedback does not change any training data"}


# ========== إسكات قواعد Suricata ==========
# admin وبـ MFA: الإسكات يعمي الكشف عن قاعدة، ومفتاح الجامع نفسه analyst فما لازم يقدر يسويه
@router.get("/mutes")
def list_mutes(user=Depends(require("analyst"))):
    return storage.get_store().list_mutes()


@router.post("/mutes")
def mute_signature(data: Mute, user=Depends(require("admin"))):
    """يسكت توقيع الإنذار لنفس الجهاز بس. الجهاز والتوقيع يجون من الإنذار المحفوظ، مو من الطلب."""
    store = storage.get_store()
    alert = store.get_alert(data.alert_id)
    if alert is None:
        raise HTTPException(404, "alert not found")
    found = (alert["detail"] or {}).get("signature")
    if alert["source"] != "network" or not found:
        raise HTTPException(400, "only Suricata signature alerts can be muted")
    if isinstance(found, dict):  # اتصال انعلّم بسبب توقيع قريب
        entity, signature, severity = found["ip"], found["signature"], found["severity"]
    else:
        entity, signature, severity = alert["entity"], found, alert["severity"]
    dangerous = signatures.dangerous_to_mute(signature, severity)
    if dangerous and not data.confirm:
        raise HTTPException(409, "dangerous rule: send {\"confirm\": true} only if you are sure this is a false alarm")
    mute_id = store.mute_signature(entity, signature, user["name"], MUTE_DAYS)
    notifier.notify("signature_muted", f"{user['name']} muted '{signature}' for {entity} for {MUTE_DAYS:g} days",
                    {"mute_id": mute_id, "entity": entity, "signature": signature, "dangerous": dangerous}, user["name"])
    return {"mute_id": mute_id, "entity": entity, "signature": signature, "days": MUTE_DAYS}


@router.post("/mutes/{mute_id}/cancel")
def cancel_mute(mute_id: int, user=Depends(require("admin"))):
    row = storage.get_store().cancel_mute(mute_id, user["name"])
    if row is None:
        raise HTTPException(404, "no active mute with this id")
    notifier.notify("signature_unmuted", f"{user['name']} unmuted '{row['signature']}' for {row['entity']}",
                    {"mute_id": mute_id}, user["name"])
    return {"mute_id": mute_id, "cancelled": True}


# ========== المراجعة (الأربع عيون) ==========
@router.get("/labels")
def list_labels(status: str | None = "pending", user=Depends(require("analyst"))):
    return storage.get_store().list_labels(status)


# لازم قبل /labels/{label_id}/{decision}: FastAPI يطابق بالترتيب، وإلا "cancel" ينقرا كـ decision
@router.post("/labels/{label_id}/cancel")
def cancel_label(label_id: int, user=Depends(require("admin"))):
    """يلغي موافقة مؤجلة (وضع admin الوحيد) قبل ما تتطبق."""
    if not storage.get_store().review_label(label_id, "cancelled", user["name"], from_status="scheduled"):
        raise HTTPException(404, "no scheduled label with this id")
    notifier.notify("scheduled_approval_cancelled", f"{user['name']} cancelled scheduled label #{label_id}",
                    {"label_id": label_id}, user["name"])
    return {"label_id": label_id, "status": "cancelled"}


@router.post("/labels/{label_id}/{decision}")
def review_label(label_id: int, decision: Literal["approve", "reject"], data: Review | None = None,
                 user=Depends(require("admin"))):
    store = storage.get_store()
    label = store.get_label(label_id)
    if label is None or label["status"] != "pending":
        raise HTTPException(404, "no pending label with this id")
    override = bool(decision == "approve" and data and data.override)
    if decision == "approve" and (label["auto_check"] or {}).get("block") and not override:
        raise HTTPException(409, {"message": "automatic check rejected this sample; send {\"override\": true} "
                                             "only if you are sure", "auto_check": label["auto_check"]})
    own = label["proposed_by"] == user["name"]
    if own and decision == "approve":
        if not SINGLE_ADMIN_MODE:
            raise HTTPException(403, "four-eyes rule: someone else must review your own proposal "
                                     "(organisations with one admin: FOG_SINGLE_ADMIN_MODE=1)")
        # admin وحيد: الموافقة تتأجل بقفل زمني وتنبيه فوري. لو حسابه مسروق، صاحبه يلحق يلغيها
        apply_after = time.time() + TIMELOCK_HOURS * 3600
        if not store.review_label(label_id, "scheduled", user["name"], apply_after=apply_after):
            raise HTTPException(409, "already reviewed")
        notifier.notify("single_admin_approval", f"{user['name']} approved their own training label #{label_id}; "
                        f"it applies in {TIMELOCK_HOURS:g}h unless cancelled (POST /labels/{label_id}/cancel)",
                        {"label_id": label_id, "kind": label["kind"], "override": override}, user["name"])
        return {"label_id": label_id, "status": "scheduled", "apply_after": apply_after, "overridden": override}
    if not store.review_label(label_id, "approved" if decision == "approve" else "rejected", user["name"]):
        raise HTTPException(409, "already reviewed")
    if decision == "approve":
        APPLIERS[label["kind"]](label["payload"], store)
    if override:
        notifier.notify("override_approval", f"{user['name']} approved label #{label_id} although the automatic "
                        "check rejected it", {"label_id": label_id, "auto_check": label["auto_check"]}, user["name"])
    return {"label_id": label_id, "status": "approved" if decision == "approve" else "rejected", "overridden": override}


def apply_due_labels(store):
    """تنطلب من الصيانة الدورية: يطبق الموافقات المؤجلة اللي خلص قفلها."""
    applied = []
    for label in store.due_labels():
        if label["kind"] in APPLIERS and store.review_label(label["id"], "approved", label["reviewed_by"],
                                                            from_status="scheduled"):
            APPLIERS[label["kind"]](label["payload"], store)
            applied.append(label["id"])
    return applied


# ========== التدقيق والاحتفاظ ==========
@router.get("/audit")
def audit(limit: int = 100, user=Depends(require("admin"))):
    security.flush_audit()
    return storage.get_store().list_audit(min(limit, 1000))


@router.get("/audit/verify")
def audit_verify(user=Depends(require("admin"))):
    security.flush_audit()
    result = storage.get_store().verify_audit()
    if not result["ok"]:
        notifier.notify("audit_tampering", f"audit log integrity check FAILED at row {result['broken_at_id']}",
                        result, user["name"])
    return result


@router.get("/security/events")
def security_events(user=Depends(require("admin"))):
    """آخر التنبيهات الأمنية بهذي العملية (السجل الكامل بالتدقيق: security:*)."""
    return list(reversed(notifier.SENT))


@router.post("/retention/purge")
def retention_purge(user=Depends(require("admin"))):
    return {"retention_days": storage.RETENTION_DAYS, **storage.get_store().purge(), "at": time.time()}


def _apply_report(payload, store):
    store.add_report(payload.get("reporter", "review"), payload.get("subject", ""), payload["body"], payload["label"])


APPLIERS["phishing_label"] = _apply_report
