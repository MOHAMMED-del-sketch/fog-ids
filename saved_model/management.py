# -*- coding: utf-8 -*-
"""
Endpoints مشتركة بين api.py و phishing_api.py: الإنذارات، الحوادث، رأي المحلل، المستخدمين، سجل التدقيق.

رأي المحلل يرجع للتدريب (feedback loop):
  - إنذار شبكة "false_positive"  -> الاتصال ينضاف لعينات خط الأساس كترافيك طبيعي، فبعد /baseline/fit ما يتكرر
  - إنذار تصيد                   -> الإيميل ينضاف لبلاغات التصيد بالتصنيف الصحيح، ويدخل بالتدريب الجاي
"""
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

import storage
from security import require

router = APIRouter()


class Feedback(BaseModel):
    label: Literal["true_positive", "false_positive"]


class IncidentStatus(BaseModel):
    status: Literal["open", "investigating", "closed"]


class NewUser(BaseModel):
    name: str = Field(min_length=2, max_length=100, pattern=r"^[\w.@-]+$")
    role: Literal["viewer", "analyst", "admin"]


@router.get("/alerts")
def list_alerts(limit: int = 100, source: str | None = None, min_severity: str | None = None,
                incident_id: int | None = None, user=Depends(require("viewer"))):
    if min_severity and min_severity not in storage.SEVERITY_RANK:
        raise HTTPException(400, "min_severity must be none/low/medium/high")
    return storage.get_store().list_alerts(min(limit, 1000), source, min_severity, incident_id)


@router.get("/incidents")
def list_incidents(limit: int = 100, status: str | None = None, user=Depends(require("viewer"))):
    return storage.get_store().list_incidents(min(limit, 1000), status)


@router.post("/incidents/{incident_id}/status")
def set_incident_status(incident_id: int, data: IncidentStatus, user=Depends(require("analyst"))):
    if not storage.get_store().set_incident_status(incident_id, data.status):
        raise HTTPException(404, "incident not found")
    return {"incident_id": incident_id, "status": data.status}


@router.post("/alerts/{alert_id}/feedback")
def alert_feedback(alert_id: int, data: Feedback, user=Depends(require("analyst"))):
    store = storage.get_store()
    alert = store.set_feedback(alert_id, data.label, user["name"])
    if alert is None:
        raise HTTPException(404, "alert not found")
    detail = alert["detail"] or {}
    learned = None
    if alert["source"] == "network" and data.label == "false_positive" and detail.get("connection"):
        store.add_baseline_sample(detail["connection"], "feedback")
        learned = "connection added to the baseline as normal traffic (applies after /baseline/fit)"
    elif alert["source"] == "phishing" and detail.get("body") is not None:
        label = "legit" if data.label == "false_positive" else "phishing"
        store.add_report(user["name"], detail.get("subject", ""), detail["body"], label)
        learned = f"email saved as '{label}' for the next phishing model training"
    return {"alert_id": alert_id, "feedback": data.label, "learned": learned}


@router.get("/users")
def list_users(user=Depends(require("admin"))):
    return storage.get_store().list_users()


@router.post("/users")
def create_user(data: NewUser, user=Depends(require("admin"))):
    try:
        key = storage.get_store().add_user(data.name, data.role)
    except Exception as error:
        raise HTTPException(400, f"could not create user: {type(error).__name__}")
    return {"name": data.name, "role": data.role, "api_key": key,
            "note": "save this key now - it is stored hashed and cannot be shown again"}


@router.post("/users/{name}/disable")
def disable_user(name: str, user=Depends(require("admin"))):
    if not storage.get_store().set_user_active(name, False):
        raise HTTPException(404, "user not found")
    return {"name": name, "active": False}


@router.get("/audit")
def audit(limit: int = 100, user=Depends(require("admin"))):
    return storage.get_store().list_audit(min(limit, 1000))


@router.get("/whoami")
def whoami(user=Depends(require("viewer"))):
    return user
