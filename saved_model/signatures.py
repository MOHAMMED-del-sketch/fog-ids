# -*- coding: utf-8 -*-
"""
طبقة التوقيعات: إنذارات Suricata (eve.json) كدليل للهجمات المعروفة.

موديل الشبكة يتعلم "شكل" الهجوم، فيضعف على شبكة ما شافها. التوقيع (قاعدة مكتوبة لهجوم محدد) ما يهمه شكل
الشبكة: نفس الـ exploit نفس البايتات بأي مكان. فالطبقتين تكملن بعض:
  - إنذار Suricata ينسجل كحادثة شبكة للجهاز نفسه (source="network")، ويا إنذارات الموديل والسلوك.
  - عنوان المصدر ينحفظ FOG_SIGNATURE_WINDOW ثانية (افتراضي 15 دقيقة). أي اتصال منه بهذي الفترة = دليل مؤكد
    (high) مثل القوائم الخبيثة، حتى لو الموديل ما شك بيه.

Suricata severity: 1 = high · 2 = medium · 3 = low. الـ low (اغلبها سياسات مثل "استخدام تورنت") تنسجل بس
اذا FOG_RECORD_LOW=1، وما تنحسب دليل.

الحالة بالذاكرة، وبـ Redis لو FOG_REDIS_URL مضبوط (تتشارك بين الـ workers وتبقى بعد إعادة التشغيل).
"""
import json
import os
import time
from datetime import datetime

SEVERITY = {1: "high", 2: "medium", 3: "low"}
WINDOW_SECONDS = float(os.getenv("FOG_SIGNATURE_WINDOW", "900"))
MAX_TRACKED = 50_000  # حد للذاكرة: مهاجم يزوّر ملايين العناوين ما يستنزفها


INFORMATIONAL = ("ET INFO", "ET POLICY", "ET HUNTING", "GPL INFO", "GPL POLICY", "SURICATA STREAM")


def informational(signature):
    """قواعد معلومة مو هجوم (Emerging Threats تسميها هيج): استخدام VPN، امتداد دومين مشبوه، تطبيق معين..."""
    return str(signature).upper().startswith(INFORMATIONAL)


# أنواع قواعد تنسكت بضغطة وحدة. أي نوع ثاني (برامج خبيثة، استغلال ثغرات، او نوع ما نعرفه) يحتاج تأكيد ثاني
MUTE_WITHOUT_CONFIRM = INFORMATIONAL + ("ET USER_AGENTS", "ET DNS", "ET REMOTE_ACCESS", "ET CHAT", "ET GAMES", "ET P2P")


def dangerous_to_mute(signature, severity):
    return severity == "high" or not str(signature).upper().startswith(MUTE_WITHOUT_CONFIRM)


def _epoch(value):
    """Suricata يكتب 2026-11-29T10:15:02.123456+0300. نرجع ثواني epoch، او None لو الصيغة غريبة."""
    if isinstance(value, (int, float)):
        return float(value)
    if not isinstance(value, str):
        return None
    text = value.strip()
    if len(text) > 5 and text[-5] in "+-" and text[-4:].isdigit():
        text = text[:-2] + ":" + text[-2:]  # +0300 -> +03:00 (fromisoformat القديم ما يقبل بدون :)
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def parse_eve(record):
    """سطر eve.json (نص او dict) -> إنذار بشكل FOG، او None لو مو إنذار (flow، dns، stats...)."""
    if isinstance(record, str):
        record = record.strip()
        if not record.startswith("{"):
            return None
        try:
            record = json.loads(record)
        except ValueError:
            return None
    if not isinstance(record, dict) or record.get("event_type") != "alert":
        return None
    alert = record.get("alert") or {}
    if not record.get("src_ip") or not alert.get("signature"):
        return None
    try:
        level = int(alert.get("severity", 3))
    except (TypeError, ValueError):
        level = 3
    return {
        "ts": _epoch(record.get("timestamp")),
        "src_ip": str(record["src_ip"])[:64],
        "dst_ip": str(record.get("dest_ip") or "")[:64] or None,
        "src_port": int(record.get("src_port") or 0),
        "dst_port": int(record.get("dest_port") or 0),
        "proto": str(record.get("proto") or "-")[:10].lower(),
        "signature": str(alert["signature"])[:300],
        "signature_id": int(alert.get("signature_id") or 0),
        "category": str(alert.get("category") or "")[:200],
        "severity": min(max(level, 1), 3),
    }


class MemoryHits:
    def __init__(self):
        self.hits = {}  # ip -> (ts, signature, severity)

    def add(self, ip, ts, signature, severity):
        old = self.hits.get(ip)
        if old is None or ts >= old[0] or severity < old[2]:
            self.hits[ip] = (ts, signature, severity)
        if len(self.hits) > MAX_TRACKED:
            for k in sorted(self.hits, key=lambda k: self.hits[k][0])[:len(self.hits) - MAX_TRACKED]:
                del self.hits[k]

    def get(self, ip):
        return self.hits.get(ip)


class RedisHits:
    def __init__(self, client, prefix="fog:sig"):
        self.r, self.p = client, prefix

    def add(self, ip, ts, signature, severity):
        self.r.set(f"{self.p}:{ip}", json.dumps([ts, signature, severity]), ex=int(WINDOW_SECONDS * 2) + 60)

    def get(self, ip):
        raw = self.r.get(f"{self.p}:{ip}")
        return tuple(json.loads(raw)) if raw else None


class SignatureEvidence:
    def __init__(self, state=None):
        self.state = state or MemoryHits()

    def remember(self, alert):
        """بس high و medium ينحسبن دليل. الـ low ضوضاء سياسات. والقواعد المعلوماتية (ET INFO، ET POLICY،
        ET HUNTING) تنسجل إنذار لوحدها بس ما تخلي كل اتصالات الجهاز high: قاعدة "موقع .icu" وحدة على الموبايل
        كانت تخلي 800 اتصال (Snapchat، TikTok...) "دليل مؤكد"."""
        if alert["severity"] <= 2 and not informational(alert["signature"]):
            self.state.add(alert["src_ip"], alert["ts"] or time.time(), alert["signature"], alert["severity"])

    def match(self, src_ip, dst_ip, ts=None, muted=()):
        """توقيع حديث على المصدر (او الهدف: جهاز داخلي انضرب بـ exploit ورد على المهاجم)."""
        now = ts if ts is not None else time.time()
        for role, ip in (("source", src_ip), ("destination", dst_ip)):
            hit = self.state.get(ip) if ip else None
            if hit and (ip, hit[1]) in muted:  # انسكت بعد ما انحفظ كدليل
                continue
            # بالاتجاهين: Zeek يكتب وقت بداية الاتصال، و Suricata وقت الحزمة الخبيثة، فالاتصال ممكن يسبق الإنذار
            if hit and abs(now - hit[0]) <= WINDOW_SECONDS:
                return {"ip": ip, "role": role, "signature": hit[1], "severity": SEVERITY[hit[2]],
                        "seconds_ago": round(now - hit[0], 1)}
        return None


def make_evidence():
    import security
    client = security.redis_client()
    return SignatureEvidence(RedisHits(client) if client else MemoryHits())
