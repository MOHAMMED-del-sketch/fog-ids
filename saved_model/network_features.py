# -*- coding: utf-8 -*-
"""
ميزات موديل الشبكة. يستخدمها التدريب والـ API، فلازم تبقى نفسها بالاثنين.

من وجهة نظر المهاجم:
- src_port رقم عشوائي يختاره نظام التشغيل، والموديل القديم كان يعتمد عليه (ثالث أهم ميزة) فتعلّم أرقام المختبر.
- حقول DNS/HTTP/SSL (مثل user agent و uri) يكتبها المهاجم بنفسه، وما تتوفر بالترافيك المشفر او بسجلات conn فقط.
لذلك نستخدم سلوك الاتصال فقط: الحجم، عدد الحزم، المدة، حالة الاتصال، والنسب بينها.
"""
import numpy as np
import pandas as pd

CATEGORICAL = ["proto", "service", "conn_state"]
NUMERIC = ["dst_port", "duration", "src_bytes", "dst_bytes", "missed_bytes",
           "src_pkts", "src_ip_bytes", "dst_pkts", "dst_ip_bytes"]
ENGINEERED = ["bytes_ratio", "pkts_ratio", "src_bytes_per_pkt", "dst_bytes_per_pkt", "pkts_per_sec", "no_reply"]
FEATURES = CATEGORICAL + NUMERIC + ENGINEERED


def build_features(df):
    X = pd.DataFrame(index=df.index)
    for c in CATEGORICAL:
        X[c] = df[c].astype(str).replace({"": "-", "nan": "-"})
    for c in NUMERIC:
        X[c] = pd.to_numeric(df[c].replace("-", 0), errors="coerce").fillna(0).astype(float)
    total_pkts = X["src_pkts"] + X["dst_pkts"]
    X["bytes_ratio"] = (X["dst_ip_bytes"] + 1) / (X["src_ip_bytes"] + 1)
    X["pkts_ratio"] = (X["dst_pkts"] + 1) / (X["src_pkts"] + 1)
    X["src_bytes_per_pkt"] = X["src_ip_bytes"] / X["src_pkts"].clip(lower=1)
    X["dst_bytes_per_pkt"] = X["dst_ip_bytes"] / X["dst_pkts"].clip(lower=1)
    X["pkts_per_sec"] = total_pkts / X["duration"].clip(lower=1e-3)
    X["no_reply"] = (X["dst_pkts"] == 0).astype(float)
    return X[FEATURES]


def read_zeek_labeled(path):
    """يقرأ conn.log.labeled من IoT-23 (آخر 3 أعمدة احياناً مفصولة بمسافات بدل tab)."""
    rows, fields = [], None
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            if line.startswith("#fields"):
                fields = line.split()[1:-3] + ["tunnel_parents", "label", "detailed_label"]
            elif not line.startswith("#") and fields:
                cut = len(fields) - 3
                parts = line.rstrip("\n").split("\t")
                parts = parts[:cut] + " ".join(parts[cut:]).split()
                if len(parts) == len(fields):
                    rows.append(parts)
    df = pd.DataFrame(rows, columns=fields)
    return df.rename(columns={
        "id.resp_p": "dst_port", "orig_bytes": "src_bytes", "resp_bytes": "dst_bytes",
        "orig_pkts": "src_pkts", "orig_ip_bytes": "src_ip_bytes", "resp_pkts": "dst_pkts",
        "resp_ip_bytes": "dst_ip_bytes"})


# أسماء IoT-23 -> أسماء الموديل
IOT23_TYPES = {
    "-": "normal",
    "PartOfAHorizontalPortScan": "scanning",
    "DDoS": "ddos",
    "C&C": "c2", "C&C-HeartBeat": "c2", "C&C-Torii": "c2", "C&C-FileDownload": "c2", "FileDownload": "c2",
    "C&C-Mirai": "c2", "C&C-HeartBeat-FileDownload": "c2", "C&C-PartOfAHorizontalPortScan": "c2",
    "Attack": "attack", "Okiru": "c2", "Okiru-Attack": "attack",
}


def iot23_type(row_label, detailed):
    if str(row_label).lower() == "benign":
        return "normal"
    return IOT23_TYPES.get(detailed, "attack")
