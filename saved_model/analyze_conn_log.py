# -*- coding: utf-8 -*-
"""
يحلل سجل Zeek (conn.log) كامل بالطبقتين: موديل الشبكة + مراقب سلوك الأجهزة.
هذا الاستخدام الحقيقي لجهاز الـ Fog: Zeek يكتب السجل وهذا السكربت يقرأه.

شغّله:
    python analyze_conn_log.py path\\to\\conn.log
لو السجل فيه تصنيفات (مثل IoT-23 conn.log.labeled) يطبع الدقة كمان.
"""
import argparse
import os
import sys

import joblib
import pandas as pd

from host_monitor import HostMonitor
from network_features import CATEGORICAL, MODEL_FEATURES, build_features, iot23_type, no_traffic, read_zeek_labeled

HERE = os.path.dirname(os.path.abspath(__file__))


def read_conn_log(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        labeled = any("label" in line for line in f if line.startswith("#fields"))
    if labeled:
        return read_zeek_labeled(path)
    rows, fields = [], None
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            if line.startswith("#fields"):
                fields = line.split()[1:]
            elif not line.startswith("#") and fields:
                parts = line.rstrip("\n").split("\t")
                if len(parts) == len(fields):
                    rows.append(parts)
    return pd.DataFrame(rows, columns=fields).rename(columns={
        "id.resp_p": "dst_port", "orig_bytes": "src_bytes", "resp_bytes": "dst_bytes",
        "orig_pkts": "src_pkts", "orig_ip_bytes": "src_ip_bytes", "resp_pkts": "dst_pkts",
        "resp_ip_bytes": "dst_ip_bytes"})


def analyze(df):
    bundle = joblib.load(os.path.join(HERE, "network_model_v2.pkl"))
    X = build_features(df)[MODEL_FEATURES]
    empty = no_traffic(X).values
    X[CATEGORICAL] = bundle["encoder"].transform(X[CATEGORICAL])
    proba = bundle["model"].predict_proba(X)
    normal = list(bundle["model"].classes_).index("normal")
    df["ml_alert"] = ((1 - proba[:, normal]) >= bundle["threshold"]) & ~empty

    df["ts"] = pd.to_numeric(df["ts"], errors="coerce")
    df = df.sort_values("ts")
    monitor = HostMonitor()
    behaviors = []
    for src, dst, port, ts, pkts in zip(df["id.orig_h"], df["id.resp_h"], df["dst_port"], df["ts"], df["dst_pkts"]):
        alert = monitor.update(src, dst, port, ts, pkts not in ("0", "-"))
        behaviors.append(alert["behavior"] if alert else None)
    df["behavior"] = behaviors
    df["alert"] = df["ml_alert"] | df["behavior"].notna()
    df["severity"] = ["high" if b else "medium" if m else "none" for b, m in zip(df["behavior"], df["ml_alert"])]
    return df


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser()
    ap.add_argument("conn_log")
    args = ap.parse_args()
    df = analyze(read_conn_log(args.conn_log))
    print(f"connections: {len(df)}   alerts: {df['alert'].sum()} ({df['alert'].mean()*100:.1f}%)")
    print("severity:", df["severity"].value_counts().to_dict(), " (high = سلوك مؤكد، medium = الموديل لوحده)")
    print("behavior alerts:", df["behavior"].value_counts().to_dict())
    top = df[df["alert"]].groupby("id.orig_h").size().sort_values(ascending=False).head(5)
    print("top alerting hosts:", top.to_dict())
    if "label" in df:
        df["type"] = [iot23_type(l, d) for l, d in zip(df["label"], df["detailed_label"])]
        print("\nper labeled type (alerted %):  ML only | behavior only | combined")
        for t, g in df.groupby("type"):
            print(f"  {t:10} n={len(g):7}  {g['ml_alert'].mean()*100:5.1f}% | {g['behavior'].notna().mean()*100:5.1f}% | {g['alert'].mean()*100:5.1f}%")


if __name__ == "__main__":
    main()
