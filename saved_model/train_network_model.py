# -*- coding: utf-8 -*-
"""
تدريب موديل كشف هجمات الشبكة على أكثر من مصدر حتى يعمم على شبكات ما شافها.
شغّله: python train_network_model.py

البيانات:
  train_test_network.csv            TON_IoT (10 أنواع)
  network_data/iot23/*.labeled      IoT-23 (Stratosphere Lab): Mirai, Torii, Hakai, Muhstik...
  network_data/iot23_holdout/       IoT-23 سيناريو 1-1: ما يدخل التدريب ابداً، للاختبار النهائي فقط
  network_data/local_normal/*.log   (اختياري) سجلات Zeek conn.log من شبكتك وقت ما تكون نظيفة.
                                    كل شبكة الها شكل ترافيك طبيعي خاص بيها، وبدونها الموديل يعطي
                                    إنذارات كاذبة اكثر بشبكة ما شافها (بتجربتنا: كشف 0.1% -> 37%).

الناتج: network_model_v2.pkl = {"model", "encoder", "threshold", "classes"}
"""
import glob
import os
import time

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import OrdinalEncoder

from analyze_conn_log import read_conn_log
from network_features import CATEGORICAL, build_features, iot23_type, read_zeek_labeled

HERE = os.path.dirname(os.path.abspath(__file__))
PER_CLASS_CAP = 15000  # حتى ما يطغى سيناريو واحد (3-1 فيه 150 ألف port scan)
MAX_FALSE_ALARM = 0.02  # الحد اللي نقبله من الإنذارات الكاذبة على الترافيك السليم


def load_ton():
    df = pd.read_csv(os.path.join(HERE, "train_test_network.csv"))
    df["attack_type"] = df["type"].astype(str)
    df["source"] = "ton"
    return df


def load_iot23(folder):
    frames = []
    for path in sorted(glob.glob(os.path.join(HERE, "network_data", folder, "*.labeled"))):
        df = read_zeek_labeled(path)
        df["attack_type"] = [iot23_type(l, d) for l, d in zip(df["label"], df["detailed_label"])]
        df["source"] = os.path.basename(path).split(".")[0]
        frames.append(df)
    return pd.concat(frames, ignore_index=True)


def load_local_normal():
    paths = glob.glob(os.path.join(HERE, "network_data", "local_normal", "*.log"))
    if not paths:
        return None
    df = pd.concat([read_conn_log(p) for p in paths], ignore_index=True)
    df["attack_type"] = "normal"
    df["source"] = "local"
    print(f"local baseline: {len(df)} normal connections from {len(paths)} files")
    return df


def cap(df):
    shuffled = df.sample(frac=1, random_state=42)
    return shuffled[shuffled.groupby(["source", "attack_type"]).cumcount() < PER_CLASS_CAP]


def fit(df):
    X = build_features(df)
    enc = OrdinalEncoder(handle_unknown="use_encoded_value", unknown_value=-1, encoded_missing_value=-1)
    X[CATEGORICAL] = enc.fit_transform(X[CATEGORICAL])
    model = HistGradientBoostingClassifier(max_iter=300, learning_rate=0.1, class_weight="balanced",
                                           categorical_features=[X.columns.get_loc(c) for c in CATEGORICAL],
                                           random_state=42)
    model.fit(X, df["attack_type"])
    return model, enc


def attack_score(model, enc, df):
    X = build_features(df)
    X[CATEGORICAL] = enc.transform(X[CATEGORICAL])
    proba = model.predict_proba(X)
    normal = list(model.classes_).index("normal")
    return 1 - proba[:, normal], model.classes_[proba.argmax(1)]


def binary_report(name, y_type, score, threshold):
    attack = y_type != "normal"
    flagged = score >= threshold
    rec = (attack & flagged).sum() / max(1, attack.sum())
    fa = (~attack & flagged).sum() / max(1, (~attack).sum())
    print(f"  {name:40} attacks {attack.sum():6} detected {rec*100:5.1f}% | normal {(~attack).sum():6} false alarms {fa*100:5.1f}%")
    return rec, fa


def main():
    t0 = time.time()
    ton = load_ton()
    iot = load_iot23("iot23")
    ton_tr, ton_te = train_test_split(ton, test_size=0.2, random_state=42, stratify=ton["attack_type"])
    ton_tr, ton_val = train_test_split(ton_tr, test_size=0.15, random_state=42, stratify=ton_tr["attack_type"])
    print(f"TON {len(ton)} rows, IoT-23 {len(iot)} rows in {iot['source'].nunique()} scenarios")

    # ===== 1) كل سيناريو IoT-23 يتعلّق مرة: التدريب على الباقي والاختبار عليه =====
    print("\nleave-one-scenario-out (threshold from the TON validation split):")
    for scenario in sorted(iot["source"].unique()):
        train = cap(pd.concat([ton_tr, iot[iot["source"] != scenario]]))
        model, enc = fit(train)
        val_score, _ = attack_score(model, enc, ton_val)
        threshold = np.quantile(val_score[ton_val["attack_type"] == "normal"], 1 - MAX_FALSE_ALARM)
        held = iot[iot["source"] == scenario]
        score, _ = attack_score(model, enc, held)
        binary_report(scenario, held["attack_type"].values, score, threshold)

    # ===== 2) الموديل النهائي =====
    iot_tr, iot_val = train_test_split(iot, test_size=0.15, random_state=42, stratify=iot["attack_type"])
    train_parts, val_parts = [ton_tr, iot_tr], [ton_val, iot_val]
    local = load_local_normal()
    if local is not None:
        local_tr, local_val = train_test_split(local, test_size=0.3, random_state=42)
        train_parts.append(local_tr)
        val_parts.append(local_val)  # الحد ينضبط على ترافيك شبكتك كمان
    model, enc = fit(cap(pd.concat(train_parts)))
    val = pd.concat(val_parts)
    val_score, _ = attack_score(model, enc, val)
    threshold = float(np.quantile(val_score[val["attack_type"] == "normal"], 1 - MAX_FALSE_ALARM))
    print(f"\nfinal threshold (P(attack)) = {threshold:.3f}")

    score, pred = attack_score(model, enc, ton_te)
    print("\nTON test split:")
    binary_report("TON 20% test", ton_te["attack_type"].values, score, threshold)
    print(classification_report(ton_te["attack_type"], pred, digits=3, zero_division=0))

    holdout = load_iot23("iot23_holdout")
    score, pred = attack_score(model, enc, holdout)
    print("IoT-23 holdout scenario (never used for training or threshold):")
    binary_report("CTU-IoT-Malware-Capture-1-1", holdout["attack_type"].values, score, threshold)
    print("  predicted types on its attacks:", pd.Series(pred[holdout["attack_type"].values != "normal"]).value_counts().head(4).to_dict())

    path = os.path.join(HERE, "network_model_v2.pkl")
    joblib.dump({"model": model, "encoder": enc, "threshold": threshold, "classes": list(model.classes_)},
                path, compress=3)
    hold_rec, hold_fa = binary_report("(registry)", holdout["attack_type"].values, score, threshold)
    import mlops
    version = mlops.record("network", path, {"threshold": threshold, "iot23_holdout_recall": round(hold_rec, 4),
                                             "iot23_holdout_false_alarms": round(hold_fa, 4)},
                           ["TON_IoT train_test_network.csv", "IoT-23 network_data/iot23"] +
                           (["local_normal"] if local is not None else []),
                           reference_scores=val_score)  # توزيع الاحتمالات وقت التدريب: مرجع مراقبة الانحراف
    print(f"\nsaved network_model_v2.pkl (registry version {version}) in {time.time() - t0:.0f}s")


if __name__ == "__main__":
    main()
