# -*- coding: utf-8 -*-
"""
تدريب موديل كشف هجمات الشبكة على أكثر من مصدر حتى يعمم على شبكات ما شافها.
شغّله: python train_network_model.py                 (اضف --local-from-db حتى ياخذ ترافيك شبكتك من فترة التعلّم)

البيانات (شوف DATA.md):
  train_test_network.csv            TON_IoT (10 أنواع)
  network_data/iot23/*.labeled      IoT-23 (Stratosphere Lab): Mirai, Torii, Hakai, Muhstik...
  network_data/iot23_holdout/       IoT-23 سيناريو 1-1: ما يدخل التدريب ابداً، للاختبار النهائي فقط
  network_data/uwf24/*.csv          UWF-ZeekData24: شبكة جامعة حقيقية (Zeek)، تخمين كلمات سر، فحص، وصول اولي...
  network_data/local_normal/*.log   (اختياري) سجلات Zeek conn.log من شبكتك وقت ما تكون نظيفة.
  --local-from-db                   (اختياري) نفس الشي من قاعدة البيانات: اتصالات فترة التعلّم (POST /baseline/learning)
                                    وعينات "إنذار كاذب" اللي وافق عليها admin.

ليش ترافيك شبكتك؟ بتجربة "30% اول من ترافيك شبكة ما شافها الموديل": الإنذار الكاذب نزل من 17.5% الى 4.2%
والكشف من 77.4% الى 71.1% (معدل 7 شبكات IoT-23). الإنذار الكاذب هو اللي يخلي المحللين يتجاهلون النظام.

الناتج: network_model_v2.pkl = {"model", "encoder", "threshold", "classes", "features"}
"""
import argparse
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
from network_features import CATEGORICAL, MODEL_FEATURES, build_features, iot23_type, no_traffic, read_zeek_labeled

HERE = os.path.dirname(os.path.abspath(__file__))
PER_CLASS_CAP = 15000  # حتى ما يطغى سيناريو واحد (3-1 فيه 150 ألف port scan)
MAX_FALSE_ALARM = 0.02  # الحد اللي نقبله من الإنذارات الكاذبة على الترافيك السليم
# أسماء UWF (MITRE ATT&CK tactics) -> أسماء الموديل. الباقي (Initial Access، Persistence...) = attack
UWF_TYPES = {"none": "normal", "Reconnaissance": "scanning", "Credential Access": "password"}
UWF_COLUMNS = {"src_ip_zeek": "src_ip", "dest_ip_zeek": "dst_ip", "src_port_zeek": "src_port",
               "dest_port_zeek": "dst_port", "orig_bytes": "src_bytes", "resp_bytes": "dst_bytes",
               "orig_pkts": "src_pkts", "orig_ip_bytes": "src_ip_bytes", "resp_pkts": "dst_pkts",
               "resp_ip_bytes": "dst_ip_bytes"}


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


def load_uwf():
    paths = sorted(glob.glob(os.path.join(HERE, "network_data", "uwf24", "*.csv")))
    if not paths:
        return None
    # نفس الاتصال ينعاد بأكثر من ملف (Persistence و Privilege Escalation و Defense Evasion نفس الـ 326 اتصال)
    df = pd.concat([pd.read_csv(p, low_memory=False) for p in paths], ignore_index=True).drop_duplicates("uid")
    df = df.rename(columns=UWF_COLUMNS)
    df["service"] = df["service"].fillna("-")
    df["attack_type"] = [UWF_TYPES.get(t, "attack") for t in df["label_tactic"]]
    df["source"] = "uwf"
    return df


def load_local_normal(from_db=False):
    frames = []
    paths = glob.glob(os.path.join(HERE, "network_data", "local_normal", "*.log"))
    if paths:
        frames.append(pd.concat([read_conn_log(p) for p in paths], ignore_index=True))
        print(f"local normal: {len(frames[-1])} connections from {len(paths)} Zeek files")
    if from_db:
        import storage
        rows = [conn for conn, _origin in storage.get_store().baseline_samples()]
        if rows:
            frames.append(pd.DataFrame(rows))
        print(f"local normal: {len(rows)} connections from the database (learning period + approved false positives)")
    if not frames:
        return None
    df = pd.concat(frames, ignore_index=True)
    df["attack_type"] = "normal"
    df["source"] = "local"
    return df


def cap(df):
    shuffled = df.sample(frac=1, random_state=42)
    return shuffled[shuffled.groupby(["source", "attack_type"]).cumcount() < PER_CLASS_CAP]


def features(df):
    return build_features(df)[MODEL_FEATURES].copy()


def fit(df):
    X = features(df)
    enc = OrdinalEncoder(handle_unknown="use_encoded_value", unknown_value=-1, encoded_missing_value=-1)
    X[CATEGORICAL] = enc.fit_transform(X[CATEGORICAL])
    model = HistGradientBoostingClassifier(max_iter=300, learning_rate=0.1, class_weight="balanced",
                                           categorical_features=[X.columns.get_loc(c) for c in CATEGORICAL],
                                           random_state=42)
    model.fit(X, df["attack_type"])
    return model, enc


def attack_score(model, enc, df):
    X = features(df)
    empty = no_traffic(X).values  # نفس الـ API: اتصال بدون حزم ما يطلّع إنذار من الموديل
    X[CATEGORICAL] = enc.transform(X[CATEGORICAL])
    proba = model.predict_proba(X)
    normal = list(model.classes_).index("normal")
    pred = np.where(empty, "normal", model.classes_[proba.argmax(1)])
    return np.where(empty, 0.0, 1 - proba[:, normal]), pred


def threshold_for(model, enc, val):
    score, _ = attack_score(model, enc, val)
    return float(np.quantile(score[val["attack_type"] == "normal"], 1 - MAX_FALSE_ALARM)), score


def binary_report(name, y_type, score, threshold):
    attack = y_type != "normal"
    flagged = score >= threshold
    rec = (attack & flagged).sum() / max(1, attack.sum())
    fa = (~attack & flagged).sum() / max(1, (~attack).sum())
    print(f"  {name:40} attacks {attack.sum():6} detected {rec*100:5.1f}% | normal {(~attack).sum():6} false alarms {fa*100:5.1f}%")
    return rec, fa


def split(df, test_size):
    return train_test_split(df, test_size=test_size, random_state=42, stratify=df["attack_type"])


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--local-from-db", action="store_true", help="add normal traffic learned by this FOG server")
    ap.add_argument("--quick", action="store_true", help="skip the leave-one-out reports (final model only)")
    args = ap.parse_args(argv)
    t0 = time.time()
    ton = load_ton()
    iot = load_iot23("iot23")
    uwf = load_uwf()
    ton_tr, ton_te = split(ton, 0.2)
    ton_tr, ton_val = split(ton_tr, 0.15)
    print(f"TON {len(ton)} rows, IoT-23 {len(iot)} rows in {iot['source'].nunique()} scenarios, "
          f"UWF {0 if uwf is None else len(uwf)} rows")

    if not args.quick:
        # ===== 1) كل سيناريو IoT-23 يتعلّق مرة: التدريب على الباقي والاختبار عليه =====
        print("\nleave-one-scenario-out (threshold from the TON validation split):")
        others = [uwf] if uwf is not None else []
        for scenario in sorted(iot["source"].unique()):
            model, enc = fit(cap(pd.concat([ton_tr, iot[iot["source"] != scenario]] + others)))
            threshold, _ = threshold_for(model, enc, ton_val)
            held = iot[iot["source"] == scenario]
            score, _ = attack_score(model, enc, held)
            binary_report(scenario, held["attack_type"].values, score, threshold)
        # ===== 2) dataset كامل ما شافه: الأصعب، شبكة مختلفة وأنواع هجوم مختلفة =====
        if uwf is not None:
            print("\nleave-one-dataset-out (train on two, test on the third):")
            sets = {"TON": ton, "IoT-23": iot, "UWF": uwf}
            for held_name, held in sets.items():
                parts = [split(d, 0.15) for n, d in sets.items() if n != held_name]
                model, enc = fit(cap(pd.concat([p[0] for p in parts])))
                threshold, _ = threshold_for(model, enc, pd.concat([p[1] for p in parts]))
                score, _ = attack_score(model, enc, held)
                binary_report(f"{held_name} (never seen)", held["attack_type"].values, score, threshold)

    # ===== 3) الموديل النهائي =====
    iot_tr, iot_val = split(iot, 0.15)
    train_parts, val_parts, sources = [ton_tr, iot_tr], [ton_val, iot_val], ["TON_IoT train_test_network.csv",
                                                                               "IoT-23 network_data/iot23"]
    uwf_te = None
    if uwf is not None:
        uwf_tr, uwf_te = split(uwf, 0.2)
        uwf_tr, uwf_val = split(uwf_tr, 0.15)
        train_parts.append(uwf_tr)
        val_parts.append(uwf_val)
        sources.append("UWF-ZeekData24 network_data/uwf24")
    local = load_local_normal(args.local_from_db)
    if local is not None:
        local_tr, local_val = train_test_split(local, test_size=0.3, random_state=42)
        train_parts.append(local_tr)
        val_parts.append(local_val)  # الحد ينضبط على ترافيك شبكتك كمان
        sources.append("local normal traffic")
    model, enc = fit(cap(pd.concat(train_parts)))
    threshold, val_score = threshold_for(model, enc, pd.concat(val_parts))
    print(f"\nfinal threshold (P(attack)) = {threshold:.3f}")

    score, pred = attack_score(model, enc, ton_te)
    print("\nTON test split:")
    binary_report("TON 20% test", ton_te["attack_type"].values, score, threshold)
    print(classification_report(ton_te["attack_type"], pred, digits=3, zero_division=0))
    if uwf_te is not None:
        score, _ = attack_score(model, enc, uwf_te)
        print("UWF test split:")
        binary_report("UWF 20% test", uwf_te["attack_type"].values, score, threshold)

    holdout = load_iot23("iot23_holdout")
    score, pred = attack_score(model, enc, holdout)
    print("IoT-23 holdout scenario (never used for training or threshold):")
    hold_rec, hold_fa = binary_report("CTU-IoT-Malware-Capture-1-1", holdout["attack_type"].values, score, threshold)
    print("  predicted types on its attacks:", pd.Series(pred[holdout["attack_type"].values != "normal"]).value_counts().head(4).to_dict())

    path = os.path.join(HERE, "network_model_v2.pkl")
    joblib.dump({"model": model, "encoder": enc, "threshold": threshold, "classes": list(model.classes_),
                 "features": MODEL_FEATURES}, path, compress=3)
    import mlops
    version = mlops.record("network", path, {"threshold": threshold, "iot23_holdout_recall": round(hold_rec, 4),
                                             "iot23_holdout_false_alarms": round(hold_fa, 4)},
                           sources, reference_scores=val_score,  # توزيع الاحتمالات وقت التدريب: مرجع مراقبة الانحراف
                           notes="behavior features without dst_port; TON + IoT-23 + UWF")
    print(f"\nsaved network_model_v2.pkl (registry version {version}) in {time.time() - t0:.0f}s")


if __name__ == "__main__":
    main()
