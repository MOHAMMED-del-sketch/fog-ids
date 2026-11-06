# -*- coding: utf-8 -*-
"""
اختبار الموديل على بيانات ما شافها (held-out test).
شغّله: run_test.bat  أو  python test_model.py
يحتاج: model_type.pkl, encoders.pkl, feature_columns.pkl  (بنفس المجلد)
       وملف البيانات train_test_network.csv
"""
import pandas as pd, numpy as np, joblib, time, os
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix

HERE = os.path.dirname(os.path.abspath(__file__))
# دوّر على ملف البيانات: بنفس المجلد أول، وإلا بمجلد Downloads
CANDIDATES = [
    os.path.join(HERE, "train_test_network.csv"),
    os.path.join(os.path.expanduser("~"), "Downloads", "train_test_network.csv"),
]
CSV = next((p for p in CANDIDATES if os.path.exists(p)), None)
if CSV is None:
    print("ERROR: ما لكيت train_test_network.csv - حطه بنفس المجلد")
    input("اضغط Enter..."); raise SystemExit

print("تحميل الموديل والبيانات...")
model = joblib.load(os.path.join(HERE, "model_type.pkl"))
encoders = joblib.load(os.path.join(HERE, "encoders.pkl"))
feature_columns = joblib.load(os.path.join(HERE, "feature_columns.pkl"))
df = pd.read_csv(CSV)
print(f"عدد السجلات الكلي: {len(df)}")

y = df['type'].astype(str)
X = df.drop(columns=[c for c in ['label','type','src_ip','dst_ip'] if c in df.columns])
for col, le in encoders.items():
    if col in X.columns:
        X[col] = X[col].astype(str).apply(lambda v: v if v in le.classes_ else le.classes_[0])
        X[col] = le.transform(X[col])
X = X[feature_columns]

# 20% بيانات اختبار ما دخلت التدريب (نفس seed=42)
Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
print(f"بيانات الاختبار: {len(Xte)} سجل\n")

t0 = time.perf_counter()
pred = model.predict(Xte)
ms = (time.perf_counter() - t0) / len(Xte) * 1000

acc = accuracy_score(yte, pred)
yb = (yte != 'normal').astype(int)
pb = (pd.Series(pred, index=yte.index) != 'normal').astype(int)
cm = confusion_matrix(yb, pb)

print("=" * 45)
print(f"  الدقة الكلية (10 انواع):   {acc*100:.2f}%")
print(f"  الدقة الثنائية (هجوم/طبيعي): {accuracy_score(yb,pb)*100:.2f}%")
print(f"  زمن الفحص للسجل:           {ms:.4f} ms")
print("=" * 45)
print(f"\nمصفوفة الالتباس (Confusion Matrix):")
print(f"                  توقع:طبيعي   توقع:هجوم")
print(f"  فعلي: طبيعي        {cm[0][0]:<10}  {cm[0][1]}")
print(f"  فعلي: هجوم         {cm[1][0]:<10}  {cm[1][1]}")
print(f"\nتقرير مفصل لكل نوع:\n")
print(classification_report(yte, pred, zero_division=0))
input("\nاضغط Enter للخروج...")
