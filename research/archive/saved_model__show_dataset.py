# -*- coding: utf-8 -*-
"""
يعرض تفاصيل الداتاست: عدد السجلات، الأعمدة، أنواع الهجمات وأعدادها.
شغّله: run_dataset.bat  أو  python show_dataset.py
"""
import pandas as pd, os

HERE = os.path.dirname(os.path.abspath(__file__))
CANDIDATES = [
    os.path.join(HERE, "train_test_network.csv"),
    os.path.join(os.path.expanduser("~"), "Downloads", "train_test_network.csv"),
]
CSV = next((p for p in CANDIDATES if os.path.exists(p)), None)
if CSV is None:
    print("ERROR: ما لكيت train_test_network.csv")
    input("اضغط Enter..."); raise SystemExit

df = pd.read_csv(CSV)

print("=" * 50)
print(f"  عدد السجلات الكلي  : {len(df):,}")
print(f"  عدد الأعمدة       : {df.shape[1]}")
print("=" * 50)

print("\nأسماء كل الأعمدة (الخصائص):")
for i, col in enumerate(df.columns, 1):
    print(f"  {i:>2}. {col}")

print("\n" + "=" * 50)
print("  أنواع الهجمات وأعدادها:")
print("-" * 50)
vc = df["type"].value_counts()
for name, cnt in vc.items():
    print(f"  {name:<14} {cnt:>8,}  ({cnt/len(df)*100:4.1f}%)")
print("-" * 50)
print(f"  عدد الأنواع     : {df['type'].nunique()}")

attacks = (df['type'] != 'normal').sum()
normal = (df['type'] == 'normal').sum()
print(f"\n  إجمالي الهجمات  : {attacks:,}")
print(f"  إجمالي الطبيعي  : {normal:,}")
print("=" * 50)
input("\nاضغط Enter للخروج...")
