# -*- coding: utf-8 -*-
"""
تدريب موديل كشف التصيد بالعربي والإنكليزي.
شغّله: python train_phishing_model.py

البيانات (بمجلد data):
  en/  Kaggle: naserabdullahalam/phishing-email-dataset (CEAS, Enron, Ling, Nazario, Nigerian Fraud, SpamAssassin)
  sms/ Kaggle: uciml/sms-spam-collection-dataset، رسائل قصيرة؛ بدونها كل رسالة إنكليزية قصيرة تطلع تصيد
       لأن الإيميلات السليمة بباقي البيانات طويلة
  ar/  Kaggle: bacartaleb/arabic-phishing-and-legitimate-emails (MIT)
       GitHub: tasmco/smishing-dataset (رسائل SMS احتيال/سليمة)

موديلين: واحد للإنكليزي وواحد للعربي، لأن العربي بياناته قليلة جداً مقارنة بالإنكليزي.
الناتج: phishing_model_v3.pkl = {"en": pipeline, "ar": pipeline}
"""
import glob
import os
import time

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline, make_union

from text_utils import clean_text, is_arabic

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data")


def load_english():
    frames = []
    for path in sorted(glob.glob(os.path.join(DATA, "en", "*.csv"))):
        df = pd.read_csv(path)
        df["text"] = df["subject"].fillna("").astype(str) + " " + df["body"].fillna("").astype(str)
        df["source"] = os.path.splitext(os.path.basename(path))[0]
        frames.append(df[["text", "label", "source"]])
    sms = pd.read_csv(os.path.join(DATA, "sms", "uci_sms_spam.csv"), encoding="latin-1")
    frames.append(pd.DataFrame({"text": sms["v2"].astype(str), "label": (sms["v1"] == "spam").astype(int),
                                "source": "uci_sms"}))
    df = pd.concat(frames, ignore_index=True)
    return df.drop_duplicates("text")


def load_arabic():
    k = pd.read_excel(os.path.join(DATA, "ar", "kaggle_arabic_phishing_emails.xlsx"))
    k = pd.DataFrame({"text": k.iloc[:, 1].astype(str),
                      "label": k.iloc[:, 2].astype(str).str.startswith("Phish").astype(int),
                      "source": "kaggle_ar"})
    train = pd.read_csv(os.path.join(DATA, "ar", "tasmco_smishing_train.csv")).assign(source="tasmco")
    test = pd.read_csv(os.path.join(DATA, "ar", "tasmco_smishing_test.csv")).assign(source="tasmco")
    return k.drop_duplicates("text"), train, test


def load_reports():
    """بلاغات الموظفين ورأي المحلل (من /report و /alerts/{id}/feedback) بقاعدة البيانات."""
    import sys
    sys.path.insert(0, os.path.dirname(HERE))
    try:
        import storage
        rows = storage.get_store().list_reports(limit=1_000_000)
    except Exception as error:
        print(f"no reports loaded: {error}")
        return pd.DataFrame(columns=["text", "label", "source"])
    df = pd.DataFrame({"text": [f"{r['subject']} {r['body']}" for r in rows],
                       "label": [int(r["label"] == "phishing") for r in rows], "source": "reports"})
    print(f"reports from users/analysts: {len(df)}")
    return df


def english_model():
    return make_pipeline(
        make_union(
            TfidfVectorizer(ngram_range=(1, 2), min_df=3, max_features=200000, sublinear_tf=True),
            TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=5, max_features=200000, sublinear_tf=True),
        ),
        LogisticRegression(C=10, max_iter=3000),
    )


def arabic_model():
    # char n-grams تتحمل اختلاف اللهجات والإملاء وبادئات الكلمات العربية
    return make_pipeline(
        TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), min_df=2, sublinear_tf=True),
        LogisticRegression(C=10, class_weight="balanced", max_iter=3000),
    )


def report(name, y_true, y_pred):
    print(f"\n--- {name} ({len(y_true)} rows) ---")
    print(classification_report(y_true, y_pred, digits=3, zero_division=0))


def main():
    t0 = time.time()
    en = load_english()
    en["clean"] = en["text"].map(clean_text)
    ar_k, ar_train, ar_test = load_arabic()
    for df in (ar_k, ar_train, ar_test):
        df["clean"] = df["text"].map(clean_text)
    print(f"english: {len(en)} rows, arabic: {len(ar_k)} kaggle + {len(ar_train)}/{len(ar_test)} tasmco")

    # ===== الإنكليزي: اختبار عشوائي 20% =====
    en_tr, en_te = train_test_split(en, test_size=0.2, random_state=42, stratify=en["label"])
    en_model = english_model().fit(en_tr["clean"], en_tr["label"])
    report("EN random 20% test", en_te["label"], en_model.predict(en_te["clean"]))
    sms_te = en_te[en_te["source"] == "uci_sms"]
    report("EN short SMS part of the test", sms_te["label"], en_model.predict(sms_te["clean"]))

    # ===== الإنكليزي: مصادر ما شافها التدريب (اقرب للواقع) =====
    unseen = en["source"].isin(["Nazario", "SpamAssasin"])
    cross = english_model().fit(en.loc[~unseen, "clean"], en.loc[~unseen, "label"])
    report("EN unseen sources (Nazario + SpamAssassin)", en.loc[unseen, "label"], cross.predict(en.loc[unseen, "clean"]))

    # ===== العربي: kaggle 20% عشوائي + tasmco قسم الاختبار الرسمي =====
    k_tr, k_te = train_test_split(ar_k, test_size=0.2, random_state=42, stratify=ar_k["label"])
    ar_tr = pd.concat([k_tr, ar_train])
    ar_model = arabic_model().fit(ar_tr["clean"], ar_tr["label"])
    report("AR kaggle emails 20% test", k_te["label"], ar_model.predict(k_te["clean"]))
    report("AR tasmco SMS official test", ar_test["label"], ar_model.predict(ar_test["clean"]))

    # الموديل النهائي يتدرب على كل البيانات + البلاغات (كل بلاغ يروح للغة مالته)
    reports = load_reports()
    reports["clean"] = reports["text"].map(clean_text)
    rep_ar = reports[reports["text"].map(is_arabic)]
    en_all = pd.concat([en, reports.drop(rep_ar.index)])
    ar_all = pd.concat([ar_k, ar_train, ar_test, rep_ar])
    final = {
        "en": english_model().fit(en_all["clean"], en_all["label"]),
        "ar": arabic_model().fit(ar_all["clean"], ar_all["label"]),
    }
    path = os.path.join(HERE, "phishing_model_v3.pkl")
    joblib.dump(final, path, compress=3)
    import sys
    sys.path.insert(0, os.path.dirname(HERE))
    import mlops
    mlops.record("phishing", path, {"reports_used": len(reports)},
                 ["naserabdullahalam/phishing-email-dataset", "uciml/sms-spam-collection-dataset",
                  "bacartaleb/arabic-phishing-and-legitimate-emails", "tasmco/smishing-dataset", "approved reports"])

    # نحفظ قسم الاختبار حتى نقارن الموديل القديم عليه
    en_te[["text", "label"]].to_csv(os.path.join(DATA, "en_test_split.csv"), index=False)
    print(f"\nsaved phishing_model_v3.pkl in {time.time() - t0:.0f}s")
    assert all(is_arabic(t) for t in ar_test["text"].head(20))


if __name__ == "__main__":
    main()
