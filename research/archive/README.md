# أرشيف (ما يستخدمه النظام)

ملفات المراحل الأولى، محفوظة للرجوع والمقارنة بس:

| الملف | شنو كان |
|---|---|
| `Untitled.ipynb` و `saved_model__Untitled*.ipynb` | دفاتر التجارب الأولى |
| `saved_model__phishing_model.pkl` و `*_phishing_model_v2.pkl` | موديلات التصيد القديمة (v1 و v2)؛ الحالي `phishing_layer/phishing_model_v3.pkl` |
| `saved_model__encoders.pkl` و `saved_model__feature_columns.pkl` | ملحقات موديل الشبكة القديم (RandomForest، `model_type.pkl` برة git)؛ الحالي `network_model_v2.pkl` |
| `saved_model__test_model.py` و `saved_model__show_dataset.py` و `*.bat` | سكربتات اختبار الموديل القديم وعرض البيانات |

التقييم الحالي بـ `saved_model/tests/` و `train_*.py`، ونسخ الموديلات بـ `saved_model/models/registry.json`.
