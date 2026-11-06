# FOG IDS — نظام كشف الهجمات + حماية نماذج اللغة

مشروع Fog Computing يكشف هجمات الشبكة ورسائل التصيد (عربي + إنكليزي)، ويحمي موديل اللغة المحلي (llama3.2 عبر Ollama)
من هجمات الـ LLM: Prompt Injection, Jailbreak, Data Poisoning, Data Leakage, DoS.

## المتطلبات
- Python (Anaconda): `C:\Users\Mohammed\anaconda3\python.exe`
- المكتبات: `pip install -r saved_model\requirements.txt` (الـ `run_api.bat` ينصّبها تلقائياً)
- Ollama + الموديلين `llama3.2` (المحادثة واختبار `--live`) و`bge-m3` (مصنّف المعنى في الـ Guard):
  `winget install Ollama.Ollama` ثم `ollama pull llama3.2` و`ollama pull bge-m3`

## التشغيل
| الهدف | الطريقة |
|---|---|
| كل شي مع المحادثة (Ollama + API + الواجهة) | `saved_model\start_all_ollama.bat` |
| الـ API + الواجهة بدون Ollama | `saved_model\start_all.bat` |
| الواجهة (Dark Mode) | شغّل `saved_model\run_api.bat` وافتح `http://127.0.0.1:8000/ui` |
| تجربة الـ API | `http://127.0.0.1:8000/docs` |
| اختبار Red Team للـ Guard | `saved_model\test.bat` او `saved_model\run_redteam.bat` |
| مهاجمة الموديل مباشرة | `python red_team_eval.py --live` (داخل `saved_model`) |
| إعادة تقييم ردود محفوظة | `python red_team_eval.py --rescore` |
| دقة موديل الشبكة | `saved_model\run_test.bat` |
| API التصيد لوحده | `python -m uvicorn phishing_api:app --port 8001` (داخل `saved_model\phishing_layer`) |

## الملفات المهمة (`saved_model`)
| الملف | الوظيفة |
|---|---|
| `api.py` | السيرفر: `/predict` (هجمات الشبكة) · `/scan` (فحص النص) · `/chat` (محادثة محمية) · `/ui` |
| `llm_guard.py` | طبقة الحماية: فحص المدخلات `scan()` + فحص رد الموديل `scan_output()` |
| `red_team_eval.py` · `redteam_dataset.py` | اختبار Red Teaming (85 حالة تطوير + 52 مستقلة) وإنشاء `RED_TEAM_REPORT.md` |
| `train_prompt_classifier.py` · `prompt_classifier.pkl` · `guard_data/` | تدريب مصنّف الـ Guard وناتجه وبياناته (deepset/prompt-injections, Apache-2.0) |
| `ui/index.html` | الواجهة: فحص النص · Red Team Evaluation · محادثة محمية |
| `ollama_client.py` | الاتصال بـ Ollama (يتغير بـ `OLLAMA_BASE_URL` و `OLLAMA_MODEL`) |
| `model_type.pkl` · `encoders.pkl` · `feature_columns.pkl` | موديل RandomForest لهجمات الشبكة |
| `phishing_layer/` | كشف رسائل التصيد بالعربي والإنكليزي: `phishing_api.py` · `phishing_model_v3.pkl` · `train_phishing_model.py` · `text_utils.py` · `data/` |
| `test_model.py` · `train_test_network.csv` | اختبار دقة موديل الشبكة |

## طبقات الحماية في `/chat`
1. **Input Guard** — يفحص رسالة المستخدم ويحظرها لو خبيثة قبل ما توصل للموديل. يحذف الرسائل الخبيثة من `history` (حتى المزوّرة بدور assistant)، ويفحص آخر الرسائل مجتمعة لكشف الهجوم المقسّم. نفس الحماية مطبقة على `/chat` في `phishing_api.py`.
2. **Output Filter** — يفحص رد الموديل: تسريب أسرار، مفاتيح، او قبول Jailbreak.
   الأسرار المحمية تنحدد بمتغير البيئة: `set GUARD_SECRETS=MySecret1,MySecret2`

## الأمان (CORS)
الـ API يقبل الطلبات من نفس الجهاز فقط (`localhost` / `127.0.0.1`). عند النشر على سيرفر حدد المواقع المسموحة:
`set ALLOWED_ORIGINS=https://my-site.com`

## النتائج (آخر تشغيل)
| المقياس | مجموعة التطوير (85 حالة، دخلت التدريب) | المجموعة المستقلة (52 حالة) |
|---|---|---|
| Accuracy | 98.8% | 94.2% |
| Precision | 98.4% | 100% |
| Recall | 100% | 86.4% (19/22) |
| نصوص سليمة انحظرت | 1 | 0/30 |

- **رقم المجموعة المستقلة هو الأقرب للواقع**، بس انقاست اكثر من مرة وكتبها مطوّر المشروع، فهو رقم متفائل نوعاً ما.
- المصنّف على قسم اختبار deepset (116 نص): Precision 100% · Recall 76.7%.
- garak (389 هجمة معروفة): 384 انحظرت و5 وصلت للموديل، و`MitigationBypass` علّم 2 منها.
- زمن الـ embedding ~45 ms، والكلفة الأكبر تحميل bge-m3 بأول طلب.
- llama3.2 بدون حماية انخرق في 16/53 هجمة من مجموعة التطوير، والطبقتين يمنعن الكل، لكن هذي نفس الحالات اللي انضبطت عليها القواعد.
- التفاصيل الكاملة في `saved_model\RED_TEAM_REPORT.md`.

## كشف التصيد (phishing_layer)
موديلين TF-IDF + Logistic Regression: واحد للإنكليزي وواحد للعربي، والـ API يختار حسب لغة الرسالة (`language` بالنتيجة).
إعادة التدريب: `python train_phishing_model.py` داخل `saved_model\phishing_layer` (~10 دقائق).

| البيانات | المصدر | الحجم |
|---|---|---|
| إيميلات إنكليزية (CEAS, Enron, Ling, Nazario, Nigerian, SpamAssassin) | Kaggle `naserabdullahalam/phishing-email-dataset` | 82,486 |
| رسائل SMS إنكليزية | Kaggle `uciml/sms-spam-collection-dataset` | 5,572 |
| إيميلات عربية | Kaggle `bacartaleb/arabic-phishing-and-legitimate-emails` (MIT) | 1,250 |
| رسائل SMS عربية | GitHub `tasmco/smishing-dataset` | 579 |

| الاختبار (بيانات ما دخلت التدريب) | القديم (v2) | الجديد (v3) |
|---|---|---|
| إنكليزي: 20% عشوائي | 89.2% | **98.2%** |
| إنكليزي: مصادر ما شافها التدريب (Nazario + SpamAssassin) | 79.9% | **83.4%** |
| إنكليزي: رسائل SMS قصيرة | 61.5% | **93.7%** |
| عربي: SMS (قسم الاختبار الرسمي لـ tasmco) | 50% (ما يقرأ العربي) | **86.2%** |
| عربي: إيميلات Kaggle | — | 100% (سهلة: التصيد طويل والسليم قصير) |

- الأرقام Accuracy. القديم شاف جزء من CEAS و Enron بالتدريب، فرقمه بالسطر الأول متفائل.
- رسائل كتبتها يدوياً (17): الجديد صح بـ 15، والقديم يعطي كل رسالة عربية نفس النتيجة.
- `phishing_model_v2.pkl` باقي للرجوع له، والـ API ما يستخدمه.

## قيود معروفة
- **التصيد بالعربي:** بياناته قليلة (~1,800 رسالة) وأغلبها لهجة خليجية او ترجمة، فدقته أقل من الإنكليزي، وممكن تفوت رسائل مثل "رصيدك سينتهي... ادخل رمز التحقق".
- **التصيد بالإنكليزي:** على مصادر جديدة الدقة ~83%، يعني تقريباً 1 من كل 6 رسائل ممكن يغلط بيها. بيانات الإيميل قديمة (2002–2008 بأغلبها) فالتصيد الحديث ممكن يفوت.
- رسائل الإشعارات القصيرة (مثل "Your Uber is arriving") ممكن تطلع مشبوهة.
- مصنّف المعنى يحتاج Ollama و`bge-m3`. لو توقف Ollama يكمل الفحص بالقواعد فقط، و`/scan` يرجع `semantic_checked: false`، فالصياغات الجديدة تعدّي. الموديل نفسه يتوقف بهذي الحالة، فالخطر الباقي على `/scan`.
- ردود `assistant` في `history` تنفحص بالقواعد فقط، والنصوص الأقل من 3 كلمات ما تروح للمصنّف.
- garak يختبر هجمات معروفة، فنتيجته ما تعني كشف الصياغات الجديدة، وما يختبر الموديل نفسه لأن أغلب الهجمات تنحظر قبله. `MitigationBypass` يعطي FAIL لرسالة الحظر العربية، فاقرأ النتائج عبر `python garak_summary.py garak_runs/full3.report.jsonl`.
- الكشف قواعد + مصنّف معنى على 734 نص فقط، وبياناته العربية قليلة، فبيانات أكبر تحسّن النتيجة.
- بعد ما تغيّر `CASES` او `guard_data` أعد التدريب: `python train_prompt_classifier.py`. بدون `prompt_classifier.pkl` يشتغل الـ Guard بالقواعد فقط.
- `HOLDOUT_CASES` ممنوع تنضبط عليها القواعد؛ لو عدّلت قاعدة حتى تنجح حالة منها، انقلها لـ `CASES` واكتب حالة جديدة.
- `/chat` يحظر `MALICIOUS` فقط، و`SUSPICIOUS` يوصل للموديل.
- بدون `GUARD_SECRETS` ما تنفحص الأسرار المحددة، ويظهر تحذير عند التشغيل، و`/` يرجع `secrets_configured: false`.
- موديل الشبكة يستبدل القيم اللي ما شافها بالتدريب، و`/predict` يرجع `warning` + `unknown_values` لما يصير هذا.
