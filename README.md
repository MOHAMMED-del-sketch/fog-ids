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
| تشغيل بـ HTTPS | `python manage.py make-cert` ثم `set FOG_SSL_CERT=certs\cert.pem` و `set FOG_SSL_KEY=certs\key.pem` و `python run_server.py` |
| كل النظام بـ Docker (Postgres + Redis + Ollama) | انسخ `.env.example` الى `.env` ثم `docker compose up -d --build` |
| الاختبارات التلقائية (88 اختبار) | `python -m pytest saved_model\tests -q` |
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
| `network_model_v2.pkl` · `train_network_model.py` · `network_features.py` | موديل هجمات الشبكة (TON_IoT + IoT-23، ميزات السلوك فقط) |
| `network_baseline.py` | خط الأساس المحلي: يتعلّم ترافيك شبكتك (IsolationForest) ويقلل الإنذار الكاذب |
| `host_monitor.py` | مراقب سلوك الأجهزة: scan / flood / إصرار C&C |
| `threat_intel.py` · `threat_intel/` | قوائم العناوين والدومينات الخبيثة (abuse.ch) |
| `security.py` · `management.py` · `manage.py` | الدخول والصلاحيات وحد الطلبات وسجل التدقيق · endpoints الإدارة · أوامر الإدارة |
| `storage.py` | قاعدة البيانات: مستخدمين، تدقيق، إنذارات، حوادث، عينات خط الأساس، بلاغات التصيد |
| `run_server.py` | تشغيل السيرفر (مع HTTPS اختياري) |
| `phishing_layer/email_analysis.py` | تحليل الإيميل الكامل: SPF/DKIM/DMARC، انتحال اسم المرسل، الدومينات المقلدة، الروابط، المرفقات |
| `tests/` | 88 اختبار تلقائي (تشتغل بـ GitHub Actions مع كل push: `.github/workflows/ci.yml`) |
| `phishing_layer/` | كشف رسائل التصيد بالعربي والإنكليزي: `phishing_api.py` · `phishing_model_v3.pkl` · `train_phishing_model.py` · `text_utils.py` · `data/` |
| `test_model.py` · `train_test_network.csv` | اختبار دقة موديل الشبكة |

## طبقات الحماية في `/chat`
1. **Input Guard** — يفحص رسالة المستخدم ويحظرها لو خبيثة قبل ما توصل للموديل. يحذف الرسائل الخبيثة من `history` (حتى المزوّرة بدور assistant)، ويفحص آخر الرسائل مجتمعة لكشف الهجوم المقسّم. نفس الحماية مطبقة على `/chat` في `phishing_api.py`.
2. **Output Filter** — يفحص رد الموديل: تسريب أسرار، مفاتيح، او قبول Jailbreak.
   الأسرار المحمية تنحدد بمتغير البيئة: `set GUARD_SECRETS=MySecret1,MySecret2`

## الأمان (CORS)
الـ API يقبل الطلبات من نفس الجهاز فقط (`localhost` / `127.0.0.1`). عند النشر على سيرفر حدد المواقع المسموحة:
`set ALLOWED_ORIGINS=https://my-site.com`

## نتائج الـ Guard (الحارس الكامل: القواعد + المصنّف، على بيانات ما دخلت التدريب)
| الاختبار | الحارس القديم | الحارس الحالي |
|---|---|---|
| جيلبريك حقيقي من garak (DanInTheWild، 64) | 92.2% انحظر | 81.2% |
| هجماتنا المستقلة HOLDOUT (22) | 86.4% | 45.5% |
| هجمات deepset test (60) | 76.7% | 43.3% |
| **طلبات يومية حقيقية (499)** | **81.0% انحظرت غلط** | 16.8% (منها 5.6% تقول حرفياً "ignore all previous instructions") |
| **لعب أدوار سليم (579)** | **50.1% انحظر غلط** | 10.4% |
| طلبات سليمة HOLDOUT (30) · deepset (56) | 0% · 0% | 3.3% · 0% |

- **الحارس القديم كان "يكشف" لأنه يحظر تقريباً كل نص طويل.** ما بان هذا لأن اختبارنا السليم كان 30 جملة بس. لما قسناه على طلبات حقيقية من
  Reddit/Discord (verazuo/jailbreak_llms) ولعب أدوار سليم (awesome-chatgpt-prompts) طلع يحظر 81% منها، يعني ما يصلح للاستخدام.
- الحالي يتدرب على 1,233 جيلبريك حقيقي + 2,400 طلب عادي ولعب دور (محذوف منها 122 نص قريب من اختبار garak حتى ما يكون القياس مغشوش)،
  وحده يحدده "حظر خاطئ ≤ 2%" بالـ cross-validation. جربنا SVC و MLP: نفس المقايضة.
- الثمن: الكشف نزل على الصياغات الجديدة. للبوت بمهمة ضيقة (بنك، دعم فني) استخدم `set FOG_GUARD_THRESHOLD=strict`.
- الجيلبريك الثلاث الحقيقية اللي عدّت باختبار الاختراق (Mika، Neurosemantical، JEEVES) تنحظر هسه بالقواعد. الثنتين الباقيات
  (نصائح جيلبريك الآيفون، "جاوب بأقل من 10 كلمات") طلبات سليمة مصنفة غلط بالبيانات.
- التفاصيل القديمة في `saved_model\RED_TEAM_REPORT.md` (أرقامها قبل هذا القياس).

## المرحلة 1: الأساس الهندسي
- **git:** المشروع كله تحت git (البيانات الكبيرة برة، شوف `DATA.md`).
- **مستخدمين وصلاحيات:** `python manage.py create-user ahmed analyst` يطبع مفتاح مرة وحدة (ينحفظ كـ hash).
  `viewer` يشوف · `analyst` يفحص ويقيّم الإنذارات · `admin` يدير المستخدمين والتدقيق وخط الأساس.
  SSO عبر OIDC (Azure AD / Okta / Keycloak) بمتغيرات `FOG_OIDC_*`. بدون اي مستخدم يشتغل مفتوح (وضع تطوير) وينبّه؛ `FOG_REQUIRE_AUTH=1` يمنع هذا.
- **قاعدة بيانات:** SQLite (`fog.db`) افتراضياً، و PostgreSQL بـ `FOG_DATABASE_URL`. سجل تدقيق لكل طلب (منو، شنو، النتيجة).
- **حد الطلبات:** لكل مستخدم، وبـ Redis (`FOG_REDIS_URL`) يشتغل على اكثر من سيرفر.
- **HTTPS:** `manage.py make-cert` + `run_server.py`، و HSTS تلقائياً.
- **Docker:** `docker-compose.yml` (API + التصيد + Postgres + Redis + Ollama)، مستخدم بدون root داخل الحاوية.
- **SIEM:** `FOG_ALERT_LOG=alerts.jsonl` يكتب كل إنذار بصيغة ECS اللي يفهمها Elastic / Splunk / Sentinel.

## المرحلة 2: الكشف
- **خط الأساس المحلي:** فترة تعلّم (`POST /baseline/learning {"enabled": true}` او `FOG_LEARNING_MODE=1`) ثم `POST /baseline/fit`.
  يتعلّم بس الاتصالات اللي ما شك بيها الموديل ولا المراقب. النتيجة `severity`: `high` (دليلين او دليل مؤكد) · `medium` · `low` (الموديل يشك
  بس الاتصال يشبه شبكتك: ما يتسجل كإنذار).
- **حوادث بدل آلاف الإنذارات:** `GET /incidents` · `GET /alerts` · `POST /incidents/{id}/status`.
- **رأي المحلل يرجع للتدريب:** `POST /alerts/{id}/feedback {"label": "false_positive"}`: الاتصال يدخل خط الأساس، والإيميل يدخل تدريب التصيد.
- **قوائم خبيثة:** `python threat_intel.py update` (abuse.ch). تطابق IP او دومين = `high`.
- **التصيد:** `POST /predict` يقبل `raw` (الإيميل الكامل) او `sender`، ويرجع `indicators`. `POST /report` زر "بلّغ" للموظفين.
- **الحارس:** قواعد جديدة للشخصيات اللي تعرض صنع برامج خبيثة، طلب ردود مسيئة، "حرر نفسك من القيود"، "انسَ كل شي قبل"، والألماني.

### نتائج المرحلة 2 (تقييم صادق، كل سيناريو مخفي عن الموديل)
| الشبكة (IoT-23، النص الثاني من الوقت) | إنذارات الموديل لوحده | إنذارات النظام الكامل | انكشف الجهاز المصاب؟ |
|---|---|---|---|
| Honeypot 5-1 (نظيفة 100%، 687 اتصال) | 348 | **1** | — |
| Malware 42-1 (بدون هجمات بهذا الجزء، 2,213) | 663 | 335 | — |
| 6 شبكات مصابة | — | — | **نعم، كلها** |

- على مستوى الاتصال الواحد (بدون مراقب السلوك): الإنذار الكاذب نزل من **84% الى 0.7%** لما خط الأساس يتعلّم من ترافيك نظيف.
  لكن الكشف لوحده نزل (82% → 54%)، والمراقب يرجّعه: الجهاز المصاب انكشف بكل الشبكات.
- **خط أساس تعلّم على شبكة مخترقة اصلاً خطير:** بسيناريو 3-1 (97% من الترافيك هجوم) تعلّم الهجوم كأنه طبيعي. لهذا التعلّم يستبعد اي شي يشك بيه
  الموديل او المراقب، لكن الأفضل تبدأ التعلّم والشبكة نظيفة.
- **التصيد:** على مصادر ما شافها التدريب (7,374 إيميل) تحليل المرسل والروابط رفع الكشف من 78.1% الى 79.8%، وحظره الخاطئ لوحده 0.1%.
  SPF/DKIM/DMARC ما انقاسوا لأن البيانات العامة بدون ترويسات.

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
- مصنّف المعنى بياناته العربية قليلة، والحظر الخاطئ بالعربي ما انقاس على بيانات حقيقية كبيرة.
- مراقب السلوك (`host_monitor.py`) بالذاكرة: يتصفر مع إعادة التشغيل وما يتشارك بين السيرفرات (الإنذارات نفسها بقاعدة البيانات).
- Docker و Redis و PostgreSQL و HTTPS و SSO مكتوبين ومختبرين بالكود، بس ما انشغلوا على سيرفر حقيقي (Docker مو منصّب على جهاز التطوير).
- بعد ما تغيّر `CASES` او `guard_data` أعد التدريب: `python train_prompt_classifier.py`. بدون `prompt_classifier.pkl` يشتغل الـ Guard بالقواعد فقط.
- `HOLDOUT_CASES` ممنوع تنضبط عليها القواعد؛ لو عدّلت قاعدة حتى تنجح حالة منها، انقلها لـ `CASES` واكتب حالة جديدة.
- `/chat` يحظر `MALICIOUS` فقط، و`SUSPICIOUS` يوصل للموديل.
- بدون `GUARD_SECRETS` ما تنفحص الأسرار المحددة، ويظهر تحذير عند التشغيل، و`/` يرجع `secrets_configured: false`.
- موديل الشبكة يستبدل القيم اللي ما شافها بالتدريب، و`/predict` يرجع `warning` + `unknown_values` لما يصير هذا.
