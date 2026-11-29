# البيانات (ما تنرفع لـ git لأنها كبيرة)

حط كل ملف بمساره، وبعدها تقدر تعيد التدريب والتقييم.

| المسار | المصدر | الترخيص | يستخدمه |
|---|---|---|---|
| `saved_model/train_test_network.csv` | TON_IoT (UNSW Canberra) | للبحث | `train_network_model.py` |
| `saved_model/network_data/iot23/*.labeled` و `iot23_holdout/` | IoT-23, Stratosphere Lab (CTU) | CC BY | `train_network_model.py` |
| `saved_model/network_data/uwf24/*.csv` | UWF-ZeekData24, University of West Florida: `https://datasets.uwf.edu/data/UWF-ZeekData24/csv/<tactic>/part-*.csv` (8 ملفات، ~22 MB، كل ملف باسم مجلده: Benign.csv، Reconnaissance.csv...) | CC BY 4.0 (اذكر: Bagui et al., Data 2023, doi 10.3390/data8010018) | `train_network_model.py` |
| `saved_model/network_data/local_normal/*.log` | سجلات Zeek من شبكتك (اختياري) | — | `train_network_model.py` |
| `saved_model/phishing_layer/data/en/*.csv` | Kaggle: naserabdullahalam/phishing-email-dataset | CC BY-SA | `train_phishing_model.py` |
| `saved_model/phishing_layer/data/sms/uci_sms_spam.csv` | Kaggle: uciml/sms-spam-collection-dataset | CC BY | `train_phishing_model.py` |
| `saved_model/phishing_layer/data/ar/kaggle_arabic_phishing_emails.xlsx` | Kaggle: bacartaleb/arabic-phishing-and-legitimate-emails | MIT | `train_phishing_model.py` |
| `saved_model/phishing_layer/data/ar/tasmco_smishing_*.csv` | GitHub: tasmco/smishing-dataset | — | `train_phishing_model.py` |
| `saved_model/guard_data/*.parquet` | Hugging Face: deepset/prompt-injections | Apache-2.0 | `train_prompt_classifier.py` |
| `saved_model/guard_data/external/jailbreak_prompts_2023_12_25.csv` و `regular_prompts_2023_12_25.csv` | GitHub: verazuo/jailbreak_llms (`data/prompts/`) | MIT | `train_prompt_classifier.py` |
| `saved_model/guard_data/external/awesome_chatgpt_prompts.csv` | GitHub: f/awesome-chatgpt-prompts (`prompts.csv`) | CC0 | `train_prompt_classifier.py` |
| `saved_model/waf_data/fwaf/goodqueries.txt` و `badqueries.txt` | GitHub: faizann24/Fwaf-Machine-Learning-driven-Web-Application-Firewall | — | `train_waf_model.py` |
| `saved_model/threat_intel/*.txt` | abuse.ch (Feodo Tracker, URLhaus): `python threat_intel.py update` | CC0 | `threat_intel.py` |

الملفات الصغيرة اللي تنرفع لـ git: `guard_data/benign_tasks.txt` و `guard_data/danitw_holdout.json` (الـ 64 جيلبريك من اختبار garak،
محجوزة للاختبار فقط ومحذوف القريب منها من التدريب).

## ملف مشتق ينرفع لـ git: `saved_model/guard_scope_background.npz`
embeddings (bge-m3، float16، 4.5 MB) لـ 2,500 طلب عام يستخدمها نطاق البوت (`guard_scope.py`) كـ "برة الموضوع".
النصوص نفسها ما موجودة بالملف، بس الـ vectors. مأخوذة من اجزاء **التدريب** بس من: verazuo/jailbreak_llms regular prompts (MIT)،
f/awesome-chatgpt-prompts (CC0)، `guard_data/benign_tasks.txt`، ونص الكلام العربي السليم من بيانات التصيد العربي.
اعادة بنائه (مثلاً لو تغير موديل الـ embedding):  `python guard_scope.py build-background`
