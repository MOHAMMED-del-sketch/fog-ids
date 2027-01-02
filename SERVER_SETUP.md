# تجهيز حاسبة السيرفر ومراقبة ترافيك الراوتر

الهدف: حاسبة جديدة يشتغل عليها FOG IDS، وتشوف **كل الاتصالات اللي تمر بالراوتر** (مو بس اتصالاتها هي)،
وتحللها تلقائياً: Zeek يحوّل الترافيك لاتصالات → `zeek_collector.py` يرسلها لـ `/predict/batch` → الإنذارات والحوادث تطلع بـ `/soc`.
وSuricata يشتغل على نفس الترافيك ويرسل توقيعات الهجمات المعروفة.

## 0. الفكرة المهمة: ليش السيرفر ما يشوف الترافيك لحاله
الراوتر يوصّل كل حزمة لصاحبها بس. لو ربطت السيرفر بالراوتر عادي، يشوف ترافيكه هو فقط.
حتى يشوف ترافيك الأجهزة الثانية لازم **نسخة** من الترافيك توصله. ثلاث طرق:

| الطريقة | الكلفة | يشوف | ملاحظة |
|---|---|---|---|
| **أ. سويچ فيه Port Mirroring** (الموصى بيها) | ~25-35$ | كل الأجهزة السلكية + نت الراوتر | لو السيرفر طفى الشبكة تبقى شغالة |
| ب. راوتر يدعم Mirroring بنفسه (MikroTik، OpenWrt) | 0$ لو موجود | حسب الراوتر | راوترات البيت العادية ما تدعمه |
| ج. السيرفر بالنص كـ bridge (بطاقتين) | 0$ | كل شي | لو السيرفر طفى أو علّك، **النت ينقطع** |

هذا الدليل يمشي على **الطريقة أ**. سويچات "Easy Smart" تدعمها، مثل TP-Link TL-SG105E / TL-SG108E
او Netgear GS305E. تأكد إن المواصفات بيها **Port Mirroring**. السويچ العادي (unmanaged) ما يصلح.

## 1. الأجهزة المطلوبة
- **حاسبة السيرفر:** معالج 4 أنوية، رام 16 GB (8 GB تكفي بدون المحادثة / Ollama)، SSD بحجم 128 GB او اكثر.
- **بطاقتين شبكة:**
  - **بطاقة الإدارة:** البطاقة الأصلية بالحاسبة، تاخذ IP وتفتح منها الواجهة.
  - **بطاقة الالتقاط:** محوّل USB 3.0 الى Gigabit Ethernet (~10$)، **بدون IP**، تستلم نسخة الترافيك بس.
- سويچ Port Mirroring وكيبلات شبكة.

## 2. التوصيل
```
              [الإنترنت]
                  │
             [الراوتر]  ── واي فاي (شوف الملاحظة تحت)
                  │ منفذ LAN
          ┌───────┴──────────────── السويچ ─────────────────────┐
          │ منفذ 1: الراوتر (المصدر اللي ننسخه)                   │
          │ منفذ 2: بطاقة الإدارة بالسيرفر                         │
          │ منفذ 3-4: أجهزة الشبكة                                │
          │ منفذ 5: بطاقة الالتقاط بالسيرفر (وجهة الـ mirror)       │
          └─────────────────────────────────────────────────────┘
```
إعداد السويچ (من صفحته بالمتصفح، العنوان مكتوب على ظهره):
**Monitoring → Port Mirror**: فعّله، المنفذ المراقِب (Mirroring Port) = **5**، والمنفذ المراقَب (Mirrored Port) = **1**،
والاتجاه **Ingress + Egress** (الاثنين). خلّي منفذ 5 بس للالتقاط، لا تربط عليه جهاز ثاني.

**ملاحظة الواي فاي:** أجهزة الواي فاي المربوطة على الراوتر نفسه ترسل للإنترنت مباشرة من الراوتر، وما تمر بالسويچ،
فالسيرفر ما يشوفها. الحلول:
1. لو عندك مودم منفصل عن الراوتر: حط السويچ **بين المودم ومنفذ WAN بالراوتر** وانسخ ذاك المنفذ. تشوف كل ترافيك الإنترنت،
   بس كل الأجهزة تبين بعنوان واحد (عنوان الراوتر)، فتعرف إن صار هجوم بس ما تعرف من ياهو جهاز.
2. (الأفضل) طفّي واي فاي الراوتر، واربط **Access Point** على السويچ. هيج كل ترافيك الواي فاي يمر بمنفذ 1.

## 3. تنصيب Ubuntu Server
Zeek و Suricata يشتغلون على لينكس، مو ويندوز، فالسيرفر يكون **Ubuntu Server 24.04 LTS**.
1. نزّل الـ ISO من `ubuntu.com/download/server`، واكتبه على فلاشة بـ **Rufus** من حاسبتك الويندوز.
2. نصّبه على حاسبة السيرفر. وقت التنصيب اختار **Install OpenSSH server** حتى تتحكم بيه من حاسبتك.
3. بعد التنصيب، من حاسبتك الويندوز: `ssh اسمك@عنوان-السيرفر`. وكل الأوامر الجاية تنكتب هناك.

## 4. بطاقتين الشبكة
اعرف أسماء البطاقات:
```bash
ip -br link
```
راح تطلع مثلاً `enp1s0` (البطاقة الأصلية) و `enx00e04c680001` (محوّل الـ USB).
**بكل الأوامر الجاية بدّل `CAP_NIC` باسم بطاقة الالتقاط، و `MGMT_NIC` باسم بطاقة الإدارة، و `192.168.1.0/24` بشبكتك.**
تعرف شبكتك من الأمر `ip -br addr`: لو عنوان السيرفر `192.168.0.23/24` فشبكتك `192.168.0.0/24`.

**بطاقة الإدارة: عنوان ثابت.** أسهل طريقة: من صفحة الراوتر احجز للسيرفر عنوان (DHCP Reservation)،
مثلاً `192.168.1.50`. هيج العنوان ما يتغير وما تحتاج تعدل شي بالسيرفر.

**بطاقة الالتقاط: بدون IP ووضع promiscuous.** هالخدمة تشغّلها مع كل تشغيل للسيرفر:
```bash
sudo apt update && sudo apt install -y ethtool tcpdump acl
sudo tee /etc/systemd/system/capture-nic.service > /dev/null <<'EOF'
[Unit]
Description=Capture NIC for Zeek/Suricata (promiscuous, no offloading)
After=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/sbin/ip link set CAP_NIC up promisc on
ExecStart=-/usr/sbin/ethtool -K CAP_NIC rx off tx off gro off lro off tso off gso off
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload && sudo systemctl enable --now capture-nic
```
(إطفاء الـ offloading مهم: بدونه البطاقة تدمج الحزم وZeek يشوف اتصالات مشوهة.)

**تأكد إن الـ mirror شغال** (أهم خطوة). من حاسبة ثانية افتح أي موقع، وبالسيرفر:
```bash
sudo tcpdump -i CAP_NIC -nn -c 30
```
لازم تشوف عناوين **الأجهزة الثانية** (مو بس عنوان السيرفر). لو ما طلع شي، فالخلل بتوصيل السويچ او إعداد الـ mirror.

## 5. Zeek
```bash
echo 'deb http://download.opensuse.org/repositories/security:/zeek/xUbuntu_24.04/ /' | sudo tee /etc/apt/sources.list.d/zeek.list
curl -fsSL https://download.opensuse.org/repositories/security:zeek/xUbuntu_24.04/Release.key | gpg --dearmor | sudo tee /etc/apt/trusted.gpg.d/zeek.gpg > /dev/null
sudo apt update && sudo apt install -y zeek-lts
```
عدّل بطاقة الالتقاط بالملف `/opt/zeek/etc/node.cfg` (`sudo nano /opt/zeek/etc/node.cfg`):
```
[zeek]
type=standalone
host=localhost
interface=CAP_NIC
```
وحط شبكتك بالملف `/opt/zeek/etc/networks.cfg`:
```
192.168.1.0/24    Home LAN
```
شغّله، وخليه يرجع يشتغل لحاله لو وكف:
```bash
sudo /opt/zeek/bin/zeekctl deploy
echo "*/5 * * * * root /opt/zeek/bin/zeekctl cron" | sudo tee /etc/cron.d/zeek
sudo tail -f /opt/zeek/logs/current/conn.log
```
لازم تطلع أسطر بيها عناوين أجهزة شبكتك. **انتبه:** الاتصال ينكتب بـ conn.log **لما يخلص** مو لما يبدي،
فالأسطر تتأخر شوية، والاتصالات الطويلة (فيديو مثلاً) تتأخر اكثر.

## 6. Suricata (التوقيعات، اختياري بس موصى بيه)
```bash
sudo add-apt-repository -y ppa:oisf/suricata-stable
sudo apt install -y suricata
```
بالملف `/etc/suricata/suricata.yaml` عدّل:
- `HOME_NET: "[192.168.1.0/24]"`
- تحت `af-packet:` أول سطر: `- interface: CAP_NIC`

وبالملف `/etc/default/suricata` خلّي `IFACE=CAP_NIC`. بعدين:
```bash
sudo suricata-update
sudo suricata -T -c /etc/suricata/suricata.yaml
sudo systemctl enable --now suricata
sudo systemctl restart suricata
```
الأمر الثالث (`-T`) يفحص الإعداد، ولازم يطلع بدون أخطاء. السجل ينكتب بـ `/var/log/suricata/eve.json`.

**تحديث القواعد كل يوم تلقائياً** (بدونه القواعد تبقى على يوم التنصيب وما تكشف الهجمات الجديدة):
```bash
sudo tee /etc/cron.daily/fog-suricata-update >/dev/null <<'EOF'
#!/bin/sh
# يحدّث قواعد Emerging Threats ويعيد تحميلها بدون ما يوقف الالتقاط؛ اذا فشلت إعادة التحميل يعيد التشغيل
suricata-update -q && { suricatasc -c reload-rules >/dev/null 2>&1 || systemctl restart suricata; }
EOF
sudo chmod 755 /etc/cron.daily/fog-suricata-update
sudo /etc/cron.daily/fog-suricata-update && echo "rules updated"
```

## 7. Docker والمشروع
```bash
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker $USER
```
اطلع من الـ ssh وارجع ادخل (حتى تشتغل صلاحية docker)، بعدين:
```bash
git clone https://github.com/MOHAMMED-del-sketch/fog-ids.git
cd fog-ids
cp .env.example .env
python3 -c "import os,base64;[print(k+'='+base64.b64encode(os.urandom(32)).decode()) for k in ('FOG_DATA_KEY','FOG_JWT_KEY','FOG_AUDIT_KEY','FOG_BACKUP_KEY')]"
nano .env
```
الأمر قبل الأخير يطبع 4 مفاتيح: انسخها لملف `.env` مكان الأسطر الفارغة. وغيّر بالملف:
| المتغير | القيمة |
|---|---|
| `POSTGRES_PASSWORD` | كلمة سر طويلة عشوائية |
| `FOG_DOMAIN` | عنوان السيرفر، مثلاً `192.168.1.50` (Caddy يسوي شهادة داخلية، والمتصفح يحذرك اول مرة: عادي) |
| `FOG_DEFAULT_SNI` و `FOG_TLS` | `192.168.1.50` و `internal` (بدونهم الدخول بعنوان IP يطلع `tlsv1 alert internal error`) |
| `FOG_ENFORCEMENT_MODE` | `monitor` بأول أسبوع (يكشف ويسجل بس) |
| `FOG_LEARNING_MODE` | `1` بأول أسبوع (يتعلم ترافيك شبكتك الطبيعي) |
| `GUARD_SECRETS` | لو تستخدم المحادثة: نص سري تحطه بسياق الموديل (شوف README) |

**احفظ نسخة من `FOG_DATA_KEY` و `FOG_BACKUP_KEY` بمكان ثاني:** لو ضاعت، البيانات المشفرة ما تنقرأ.

شغّل النظام (اول مرة ياخذ وقت: يبني الصورة وينزّل موديلات Ollama ~3 GB):
```bash
docker compose up -d --build
docker compose ps
```
كل الخدمات لازم تكون `running` او `healthy`.

خلّي الـ API يكدر يحدّث قوائم التهديدات بنفسه كل يوم (`FOG_INTEL_REFRESH_HOURS`). الحاوية تشتغل بمستخدم uid 10001،
فنعطيه صلاحية كتابة على المجلد بدون ما نغيّر صاحبه، وننزّل القوائم أول مرة:
```bash
sudo setfacl -m u:10001:rwx saved_model/threat_intel
docker compose exec api python threat_intel.py update
```
لازم يطبع عدد لكل قائمة (مو `error`). بعدها `docker compose logs api | grep threat-intel` يبين كل تحديث.

أنشئ حساب الإدارة وفعّل MFA (امسح الـ QR بتطبيق Google Authenticator او Microsoft Authenticator):
```bash
docker compose exec -u root api python manage.py create-user admin admin
docker compose exec -u root api python manage.py enroll-mfa admin
```
(`-u root` لأن هالأوامر تتجاوز الدخول، فبالإنتاج تحتاج root.) **احفظ المفتاح اللي يطلع**: ما يطلع مرة ثانية.

## 8. ربط Zeek و Suricata بالنظام
مستخدم خاص للجامع، بصلاحية analyst:
```bash
docker compose exec -u root api python manage.py create-user collector analyst
```
اسمح لحاوية الجامع (تشتغل بـ uid 10001) تقرأ السجلات:
```bash
sudo setfacl -R -m u:10001:rX /opt/zeek/spool/zeek /var/log/suricata
sudo setfacl -d -m u:10001:rX /opt/zeek/spool/zeek /var/log/suricata
```
وضيف لـ `.env`:
```
FOG_COLLECTOR_KEY=fog_...      المفتاح اللي طلع من الأمر فوق
ZEEK_LOG_DIR=/opt/zeek/spool/zeek
SURICATA_LOG_DIR=/var/log/suricata
```
(`/opt/zeek/logs/current` اختصار لـ `/opt/zeek/spool/zeek`، و Docker يحتاج المجلد الحقيقي.)
```bash
docker compose --profile zeek --profile suricata up -d
docker compose logs -f zeek-collector
```
لازم تشوف الجامع يرسل دفعات بدون أخطاء. لو طلع `Permission denied`، أعد أوامر `setfacl`.

## 9. الواجهة والتأكد إن كلشي يشتغل
من أي حاسبة بالشبكة افتح `https://192.168.1.50/soc` وادخل بحساب admin.
- **اختبار حقيقي:** من حاسبة ثانية **بشبكتك انت**، افحص الشبكة بـ nmap: `nmap -sS 192.168.1.0/24`.
  خلال دقيقة لازم تطلع حادثة **scan** لهذاك الجهاز بـ `/soc`. لا تفحص شبكات مو إلك.
- `https://192.168.1.50/health` يرجع 200 لما القاعدة و Redis شغالين.

## 10. أول أسبوع: التعلّم، بعدين التفعيل
1. خلّي النظام أسبوع على `FOG_LEARNING_MODE=1` و `FOG_ENFORCEMENT_MODE=monitor`، والشبكة شغالة عادي.
   **ابدأ والشبكة نظيفة:** لو جهاز مخترق اصلاً، النظام يتعلم ترافيكه كأنه طبيعي.
2. من `/soc` (قسم خط الأساس) سوّي **Fit** لخط الأساس.
3. بـ `.env` رجّع `FOG_LEARNING_MODE=0` و `FOG_ENFORCEMENT_MODE=strict`، وطبّق: `docker compose up -d`.
4. راجع الإنذارات بـ `/soc` وعلّم الكاذبة "إنذار كاذب": ترجع تدخل خط الأساس.

## الأمان
- **لا تفتح منفذ 443 او 22 بالراوتر للإنترنت (Port Forwarding).** السيرفر لازم ينفتح من داخل الشبكة بس.
- انتبه: Docker يفتح منافذه (80 و 443) حتى لو جدار ufw يمنعها، فالحماية الحقيقية هي إنك ما تفتحها بالراوتر.
- حدّث النظام كل فترة: `sudo apt update && sudo apt upgrade`، وبالمشروع: `git pull && docker compose up -d --build`.
- نسخ احتياطي يومي: `docker compose exec api python backup.py create`.

## مشاكل شائعة
| المشكلة | السبب والحل |
|---|---|
| `tcpdump` يشوف ترافيك السيرفر بس | الـ mirror غلط: المصدر لازم منفذ الراوتر، والوجهة منفذ بطاقة الالتقاط، والاتجاه الاثنين |
| conn.log فارغ | Zeek على البطاقة الغلط (`node.cfg`)، او البطاقة طافية: `sudo systemctl status capture-nic` |
| أجهزة الواي فاي ما تطلع | ترافيكها ما يمر بالسويچ: شوف ملاحظة الواي فاي بالقسم 2 |
| الجامع يطلع 401 | `FOG_COLLECTOR_KEY` غلط او المستخدم انحذف |
| `/health` يرجع 503 | Postgres او Redis واكفين: `docker compose ps` و `docker compose logs postgres redis` |
| إنذارات كاذبة هواية بأول يوم | طبيعي قبل خط الأساس: كمّل أسبوع التعلّم (القسم 10) |
