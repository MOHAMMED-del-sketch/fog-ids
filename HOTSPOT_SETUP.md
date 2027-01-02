# اختبار المشروع بالبيت: لابتوب سيرفر + Hotspot (بدون سويچ)

الفكرة: اللابتوب ياخذ النت من راوتر البيت بالكيبل، ويسوي **Hotspot واي فاي**. الأجهزة اللي تريد تراقبها
(موبايلك، لابتوب ثاني) تتصل على الـ Hotspot بدل الراوتر، فكل ترافيكها **يمر من اللابتوب**.
Zeek و Suricata يراقبون الـ Hotspot، والمشروع يحلل الاتصالات ويطلع الإنذارات بـ `/soc`.

```
[الإنترنت] ── [راوتر البيت] ══ كيبل Ethernet ══ [اللابتوب = السيرفر] ))) Hotspot "FOG-LAB" ))) [موبايل] [لابتوب ثاني]
                                                  Zeek + Suricata + FOG IDS
```

## شنو يسوي وشنو ما يسوي (اقرا هذا أول)
| | |
|---|---|
| ✅ يشوف | كل اتصالات الأجهزة المتصلة على الـ Hotspot، وكل جهاز بعنوانه الخاص (`10.42.0.x`) |
| ✅ يكشف | فحص المنافذ، تخمين كلمات السر، أنماط ترافيك غريبة (الموديل)، توقيعات هجمات معروفة (Suricata)، عناوين بقوائم التهديد |
| ✅ يطلع إنذارات | بـ `/soc`: الإنذارات والحوادث، كل وحدة بعنوان الجهاز |
| ❌ ما يشوف | الأجهزة المتصلة على راوتر البيت مباشرة (مو على الـ Hotspot) |
| ❌ ما يقرا | محتوى الإيميلات والرسائل: كلها مشفرة (HTTPS). يشوف بس اسم الموقع. التصيد تختبره بلصق الرابط أو الرسالة بالواجهة (القسم 9) |
| ⚠️ المنع | المشروع يقرر "block" ويسجله، **بس ما يقطع البكتات بنفسه**. المنع اليدوي بالقسم 10 |

## 1. اللي تحتاجه
- **لابتوب:** رام 8 GB على الأقل (16 GB أحسن)، ومساحة 64 GB فارغة او اكثر، **ومنفذ Ethernet** (او محوّل USB الى Ethernet).
- **كيبل Ethernet** من راوتر البيت للابتوب.
- **فلاشة 8 GB** لتنصيب Ubuntu.

> ⚠️ تنصيب Ubuntu بالطريقة اللي تحت **يمسح Windows وكل الملفات على اللابتوب.** انقل ملفاتك قبل.

## 2. تنصيب Ubuntu Desktop
للابتوب نستخدم **Ubuntu Desktop 24.04 LTS** (مو Server): الواي فاي والـ Hotspot أسهل بيه، وبيه واجهة رسومية.
1. نزّل الـ ISO من `ubuntu.com/download/desktop`.
2. نزّل **Rufus** من `rufus.ie` على حاسبتك الويندوز، واكتب الـ ISO على الفلاشة.
3. اشبك الفلاشة باللابتوب، وشغّله واضغط زر قائمة الـ Boot (غالباً `F12` او `F11` او `Esc` او `F9`)، واختار الفلاشة.
4. اختار **Install Ubuntu** ← **Erase disk and install Ubuntu**، وكمّل التنصيب.

بعد التنصيب افتح **Terminal** (`Ctrl + Alt + T`). كل الأوامر الجاية تنكتب بيه.

## 3. خلّي اللابتوب يشتغل مثل السيرفر
اللابتوب ينام لما تسد الغطاء، والسيرفر لازم يبقى شغال:
```bash
sudo apt update && sudo apt install -y git curl ethtool tcpdump acl iw openssh-server
sudo sed -i 's/^#\?HandleLidSwitch=.*/HandleLidSwitch=ignore/; s/^#\?HandleLidSwitchExternalPower=.*/HandleLidSwitchExternalPower=ignore/' /etc/systemd/logind.conf
sudo systemctl mask sleep.target suspend.target hibernate.target hybrid-sleep.target
sudo systemctl restart systemd-logind
```
وخلّيه دائماً مشبوك بالشاحن.

(`openssh-server` حتى تكدر تتحكم بيه من حاسبتك الويندوز: `ssh اسمك@عنوان-اللابتوب`.)

## 4. أسماء بطاقات الشبكة
```bash
ip -br link
```
راح يطلع شي مثل:
- `enp3s0` او `eno1`: هذا **الكيبل** (Ethernet). نسميه بالدليل **`ETH_NIC`**.
- `wlp2s0` او `wlo1`: هذا **الواي فاي**. نسميه **`WIFI_NIC`**.

**بكل الأوامر الجاية بدّل `ETH_NIC` و `WIFI_NIC` بالأسماء اللي طلعتلك.**

اشبك الكيبل من الراوتر، وتأكد إن النت يشتغل منه: `ping -c 3 google.com`.

## 5. الـ Hotspot
تأكد إن الواي فاي يدعم وضع الـ Hotspot (AP):
```bash
iw list | grep -A 10 "Supported interface modes" | grep -w AP
```
لازم يطلع سطر بيه `* AP`. إذا ما طلع شي، كارت الواي فاي ما يدعمه، وتحتاج USB Wi-Fi يدعم AP mode.

سوّي الـ Hotspot (غيّر كلمة السر، 8 حروف او اكثر):
```bash
sudo nmcli device wifi hotspot ifname WIFI_NIC con-name FOG-Hotspot ssid FOG-LAB password "اكتب-كلمة-سر-قوية"
sudo nmcli connection modify FOG-Hotspot connection.autoconnect yes
```
اللابتوب ياخذ العنوان **`10.42.0.1`**، والأجهزة المتصلة تاخذ `10.42.0.x`، والنت يوصلها من الكيبل.

**جرّب:** اتصل بموبايلك على شبكة `FOG-LAB`، وافتح أي موقع. لازم النت يشتغل.
وباللابتوب، تأكد إن ترافيك الموبايل يمر:
```bash
sudo tcpdump -i WIFI_NIC -nn -c 20
```
لازم تشوف عناوين `10.42.0.x` (الموبايل) تحجي ويا الإنترنت.

## 6. Zeek
```bash
echo 'deb http://download.opensuse.org/repositories/security:/zeek/xUbuntu_24.04/ /' | sudo tee /etc/apt/sources.list.d/zeek.list
curl -fsSL https://download.opensuse.org/repositories/security:zeek/xUbuntu_24.04/Release.key | gpg --dearmor | sudo tee /etc/apt/trusted.gpg.d/zeek.gpg > /dev/null
sudo apt update && sudo apt install -y zeek-lts
```
بالملف `/opt/zeek/etc/node.cfg` (`sudo nano /opt/zeek/etc/node.cfg`) خلّي:
```
[zeek]
type=standalone
host=localhost
interface=WIFI_NIC
```
وبالملف `/opt/zeek/etc/networks.cfg`:
```
10.42.0.0/24    FOG-LAB Hotspot
```
شغّله:
```bash
sudo /opt/zeek/bin/zeekctl deploy
echo "*/5 * * * * root /opt/zeek/bin/zeekctl cron" | sudo tee /etc/cron.d/zeek
sudo tail -f /opt/zeek/logs/current/conn.log
```
استخدم الموبايل شوية: لازم تطلع أسطر بيها `10.42.0.x`. (الاتصال ينكتب **لما يخلص**، فالأسطر تتأخر شوية.)

## 7. Suricata
```bash
sudo add-apt-repository -y ppa:oisf/suricata-stable
sudo apt install -y suricata
```
بالملف `/etc/suricata/suricata.yaml` (`sudo nano /etc/suricata/suricata.yaml`) عدّل:
- `HOME_NET: "[10.42.0.0/24]"`
- تحت `af-packet:` أول سطر: `- interface: WIFI_NIC`

وبالملف `/etc/default/suricata` خلّي `IFACE=WIFI_NIC`. بعدين:
```bash
sudo suricata-update
sudo suricata -T -c /etc/suricata/suricata.yaml
sudo systemctl enable --now suricata
sudo systemctl restart suricata
```
أمر `-T` لازم يخلص بدون أخطاء.

## 8. Docker والمشروع
```bash
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker $USER
```
**سوّي Log out وارجع ادخل** (او أعد تشغيل اللابتوب) حتى تشتغل صلاحية docker.

### ⚠️ خطوة لازمة: Docker يقطع نت الـ Hotspot
Docker يمنع تمرير الترافيك بين البطاقات، فبعد تنصيبه **الأجهزة على الـ Hotspot تنقطع عنها النت**. هذي الخدمة ترجّعه بكل تشغيل:
```bash
sudo tee /etc/systemd/system/hotspot-forward.service > /dev/null <<'EOF'
[Unit]
Description=Let FOG-LAB hotspot traffic pass Docker's forward block
After=docker.service
Requires=docker.service
[Service]
Type=oneshot
ExecStart=/usr/sbin/iptables -I DOCKER-USER -i WIFI_NIC -o ETH_NIC -j ACCEPT
ExecStart=/usr/sbin/iptables -I DOCKER-USER -i ETH_NIC -o WIFI_NIC -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload && sudo systemctl enable --now hotspot-forward
```
جرّب النت من الموبايل مرة ثانية: لازم يشتغل.

### نزّل الكود وشغّله
```bash
cd ~
git clone https://github.com/MOHAMMED-del-sketch/fog-ids.git
cd fog-ids
cp .env.example .env
python3 -c "import os,base64;[print(k+'='+base64.b64encode(os.urandom(32)).decode()) for k in ('FOG_DATA_KEY','FOG_JWT_KEY','FOG_AUDIT_KEY','FOG_BACKUP_KEY')]"
nano .env
```
الأمر قبل الأخير يطبع 4 مفاتيح: انسخها لملف `.env` مكان الأسطر الفارغة. وغيّر:

| المتغير | القيمة للاختبار |
|---|---|
| `POSTGRES_PASSWORD` | كلمة سر طويلة عشوائية (**مو** القيمة الموجودة بـ `.env.example`) |
| `FOG_DOMAIN` | `10.42.0.1` (ولو تريد تفتح اللوحة من حاسبة على راوتر البيت: `10.42.0.1, 192.168.x.x`) |
| `FOG_DEFAULT_SNI` و `FOG_TLS` | `10.42.0.1` و `internal` (بدونهم الدخول بعنوان IP يطلع `tlsv1 alert internal error`) |
| `FOG_ENFORCEMENT_MODE` | `monitor` (يكشف ويسجل) |
| `FOG_LEARNING_MODE` | `0` (حتى تطلع الإنذارات من هسه. راح تطلع إنذارات كاذبة أكثر لأن ماكو خط أساس بعد) |

احفظ (`Ctrl + O` ثم `Enter`) واطلع (`Ctrl + X`). شغّل (أول مرة تاخذ وقت: تبني الصورة وتنزّل موديلات ~3 GB):
```bash
docker compose up -d --build
docker compose ps
```
كل الخدمات لازم تكون `running` او `healthy`.

حساب الإدارة و MFA (امسح الـ QR بتطبيق Google Authenticator او Microsoft Authenticator، **واحفظ المفتاح اللي يطلع**):
```bash
docker compose exec -u root api python manage.py create-user admin admin
docker compose exec -u root api python manage.py enroll-mfa admin
```

### اربط Zeek و Suricata بالمشروع
```bash
docker compose exec -u root api python manage.py create-user collector analyst
sudo setfacl -R -m u:10001:rX /opt/zeek/spool/zeek /var/log/suricata
sudo setfacl -d -m u:10001:rX /opt/zeek/spool/zeek /var/log/suricata
nano .env
```
وضيف بآخر `.env`:
```
FOG_COLLECTOR_KEY=fog_...       المفتاح اللي طلع من أمر create-user collector
ZEEK_LOG_DIR=/opt/zeek/spool/zeek
SURICATA_LOG_DIR=/var/log/suricata
```
بعدين:
```bash
docker compose --profile zeek --profile suricata up -d
docker compose logs -f zeek-collector
```
لازم تشوف الجامع يرسل دفعات بدون أخطاء (اطلع بـ `Ctrl + C`).

## 9. افتح اللوحة واختبر
من الموبايل او اللابتوب الثاني (متصلين على `FOG-LAB`)، او من اللابتوب نفسه، افتح:
**`https://10.42.0.1/soc`** وادخل بحساب admin. المتصفح يحذرك من الشهادة أول مرة: عادي، اختار **Advanced ← Proceed**.

### اختبار 1: توقيع هجوم معروف (Suricata)
من جهاز متصل على `FOG-LAB`، افتح بالمتصفح (او بـ `curl`):
```
http://testmynids.org/uid/index.html
```
هذي صفحة آمنة مسوية لاختبار أنظمة الكشف. خلال ثواني لازم يطلع إنذار Suricata (`GPL ATTACK_RESPONSE id check returned root`).

### اختبار 2: فحص منافذ (Zeek + الموديل)
من لابتوب ثاني **متصل على `FOG-LAB`**، افحص السيرفر نفسه:
```bash
nmap -sS -p 1-2000 10.42.0.1
```
خلال دقيقة لازم تطلع حادثة **scan** بعنوان ذاك الجهاز. (على Windows نصّب nmap من `nmap.org`.)
> افحص بس أجهزتك أنت. لا تفحص مواقع او شبكات مو إلك.

### اختبار 3: التصيد (Phishing)
البكتات مشفرة، فالتصيد ينختبر بالمحتوى نفسه: من الواجهة الصق رابط مشبوه او نص رسالة تصيد بصفحة فحص التصيد،
وشوف النتيجة. (الـ API: `POST https://10.42.0.1/phishing/predict`.)

### اختبار 4: ترافيك هجمات مسجّل (اختياري)
تكدر تنزّل ملفات `.pcap` لهجمات حقيقية (مثلاً من malware-traffic-analysis.net او مجموعة CIC-IDS2017) وتحللها:
```bash
mkdir -p ~/pcap-test && cd ~/pcap-test
/opt/zeek/bin/zeek -r الملف.pcap
chmod -R a+rX ~/pcap-test
cd ~/fog-ids
docker compose run --rm -v "$HOME/pcap-test:/pcap:ro" zeek-collector python zeek_collector.py /pcap/conn.log --once --url http://api:8000
```
(الأمر الأخير يشغّل الجامع مرة وحدة داخل Docker، ياخذ المفتاح من `.env`، ويطبع كم اتصال أرسل وكم إنذار طلع.)
> ملفات الـ pcap بيها ترافيك فايروسات حقيقي: Zeek يقراها بس وما يشغّلها، فهي آمنة هنا. لا تفتح أي ملف تنفيذي منها.

## 10. المنع (Block)
المشروع **يكشف ويقرر** (`action: block` بوضع `strict`)، بس ما يقطع البكتات بنفسه. للاختبار، تكدر تقطع جهاز يدوياً لما تشوف إنذاره:
```bash
sudo iptables -I DOCKER-USER -s 10.42.0.23 -j DROP        # يقطع نت الجهاز 10.42.0.23
sudo iptables -D DOCKER-USER -s 10.42.0.23 -j DROP        # يرجّعه
```
(بدّل `10.42.0.23` بعنوان الجهاز اللي بالإنذار.)
المنع التلقائي يحتاج إضافة: إما Suricata بوضع IPS (يقطع البكتات اللي تطابق التوقيعات)، او ربط إنذارات المشروع بالجدار الناري.

## مشاكل شائعة
| المشكلة | السبب والحل |
|---|---|
| الموبايل متصل على `FOG-LAB` بس ماكو نت | خدمة `hotspot-forward` (القسم 8): `sudo systemctl status hotspot-forward`، وتأكد إن `ETH_NIC` و `WIFI_NIC` صح |
| الـ Hotspot ما يطلع | الكارت ما يدعم AP (القسم 5)، او جرّب: `sudo nmcli connection up FOG-Hotspot` |
| `tcpdump` ما يشوف ترافيك الموبايل | الموبايل متصل على راوتر البيت مو على `FOG-LAB` |
| conn.log فارغ | Zeek على البطاقة الغلط (`node.cfg` لازم `WIFI_NIC`)، بعدين `sudo /opt/zeek/bin/zeekctl deploy` |
| الجامع يطلع `Permission denied` | أعد أوامر `setfacl` |
| الجامع يطلع 401 | `FOG_COLLECTOR_KEY` غلط |
| `https://10.42.0.1/soc` ما يفتح | `docker compose ps`، و `FOG_DOMAIN=10.42.0.1` بـ `.env`، بعدين `docker compose up -d` |
| اللابتوب ينام | أعد أوامر القسم 3 |

## الأمان
- **لا تسوي Port Forwarding** بالراوتر للابتوب. السيرفر للشبكة الداخلية بس.
- كلمة سر الـ Hotspot قوية، ولا تنطيها لغير أجهزتك.
- ملف `.env` لا ترفعه ولا ترسله لأحد.
- بعد الاختبار، إذا تريد مراقبة كل أجهزة البيت (مو بس اللي على الـ Hotspot)، كمّل بـ `SERVER_SETUP.md` (يحتاج سويچ Port Mirroring).
