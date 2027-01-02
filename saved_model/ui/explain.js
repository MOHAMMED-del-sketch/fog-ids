"use strict";
// يحوّل JSON الإنذار لشرح عربي: شنو صار، ليش النظام اعتبره هجوم، شنو يشكك بيه، وشلون يتأكد الأدمن.
// قواعد ثابتة تقرا حقول الإنذار بس (ماكو LLM يخترع سبب). اللي ما مكتوب بالـ JSON ينكال عنه "ما معروف".
// يرجع نص عادي، و soc.js يعرضه بـ textContent: القيم جاية من المهاجم.
const explainAlert = (() => {
  // عزل اتجاه النص: حتى العنوان او اسم التوقيع الإنكليزي ما يخربط ترتيب الجملة العربية
  const v = (x) => `\u2068${String(x).slice(0, 300)}\u2069`;
  const has = (x) => x !== undefined && x !== null && x !== "" && x !== "-";
  const pct = (p) => v(`${(p * 100).toFixed(1)}%`);
  const ago = (s) => { s = Math.abs(s); return s < 90 ? `${Math.round(s)} ثانية` : `${Math.round(s / 60)} دقيقة`; };
  const size = (b) => v(b < 1024 ? `${b} B` : b < 1048576 ? `${(b / 1024).toFixed(1)} KB` : `${(b / 1048576).toFixed(1)} MB`);

  const STRENGTH = { strong: "قوي", medium: "متوسط", weak: "ضعيف" };
  const PORTS = { 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 443: "HTTPS", 445: "SMB",
    1433: "SQL Server", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 6379: "Redis" };
  const STATES = { S0: "محاولة اتصال بدون أي رد", REJ: "الطرف الثاني رفض الاتصال", SF: "اتصال اكتمل وانغلق طبيعي",
    S1: "اتصال انفتح وما انسجل إغلاقه", RSTO: "الجهاز اللي بدأ الاتصال قطعه", RSTR: "الطرف الثاني قطع الاتصال",
    RSTOS0: "بدأ الاتصال وقطعه قبل أي رد (شائع بفحص المنافذ)", SH: "بدأ الاتصال وانهاه بدون رد (شائع بفحص المنافذ)",
    OTH: "بداية الاتصال ما انشافت" };
  const ML_TYPES = { injection: "حقن ويب", xss: "XSS", dos: "إغراق DoS", ddos: "إغراق DDoS", scanning: "فحص شبكة",
    backdoor: "باب خلفي", c2: "تحكم عن بعد", mitm: "تنصت MITM", password: "تخمين كلمات سر", ransomware: "برنامج فدية" };

  // بداية اسم التوقيع = تصنيف كاتب القاعدة. [البداية، المعنى، القوة]
  const FAMILIES = [
    ["ET INFO", "معلومة عن استخدام تطبيق او خدمة، مو هجوم", "weak"],
    ["ET POLICY", "مخالفة سياسة محتملة، مو هجوم", "weak"],
    ["ET HUNTING", "علامة للتحري بس، تحتاج دليل ثاني", "weak"],
    ["ET USER_AGENTS", "نوع برنامج معين، مو هجوم بحد ذاته", "weak"],
    ["ET DNS", "استعلام DNS غير معتاد", "weak"],
    ["ET REMOTE_ACCESS", "برنامج تحكم عن بعد (مثل AnyDesk). عادي إذا انت تستخدمه، وخطير إذا محد يعرف عنه", "medium"],
    ["ET SCAN", "محاولة فحص او استطلاع", "medium"],
    ["ET DROP", "العنوان ضمن شبكات معروفة بالإجرام الإلكتروني", "medium"],
    ["ET CINS", "العنوان سمعته سيئة بقائمة عامة", "medium"],
    ["ET COMPROMISED", "العنوان معروف كجهاز مخترق", "medium"],
    ["ET MALWARE", "ترافيك يطابق برنامج خبيث معروف", "strong"],
    ["ET TROJAN", "ترافيك يطابق برنامج خبيث معروف", "strong"],
    ["ET EXPLOIT", "محاولة استغلال ثغرة معروفة", "strong"],
    ["ET WEB_SERVER", "محاولة هجوم على سيرفر ويب", "strong"],
    ["ET PHISHING", "علامة صفحة تصيد معروفة", "strong"],
    ["SURICATA", "ملاحظة تقنية من محرك Suricata عن شكل الحزم، وغالباً سببها الشبكة", "weak"]];
  const family = (sig) => FAMILIES.find(([p]) => String(sig || "").toUpperCase().startsWith(p));

  function place(d) {
    const port = d.dst_port, name = PORTS[port];
    return (has(d.domain) ? `${v(d.domain)} (${v(d.dst_ip || "?")})` : v(d.dst_ip || "عنوان غير معروف"))
      + (port ? ` على المنفذ ${v(port + (name ? ` / ${name}` : ""))}` : "");
  }

  function connectionFacts(c, out) {
    if (!c) return;
    const parts = [];
    if (STATES[c.conn_state]) parts.push(`${STATES[c.conn_state]} (${v(c.conn_state)})`);
    if (has(c.src_bytes) && has(c.dst_bytes)) parts.push(`أرسل ${size(c.src_bytes)} واستلم ${size(c.dst_bytes)}`);
    if (c.duration > 0) parts.push(`المدة ${v(c.duration.toFixed(1))} ثانية`);
    if (parts.length) out.facts.push("حالة الاتصال: " + parts.join("، ") + ".");
  }

  function behavior(b, out) {
    out.strength = "strong";
    const target = v(b.target || "?");
    if (b.behavior === "horizontal_scan") {
      out.what = "الجهاز يحاول يتصل بعدد كبير من العناوين بوقت قصير. هذا شكل فحص الشبكة.";
      out.why.push(`اتصل بـ ${v(b.distinct_hosts)} عنوان مختلف خلال دقيقة (الحد 30).`);
      if (has(b.no_reply)) out.why.push(`${pct(b.no_reply)} من المحاولات ما انرد عليها. الاستخدام العادي أغلبه ينرد عليه.`);
      out.doubt.push("برامج جرد الأجهزة وفحص الشبكة والتورنت ممكن تطلع نفس الشكل.");
      out.check.push("اسأل صاحب الجهاز: هل شغّل برنامج فحص بهذا الوقت؟ إذا لا، افصل الجهاز وافحصه.");
    } else if (b.behavior === "vertical_scan") {
      out.what = `الجهاز يجرّب منافذ كثيرة على جهاز واحد (${target}) حتى يلكى باب مفتوح.`;
      out.why.push(`جرّب ${v(b.distinct_ports)} منفذ مختلف خلال دقيقة (الحد 30).`);
      out.doubt.push("فحص أمني متفق عليه (مثل nmap منك او من شركة فحص) يطلع نفس الشكل.");
      out.check.push("هل اكو فحص مصرّح بيه بهذا الوقت؟ إذا لا، اعتبره استطلاع قبل هجوم.");
    } else if (b.behavior === "flood") {
      out.what = `الجهاز فتح عدد هائل من الاتصالات على هدف واحد (${target}).`;
      out.why.push(`${v(b.connections)} اتصال خلال دقيقة على نفس الهدف (الحد 500).`);
      out.doubt.push("نسخ احتياطي، اختبار ضغط، او برنامج معلّق يعيد الاتصال ممكن يسوي نفس الشي.");
      out.check.push("شوف هل الهدف صار بطيء او توقف، وأي برنامج على الجهاز يفتح هالاتصالات.");
    } else if (b.behavior === "slow_scan") {
      out.what = "الجهاز يجرّب عناوين كثيرة ببطء على مدار اليوم. المهاجم الصبور يسوي هيچ حتى ما ينكشف.";
      out.why.push(`${v(b.unanswered_hosts_24h)} عنوان مختلف ما رد عليه خلال 24 ساعة (الحد 100).`);
      out.doubt.push("التورنت وبعض الألعاب يتصلون بعناوين كثيرة ما ترد.");
      out.check.push("شوف هل الجهاز عليه تورنت او لعبة. إذا سيرفر او طابعة، فهذا مو طبيعي.");
    } else {
      out.strength = "medium";
      out.what = `الجهاز يعيد محاولة الاتصال بنفس الهدف (${target}) وكلها تفشل.`;
      out.why.push(`${v(b.attempts)} محاولة فاشلة خلال 10 دقايق (الحد 20). البرنامج الخبيث يسوي هيچ لما سيرفر التحكم مالته طافي.`);
      out.doubt.push("طابعة مطفية، سيرفر قديم انشال، او إعداد غلط ببرنامج عادي يسوي نفس الشي.");
      out.check.push("هل تعرف هذا الهدف؟ إذا خدمة قديمة عندك فهو غالباً إعداد غلط.");
    }
  }

  function network(a, d, out) {
    out.what = `الجهاز ${v(a.entity || (d.connection || {}).src_ip || "المذكور بالحادثة")} اتصل بـ ${place(d)}.`;
    if (String(a.kind).startsWith("signature:")) {
      const f = family(d.signature);
      out.strength = f ? f[2] : "medium";
      out.what = `Suricata شاف ترافيك من ${v(a.entity || "المصدر")} إلى ${place(d)} يطابق قاعدة معروفة.`;
      out.why.push(`القاعدة اللي تطابقت: ${v(d.signature)}${d.signature_id ? ` (رقمها ${v(d.signature_id)})` : ""}.`);
      if (f) out.why.push(`معنى هذا النوع من القواعد: ${f[1]}.`);
      if (has(d.category)) out.why.push(`تصنيف Suricata: ${v(d.category)}.`);
      out.doubt.push("التطابق يعني إن شكل الترافيك يشبه القاعدة. ما يثبت إن الهجوم نجح.");
      out.check.push("اقرا اسم القاعدة: هل يذكر برنامج تستخدمه انت فعلاً؟ إذا إي، فغالباً إنذار كاذب.");
      return;
    }
    if (a.kind === "malicious_site") {
      out.strength = "strong";
      out.what = `الجهاز ${v(a.entity || "المذكور بالحادثة")} طلب الموقع ${v(d.domain)}.`;
      for (const r of d.reasons || []) out.why.push(`الموقع ${v(r)}.`);
      out.doubt.push("القائمة ممكن تكون قديمة والموقع تنظّف. وطلب الاسم ما يعني إن الجهاز نزّل شي.");
      out.check.push("اسأل صاحب الجهاز هل فتح الموقع او ضغط رابط، وافحص الجهاز ببرنامج حماية.");
      return;
    }
    // نفس ترتيب api.py: القوائم، بعدها التوقيع، بعدها السلوك، بعدها تخمين الموديل. ونذكر كل الأدلة الموجودة
    const intel = d.threat_intel || [], s = d.signature, b = d.behavior, base = d.baseline;
    if (b) behavior(b, out);
    if (s && typeof s === "object") {
      const f = family(s.signature);
      if (!b) {
        out.strength = f && f[2] === "weak" ? "weak" : "medium";
        out.doubt.push("هذا دليل غير مباشر: القاعدة ما لازم تطابقت على هذا الاتصال نفسه. النظام يعلّم كل اتصالات "
          + "العنوان القريبة من وقت التوقيع (15 دقيقة افتراضياً)، فممكن يكون اتصال عادي.");
      }
      out.why.push(`العنوان ${v(s.ip)} (${s.role === "destination" ? "الطرف المستلم" : "الجهاز اللي بدأ الاتصال"}) طلع عليه توقيع Suricata `
        + `${s.seconds_ago < 0 ? "بعد" : "قبل"} هذا الاتصال بـ ${ago(s.seconds_ago || 0)}: ${v(s.signature)}.`);
      if (f) out.why.push(`معنى هذا النوع من القواعد: ${f[1]}.`);
      out.check.push("دوّر بنفس الفترة على إنذار التوقيع الأصلي، واحكم عليه هو. إذا كان كاذب، فهذا الإنذار كاذب وياه.");
    }
    if (intel.length) {
      out.strength = "strong";
      out.why.unshift(`العنوان ${intel.map(v).join("، ")} موجود بقائمة عناوين خبيثة معروفة.`);
      out.doubt.push("العناوين تتبدل أصحابها، والسيرفر المشترك ممكن بيه مواقع سليمة ويا موقع خبيث واحد.");
      out.check.push("شوف أي برنامج على الجهاز اتصل بهذا العنوان، وهل الاتصال يتكرر.");
    }
    const confirmed = b || s || intel.length, p = d.attack_probability;
    if (!confirmed) {
      const agree = base && base.anomalous && a.kind !== "unknown_anomaly";
      out.strength = agree ? "medium" : "weak";
      if (a.kind === "unknown_anomaly") {
        out.why.push("الاتصال يختلف عن الترافيك المعتاد بشبكتك (خط الأساس)، بس الموديل ما عرفه كهجوم معروف.");
      } else {
        out.why.push(`موديل الذكاء الاصطناعي قدّر احتمال الهجوم ${has(p) ? pct(p) : "عالي"}`
          + `${ML_TYPES[a.kind] ? `، وأقرب نوع يشبهه: ${ML_TYPES[a.kind]}` : ""}.`);
        if (agree) out.why.push("وخط الأساس هم شافه غريب عن ترافيك شبكتك، فالاثنين متفقين.");
        if (base && !base.anomalous) out.doubt.push("خط الأساس يشوفه مثل ترافيك شبكتك المعتاد، وهذا يضعف الشك.");
      }
      out.doubt.push("هذا تخمين من شكل الاتصال (الحجم، المدة، المنفذ)، مو دليل. والموديل ما يسجل أي رقم بالضبط خلاه يشك.");
      out.check.push("هل الموقع او الخدمة معروفة إلك؟ وهل الإنذار يتكرر على نفس الجهاز؟");
    } else if (has(p)) {
      (p >= 0.5 ? out.why : out.doubt).push(`موديل الذكاء الاصطناعي قدّر احتمال الهجوم بهذا الاتصال نفسه ${pct(p)}.`);
    }
    if (has(d.domain)) {
      out.facts.push(d.domain_source === "dns" ? "اسم الموقع من جواب DNS اللي استلمه الجهاز."
        : "اسم الموقع كتبه البرنامج نفسه، والبرنامج الخبيث يكدر يكتب اسم مزيف.");
    }
    connectionFacts(d.connection, out);
  }

  function apiAttack(a, d, out) {
    const who = v(a.entity || "عنوان غير معروف");
    if (a.kind === "brute_force_auth") {
      out.strength = "strong";
      out.what = `العنوان ${who} حاول يدخل للنظام مرات متتالية وفشل.`;
      out.why.push(`${v(d.failed_attempts)} محاولات دخول فاشلة خلال ${v(d.window_seconds)} ثانية على ${v(d.path)}.`);
      out.why.push("وصل للحد، فالنظام بدأ يرفض محاولاته مؤقتاً.");
      out.doubt.push("موظف ناسي مفتاحه او كود MFA، او برنامج بيه مفتاح قديم، يسوي نفس الشي.");
      out.check.push("هل هذا عنوان موظف عندك؟ اسأله هل حاول يدخل بهذا الوقت.");
    } else if (a.kind === "brute_force_keys") {
      out.strength = "strong";
      out.what = `العنوان ${who} يجرّب مفاتيح API عشوائية.`;
      out.why.push(`${v(d.distinct_bad_keys)} مفاتيح غلط ومختلفة خلال ${v(d.window_seconds)} ثانية. المستخدم العادي عنده مفتاح واحد.`);
      out.doubt.push("فحص أمني متفق عليه يطلع نفس الشكل.");
      out.check.push("إذا ماكو فحص مصرّح بيه، احظر العنوان وراجع سجل التدقيق.");
    } else if (a.kind === "recon_api_docs") {
      out.strength = "medium";
      out.what = `العنوان ${who} حاول يفتح صفحة توثيق الـ API المخفية.`;
      out.why.push(`طلب المسار ${v(d.path)}. هذي الصفحة مطفية بالإنتاج، والمهاجم يدوّر عليها حتى يعرف مسارات النظام.`);
      if (has(d.user_agent)) out.why.push(`البرنامج اللي طلبها عرّف نفسه بـ ${v(d.user_agent)} (ممكن يكون مزيف).`);
      out.doubt.push("مبرمج من عندكم ممكن يكون فتحها بالغلط. طلب واحد استطلاع، مو اختراق.");
      out.check.push("شوف هل نفس العنوان عنده إنذارات ثانية مثل تخمين الدخول.");
    } else return false;
  }

  const WAF = {
    sqli: "حقن SQL: يحاول يقرا او يغيّر قاعدة البيانات", xss: "XSS: يحاول يشغّل سكربت بمتصفح مستخدم ثاني",
    path_traversal: "يحاول يقرا ملفات من برة مجلد الموقع", command_injection: "يحاول يشغّل أوامر على السيرفر",
    code_injection: "يحاول يشغّل كود جوة التطبيق", ssrf: "يحاول يخلي السيرفر يطلب عناوين داخلية سرية",
    recon: "يدوّر على ملفات حساسة او صفحات إدارة معروفة", scanner: "البرنامج المرسل أداة فحص ثغرات معروفة",
    header_injection: "كود هجوم مخفي بهيدرات الطلب (مثل Log4Shell)" };
  function waf(a, d, out) {
    const ml = a.kind === "ml_detected" || a.kind === "ml_suspicious";
    out.strength = a.kind === "ml_suspicious" ? "weak" : ml ? "medium" : "strong";
    out.what = `العنوان ${v(a.entity || "غير معروف")} أرسل طلب ويب مشبوه: ${v(`${d.method || ""} ${d.path || ""}`.trim())}.`;
    out.why.push(ml ? `موديل الويب قدّر احتمال الهجوم ${has(d.ml_probability) ? pct(d.ml_probability) : "عالي"}، بدون ما تتطابق قاعدة معروفة.`
      : `الطلب طابق قاعدة هجوم معروفة. ${WAF[a.kind] || `النوع: ${v(a.kind)}`}.`);
    if (has(d.query)) out.facts.push(`النص المرسل بالرابط: ${v(d.query)}`);
    else if (!ml) out.facts.push("الرابط ما بيه نص إضافي، فالتطابق ممكن يكون بالمسار او بجسم الطلب او بالهيدرات. جسم الطلب ما ينحفظ.");
    if (has(d.user_agent)) out.facts.push(`البرنامج المرسل: ${v(d.user_agent)} (ممكن يكون مزيف)`);
    out.facts.push(a.kind === "ml_suspicious" ? "الطلب مرّ، وانسجل للمراجعة بس."
      : d.mode === "strict" ? "الطلب انحظر وما وصل للتطبيق." : "الطلب ما انحظر، لأن النظام بوضع المراقبة.");
    out.doubt.push("نص عادي بيه رموز برمجية، او فحص أمني متفق عليه، ممكن يطابق القاعدة.");
    out.check.push("شوف النص المرسل: هل يشبه إدخال مستخدم عادي؟ وهل نفس العنوان أرسل محاولات ثانية؟");
  }

  const MAIL = { display_name_spoof: "اسم المرسل يدّعي جهة، بس عنوانه من جهة ثانية", lookalike_sender_domain: "عنوان المرسل يقلّد موقع معروف",
    sender_domain_blocklisted: "موقع المرسل بقائمة خبيثة", reply_to_mismatch: "الرد يروح لعنوان غير المرسل",
    link_text_mismatch: "الرابط المكتوب غير الرابط الحقيقي", ip_address_link: "رابط لرقم IP بدل اسم موقع",
    punycode_link: "رابط بحروف تقلّد حروف ثانية", lookalike_link_domain: "رابط يقلّد موقع معروف",
    link_domain_blocklisted: "رابط لموقع بقائمة خبيثة", url_shortener: "رابط مختصر يخفي الوجهة",
    risky_tld: "امتداد موقع يكثر بيه الاحتيال", userinfo_in_link: "رابط بيه @ لإخفاء الموقع الحقيقي",
    double_extension_attachment: "مرفق بامتدادين (يتخفى كملف عادي)", risky_attachment: "مرفق يكدر يشغّل كود" };
  function mailSign(name) {
    const auth = /^(spf|dkim|dmarc)_(.+)$/.exec(name);
    if (auth) return `فحص هوية المرسل ${v(auth[1].toUpperCase())} نتيجته ${v(auth[2])}`;
    return MAIL[name] || v(name);
  }
  function phishing(a, d, out) {
    const signs = d.indicators || [];
    out.strength = signs.length && a.kind === "phishing" ? "strong" : signs.length || a.kind === "phishing" ? "medium" : "weak";
    out.what = `رسالة من ${v(a.entity || "مرسل غير معروف")}${has(d.subject) ? ` عنوانها ${v(d.subject)}` : ""} تشبه التصيد.`;
    if (has(d.probability)) out.why.push(`احتمال التصيد الكلي ${pct(d.probability)} (نص الرسالة ويا العلامات).`);
    for (const s of signs) out.why.push(mailSign(s) + ".");
    if (!signs.length) out.doubt.push("ماكو علامات بالمرسل او الروابط. الحكم من أسلوب النص بس.");
    out.doubt.push("رسائل التسويق والبنوك الحقيقية تستخدم أحياناً نفس أسلوب الاستعجال.");
    out.check.push("لا تضغط الرابط. اتصل بالمرسل برقم تعرفه من قبل واسأله.");
  }

  const LLM = { prompt_injection: "حقن أوامر: يحاول يخلي المساعد يتجاهل تعليماته", jailbreak: "كسر القيود: يحاول يلغي حدود المساعد",
    data_poisoning: "تسميم البيانات: يحاول يدخل معلومات غلط للتدريب", data_leakage: "يحاول يطلّع معلومات سرية",
    dos: "استنزاف: طلب ضخم يبطّئ النظام" };
  function llm(a, d, out) {
    const output = String(a.kind).startsWith("output_");
    out.strength = "medium";
    out.what = `المستخدم ${v(a.entity || "غير معروف")} أرسل رسالة للمساعد الذكي وانحظرت.`;
    out.why.push(output ? `المشكلة برد المساعد نفسه، مو بس بالرسالة: ${v(a.kind.slice(7).replace(/_/g, " "))}.`
      : `الحارس صنّفها: ${LLM[a.kind] || v(a.kind)}.`);
    if (has(d.message)) out.facts.push(`نص الرسالة: ${v(d.message)}`);
    out.doubt.push("سؤال عادي عن الأمن السيبراني ممكن بيه نفس الكلمات.");
    out.check.push("اقرا الرسالة: هل يسأل عن الموضوع، لو يأمر المساعد يخالف تعليماته؟");
  }

  const SOURCES = { network, api: apiAttack, waf, phishing, llm };
  return function explain(a) {
    const d = a.detail && typeof a.detail === "object" ? a.detail : {};
    const out = { what: "", strength: "weak", why: [], doubt: [], check: [], facts: [] };
    const known = SOURCES[a.source] && SOURCES[a.source](a, d, out) !== false;
    if (!known) {
      out.what = `إنذار من نوع ${v(a.kind)}.`;
      out.why.push("ماكو شرح جاهز لهذا النوع. اعتمد على البيانات الخام تحت.");
    }
    out.strengthText = known ? STRENGTH[out.strength] : "غير محدد";
    return out;
  };
})();
if (typeof module !== "undefined") module.exports = { explainAlert };
