"use strict";
// السؤال الفوري: أول ما يوصل إنذار جديد تطلع بطاقة "هجوم حقيقي لو كاذب؟" بدون ما الأدمن يفتح الحادثة.
// الإنذارات المتشابهة (نفس الحادثة والنوع والسبب) تجي بسؤال واحد ويا عددها: توقيع واحد ممكن يعلّم مئات الاتصالات.
// AskQueue بدون DOM حتى ينختبر بـ node. العرض بـ AskPanel (يستعمل الدوال المشتركة من soc.js).
const ASK_QUIET_MS = 5 * 60 * 1000; // بعد الجواب: نفس السؤال ما يرجع خلال 5 دقايق، والجديد ينحسب وينسأل بعدها

class AskQueue {
  constructor() { this.groups = new Map(); this.quiet = new Map(); this.ids = new Set(); }

  static key(a) {
    const d = a.detail || {}, s = d.signature;
    // التوقيع والاتصالات المرتبطة بيه = سؤال واحد: الحكم على التوقيع نفسه، مو على كل موقع اتصل بيه الجهاز بعده
    if (s) return [a.source, s.ip || a.entity, "signature", s.signature || s].join("|");
    return [a.source, a.entity, a.kind, a.domain || d.dst_ip || d.path || ""].join("|");
  }

  add(alerts, now) {
    for (const a of alerts.slice().sort((x, y) => x.id - y.id)) {
      if (this.ids.has(a.id) || a.feedback || !["medium", "high"].includes(a.severity)) continue;
      this.ids.add(a.id);
      const key = AskQueue.key(a), g = this.groups.get(key);
      if (g) { g.ids.push(a.id); g.alert = a; } else this.groups.set(key, { key, alert: a, ids: [a.id], arrived: now });
    }
  }

  // الأخطر اول، وبعده الأقدم
  ready(now) {
    const rank = (g) => g.alert.severity === "high" ? 0 : 1;
    return [...this.groups.values()].filter(g => (this.quiet.get(g.key) || 0) <= now)
      .sort((a, b) => rank(a) - rank(b) || a.arrived - b.arrived);
  }

  // ids = اللي انعرضت وقت الجواب. اللي وصل بعدها يبقى بالقائمة
  done(key, ids, now) {
    const g = this.groups.get(key);
    if (g) {
      const answered = new Set(ids);
      g.ids = g.ids.filter(i => !answered.has(i));
      if (!g.ids.length) this.groups.delete(key); else g.arrived = now;
    }
    for (const [k, until] of this.quiet) if (until <= now) this.quiet.delete(k);
    this.quiet.set(key, now + ASK_QUIET_MS);
  }
}

// "كاذب" على توقيع Suricata: نسكت القاعدة لهذا الجهاز. يرجع جملة للمستخدم، او "" إذا الإنذار مو من توقيع
async function muteSignature(a) {
  if (a.source !== "network" || !(a.detail && a.detail.signature)) return "";
  if (!me || me.role !== "admin" || !me.mfa) return "القاعدة ما انسكتت: الإسكات يحتاج admin داخل بكود MFA";
  const mute = (confirm) => api("/mutes", { alert_id: a.id, confirm });
  let r;
  try { r = await mute(false); } catch (e) {
    if (!e.message.startsWith("dangerous rule")) return "القاعدة ما انسكتت: " + e.message;
    const s = a.detail.signature;
    if (!confirm(`هذي قاعدة خطيرة:\n${s.signature || s}\n\nإذا سكّتّها، النظام ما ينبهك عنها لهذا الجهاز حتى لو صار هجوم حقيقي. متأكد إنها كاذبة؟`))
      return "القاعدة ما انسكتت، وراح تبقى تنبهك";
    try { r = await mute(true); } catch (e2) { return "القاعدة ما انسكتت: " + e2.message; }
  }
  return `القاعدة انسكتت للجهاز ${r.entity} لمدة ${r.days} يوم (تلغيها من تبويب "المسكتة")`;
}

const AskPanel = (() => {
  const queue = new AskQueue(), title = typeof document !== "undefined" ? document.title : "";
  let shown = null, last = null, sending = false;

  // اكبر رقم إنذار انشاف. null = الصفحة توها انفتحت: نسأل عن الجديد من هسه بس، مو عن القديم كله
  async function poll(latest) {
    if (last === null) { last = latest; return; }
    if (latest > last) {
      const from = last;
      queue.add(await api(`/alerts?after_id=${from}&min_severity=medium&limit=500`), Date.now());
      last = Math.max(from, latest);
    }
    render();
  }

  function count() { document.title = (n => n ? `(${n}) ⚠ ${title}` : title)(queue.ready(Date.now()).length); }

  function render() {
    const ready = queue.ready(Date.now());
    count();
    // السؤال المعروض ما يتبدل تحت إيد الأدمن: بس عدده يتحدث
    if (shown && queue.groups.has(shown.key)) {
      $("ask-more").textContent = more(ready.length, shown.group.ids.length); return;
    }
    shown = null;
    const box = $("ask");
    if (!ready.length) { box.classList.add("hidden"); box.replaceChildren(); return; }
    show(box, ready[0], ready.length);
  }

  function more(groups, same) {
    return [same > 1 ? `${same} إنذارات متشابهة، وجوابك يشملها كلها` : "", groups > 1 ? `${groups - 1} أسئلة ثانية تنتظر` : ""]
      .filter(Boolean).join(" · ");
  }

  function show(box, g, total) {
    const a = g.alert, x = explainAlert(a), late = g.arrived / 1000 - a.ts;
    shown = { key: g.key, group: g };
    const head = el("div", undefined, "row");
    head.append(el("b", "إنذار جديد: هجوم حقيقي لو كاذب؟"), sev(a.severity));
    const strength = el("p", "قوة الدليل: "); strength.append(el("span", x.strengthText, "strength " + x.strength));
    box.replaceChildren(head, el("p", x.what), strength, el("p", x.why[0] || ""));
    if (x.doubt[0]) box.append(el("p", "ممكن كاذب لأن: " + x.doubt[0], "muted"));
    box.append(el("p", `وقت الحدث: ${time(a.ts)}` + (late > 60 && a.detail && a.detail.connection
      ? ` (وصل بعد ${Math.round(late / 60)} دقيقة: Zeek يسجل الاتصال لما يخلص)` : ""), "muted"));
    const more_ = el("p", more(total, g.ids.length), "muted"); more_.id = "ask-more";
    const row = el("div", undefined, "row"), buttons = [];
    for (const [label, text, cls] of [["true_positive", "هجوم حقيقي", "ok"], ["false_positive", "إنذار كاذب", "bad"], [null, "مو متأكد"]]) {
      const b = el("button", text, cls); b.onclick = () => answer(label, buttons); buttons.push(b); row.append(b);
    }
    const open = el("button", "التفاصيل");
    open.onclick = () => { document.querySelector('[data-tab="incidents"]').click();
      showIncident({ id: a.incident_id, entity: a.entity }).then(() => $("detail").scrollIntoView()); };
    row.append(open); box.append(row, more_);
    // البطاقة الجديدة تطلع بنفس مكان القديمة: نص ثانية حتى ضغطة مزدوجة ما تجاوب على السؤال الجاي بالغلط
    buttons.forEach(b => b.disabled = true);
    setTimeout(() => { if (!sending) buttons.forEach(b => b.disabled = false); }, 500);
    box.classList.remove("hidden");
  }

  async function answer(label, buttons) {
    if (sending || !shown) return;
    const { key, group } = shown, ids = group.ids.slice(0, 500);
    sending = true; buttons.forEach(b => b.disabled = true);
    try {
      if (label) {
        const r = await api("/alerts/feedback/batch", { alert_ids: ids, label });
        const muted = label === "false_positive" ? await muteSignature(group.alert) : "";
        say(`انحفظ جوابك على ${r.count} إنذار` + (muted ? `. ${muted}` : "") + (r.status === "pending_review" ? `، وعينة وحدة راحت للمراجعة (#${r.label_id})` : ""));
      }
      queue.done(key, ids, Date.now()); shown = null;
    } catch (e) { say("ما انحفظ الجواب: " + e.message, true); buttons.forEach(b => b.disabled = false); }
    finally { sending = false; }
    render();
  }

  // انتهت الجلسة: نخفي البطاقة بس نتذكر آخر رقم، فبعد الدخول ينسأل عن اللي وصل بالغياب
  function hide() { shown = null; document.title = title; $("ask").classList.add("hidden"); $("ask").replaceChildren(); }
  return { poll, hide };
})();
if (typeof module !== "undefined") module.exports = { AskQueue, ASK_QUIET_MS };
