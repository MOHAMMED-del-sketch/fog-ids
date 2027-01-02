"use strict";
// كل البيانات من المهاجم (نص الإيميل، رسالة المحادثة، اسم المرسل)، فتنكتب بـ textContent فقط، ابداً innerHTML.
let token = sessionStorage.getItem("fog_token") || "";
// دخول شاشة العرض التلقائي: سكربت الإقلاع يفتح /soc#t=<token> بتوكن قصير (مو المفتاح، المفتاح ما يطلع من السيرفر).
// ينخزن بذاكرة الجلسة وينمسح من الرابط فوراً حتى ما يبقى بتاريخ المتصفح.
(function () {
  const m = location.hash.match(/(?:^#|&)t=([^&]+)/);
  if (m) {
    try { token = decodeURIComponent(m[1]); sessionStorage.setItem("fog_token", token); } catch { /* ignore */ }
    history.replaceState(null, "", location.pathname + location.search);
  }
})();
let me = null;
const $ = (id) => document.getElementById(id);
const el = (tag, text, cls) => { const e = document.createElement(tag); if (text !== undefined) e.textContent = text; if (cls) e.className = cls; return e; };
const time = (t) => t ? new Date(t * 1000).toLocaleString() : "";
const sev = (s) => el("span", s, "sev " + (["high","medium","low","none"].includes(s) ? s : "none"));
function say(text, bad) { $("msg").textContent = text; $("msg").className = bad ? "err" : "muted"; }

async function api(path, body) {
  const opts = { method: body === undefined ? "GET" : "POST", headers: { "Authorization": "Bearer " + token } };
  if (body !== undefined) { opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
  const r = await fetch(path, opts);
  if (r.status === 401) { logout("انتهت الجلسة، ادخل مرة ثانية"); throw new Error("401"); }
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail || data));
  return data;
}

$("login").onclick = async () => {
  const key = $("key").value.trim(), code = $("code").value.trim();
  if (!key) return say("ادخل المفتاح", true);
  try {
    const r = await fetch("/auth/token", { method: "POST", headers: { "Content-Type": "application/json", "X-API-Key": key },
      body: JSON.stringify(code ? { code } : {}) });
    const data = await r.json();
    if (!r.ok) return say(data.detail || "فشل الدخول", true);
    token = data.token; sessionStorage.setItem("fog_token", token);
    $("key").value = ""; $("code").value = "";
    start();
  } catch (e) { say(e.message, true); }
};
$("logout").onclick = () => logout("طلعت");
function logout(text) { token = ""; me = null; AskPanel.hide(); sessionStorage.removeItem("fog_token");
  $("app").classList.add("hidden"); $("logout").classList.add("hidden"); $("who").textContent = ""; say(text); }

async function start() {
  try { me = await api("/whoami"); } catch (e) { return; }
  $("who").textContent = `${me.name} · ${me.role}${me.mfa ? " · MFA ✓" : ""}`;
  $("app").classList.remove("hidden"); $("logout").classList.remove("hidden");
  say(me.role === "admin" && !me.mfa ? "دخلت بدون MFA: عمليات المدير (الموافقات، التدقيق) تحتاج كود المصادقة." : "");
  loadIncidents(); loadCards();
}

let tab = "incidents";
document.querySelectorAll("[data-tab]").forEach(b => b.onclick = () => {
  tab = b.dataset.tab;
  document.querySelectorAll("[data-tab]").forEach(x => x.classList.toggle("on", x === b));
  ["incidents","sites","labels","mutes","baseline","audit"].forEach(t => $("tab-" + t).classList.toggle("hidden", t !== tab));
  ({ incidents: loadIncidents, sites: loadSites, labels: loadLabels, mutes: loadMutes, baseline: loadBaseline, audit: loadAudit })[tab]();
});
// شاشة عرض تبقى مفتوحة: كل ثانية نسأل /changes (رقمين بس)، ونعيد التحميل بس لما يجي إنذار او موقع جديد.
// وكل 30 ثانية تحميل كامل (تغيير حالة حادثة من شاشة ثانية). ما نحدّث والمستخدم فاتح قائمة، حتى ما تنسد بيده
let seen = null, lastFull = 0, busy = false;
setInterval(async () => {
  if (!me || busy) return;
  busy = true;
  try {
    const now = await api("/changes");
    // السؤال الفوري اول، حتى والصفحة بتبويب ثاني (العدد يبين بعنوان التبويب). الـ viewer ما يقدر يجاوب فما ينسأل
    if (me && me.role !== "viewer") await AskPanel.poll(now.alert);
    if (document.hidden || (document.activeElement && document.activeElement.tagName === "SELECT")) return;
    const full = Date.now() - lastFull >= 30000;
    const newAlert = !seen || now.alert !== seen.alert, newSite = !seen || now.site !== seen.site;
    seen = now;
    if (full) lastFull = Date.now();
    if (full || newAlert) await loadCards();
    if (tab === "incidents" && (full || newAlert)) await loadIncidents();
    else if (tab === "sites" && (full || newSite || newAlert)) await loadSites();
  } catch (e) {} finally { busy = false; }
}, 1000);
$("refresh").onclick = loadIncidents; $("f-status").onchange = loadIncidents; $("f-source").onchange = loadIncidents;

async function loadCards() {
  const all = await api("/incidents?limit=1000&status=open");
  const c = $("cards"); c.replaceChildren();
  const add = (n, label) => { const d = el("div", undefined, "card"); d.append(el("b", n), el("span", label)); c.append(d); };
  add(all.length, "حوادث مفتوحة");
  add(all.filter(i => i.severity === "high").length, "خطورة عالية");
  add(all.reduce((s, i) => s + i.alert_count, 0), "إنذارات بالحوادث المفتوحة");
  try { add((await api("/labels")).length, "بانتظار الموافقة"); } catch (e) {}
}

// أنواع إنذار الشبكة بالعربي. الموديل يعطي أقرب نوع شافه بالتدريب (بيانات مختبر)، فهو تخمين مو دليل
const CONFIRMED = { threat_intel_match: "عنوان بقائمة خبيثة", malicious_site: "موقع بقائمة خبيثة",
  signature_match: "توقيع Suricata", horizontal_scan: "يفحص أجهزة الشبكة", vertical_scan: "يفحص منافذ جهاز",
  flood: "إغراق اتصالات", slow_scan: "فحص بطيء", persistent_failed_connections: "محاولات اتصال فاشلة متكررة" };
const GUESS = { injection: "يشبه حقن ويب", xss: "يشبه XSS", dos: "يشبه إغراق DoS", ddos: "يشبه إغراق DDoS",
  scanning: "يشبه فحص", backdoor: "يشبه باب خلفي", c2: "يشبه تحكم عن بعد", mitm: "يشبه تنصت MITM",
  password: "يشبه تخمين كلمات سر", ransomware: "يشبه برنامج فدية", attack: "يشبه هجوم",
  unknown_anomaly: "غريب عن ترافيك شبكتك" };
function kindInfo(kind, source) {
  if (source !== "network") return { text: kind, tag: null };
  if (kind.startsWith("signature:")) return { text: kind.slice(10).trim(), tag: "confirmed" };
  if (CONFIRMED[kind]) return { text: CONFIRMED[kind], tag: "confirmed" };
  return { text: GUESS[kind] || kind, tag: "guess" };
}
function kindCell(kind, source) {
  const k = kindInfo(kind, source), td = el("td");
  if (k.tag) td.append(el("span", k.tag === "confirmed" ? "دليل مؤكد" : "تخمين", "sev " + (k.tag === "confirmed" ? "high" : "warn")), " ");
  td.append(el("span", k.text));
  return td;
}

async function loadIncidents() {
  const q = new URLSearchParams({ limit: 200 });
  if ($("f-status").value) q.set("status", $("f-status").value);
  if ($("f-source").value) q.set("source", $("f-source").value);
  const rows = await api("/incidents?" + q);
  const body = $("incidents"); body.replaceChildren();
  if (!rows.length) { const tr = el("tr"); const td = el("td", "ماكو حوادث", "muted"); td.colSpan = 8; tr.append(td); body.append(tr); }
  for (const i of rows) {
    const tr = el("tr", undefined, "click");
    const s = el("td"); s.append(sev(i.severity));
    // اسم الحادثة = اول إنذار بس، فنبين أكثر الأنواع والمواقع داخلها
    const kinds = (i.kinds && i.kinds.length ? i.kinds : [{ value: i.kind, count: i.alert_count }]);
    const kcell = el("td");
    for (const k of kinds) { const c = kindCell(k.value, i.source); c.append(el("span", ` ×${k.count}`, "muted"));
      const line = el("div"); line.append(...c.childNodes); kcell.append(line); }
    if (i.domains && i.domains.length) kcell.append(el("div", "المواقع: " + i.domains.map(d => `${d.value} ×${d.count}`).join(" · "), "muted"));
    tr.append(el("td", i.id), s, el("td", i.source), el("td", i.entity), kcell, el("td", i.alert_count),
      el("td", time(i.last_ts)), el("td", i.status));
    tr.onclick = () => showIncident(i);
    body.append(tr);
  }
}

// الشرح العربي (explain.js) فوق، والـ JSON الأصلي مطوي تحته للي يريد يتأكد
function explainBox(a) {
  const x = explainAlert(a), box = el("div", undefined, "explain hidden");
  box.append(el("b", "شنو صار؟"), el("p", x.what));
  const strength = el("p", "قوة الدليل: ");
  strength.append(el("span", x.strengthText, "strength " + x.strength)); box.append(strength);
  for (const [title, items] of [["ليش النظام اعتبره هجوم؟", x.why], ["شنو ممكن يخليه إنذار كاذب؟", x.doubt],
    ["شلون تتأكد؟", x.check], ["معلومات إضافية", x.facts]]) {
    if (!items.length) continue;
    const ul = el("ul"); for (const t of items) ul.append(el("li", t));
    box.append(el("b", title), ul);
  }
  const raw = el("details"); raw.append(el("summary", "البيانات الخام (JSON)"), el("pre", JSON.stringify(a.detail, null, 2)));
  box.append(raw);
  return box;
}

async function showIncident(inc) {
  const box = $("detail"); box.replaceChildren(el("h3", `حادثة #${inc.id} · ${inc.entity}`));
  const actions = el("div", undefined, "row");
  for (const [st, label] of [["investigating","قيد التحقيق"],["closed","إغلاق"],["open","إعادة فتح"]]) {
    const b = el("button", label);
    b.onclick = async () => { try { await api(`/incidents/${inc.id}/status`, { status: st }); inc.status = st; loadIncidents(); loadCards(); say(`الحادثة #${inc.id}: ${label}`); } catch (e) { say(e.message, true); } };
    actions.append(b);
  }
  box.append(actions);
  const alerts = await api(`/alerts?incident_id=${inc.id}&limit=50`);
  const table = el("table"); const head = el("tr");
  ["#","الوقت","الخطورة","النوع","الموقع","رأي المحلل",""].forEach(h => head.append(el("th", h)));
  const thead = el("thead"); thead.append(head); table.append(thead);
  const tbody = el("tbody"); table.append(tbody);
  for (const a of alerts) {
    const tr = el("tr"); const s = el("td"); s.append(sev(a.severity));
    const btns = el("td"); const row = el("div", undefined, "row");
    for (const [lab, text, cls] of [["true_positive","هجوم حقيقي","ok"],["false_positive","إنذار كاذب","bad"]]) {
      const b = el("button", text, cls);
      b.onclick = async () => { try { const r = await api(`/alerts/${a.id}/feedback`, { label: lab });
        const muted = lab === "false_positive" ? await muteSignature(a) : "";
        say(muted ? `انحفظ. ${muted}` : r.status === "pending_review" ? `انرسل للمراجعة (#${r.label_id})` + (r.auto_check.block ? " ⚠ الفحص الآلي رفضه: " + r.auto_check.reasons.join("، ") : "") : "انحفظ");
        showIncident(inc); } catch (e) { say(e.message, true); } };
      row.append(b);
    }
    const show = el("button", "التفاصيل"); const why = explainBox({ entity: inc.entity, ...a });
    show.onclick = () => why.classList.toggle("hidden");
    row.append(show); btns.append(row);
    tr.append(el("td", a.id), el("td", time(a.ts)), s, kindCell(a.kind, a.source),
      el("td", a.domain || (a.detail && a.detail.dst_ip) || "—", "domain"),
      el("td", a.feedback ? `${a.feedback} (${a.feedback_by})` : "—"), btns);
    tbody.append(tr);
    const tr2 = el("tr"); const td2 = el("td"); td2.colSpan = 7; td2.append(why); tr2.append(td2); tbody.append(tr2);
  }
  box.append(table);
}

async function loadLabels() {
  const body = $("labels"); body.replaceChildren();
  let rows; try { rows = await api("/labels"); } catch (e) { return say(e.message, true); }
  if (!rows.length) { const tr = el("tr"); const td = el("td", "ماكو شي ينتظر", "muted"); td.colSpan = 6; tr.append(td); body.append(tr); }
  for (const l of rows) {
    const chk = l.auto_check || {};
    const check = el("td", chk.block ? "⚠ مرفوض: " + (chk.reasons || []).join("، ") : ((chk.warnings || []).join("، ") || "✓ سليم"), chk.block ? "err" : "");
    const p = l.payload || {};
    const content = el("td"); content.append(el("pre", p.connection ? JSON.stringify(p.connection) : `[${p.label}] ${p.subject || ""}\n${(p.body || "").slice(0, 600)}`));
    const act = el("td"); const row = el("div", undefined, "row");
    const own = me && l.proposed_by === me.name;
    for (const [d, text, cls] of [["approve","موافقة","ok"],["reject","رفض","bad"]]) {
      const b = el("button", text, cls); b.disabled = own; if (own) b.title = "ما تقدر تراجع اقتراحك (أربع عيون)";
      b.onclick = async () => {
        let override = false;
        if (d === "approve" && chk.block) { override = confirm("الفحص الآلي رفض هذي العينة. الموافقة رغمه تنسجل باسمك بالتدقيق. متأكد؟"); if (!override) return; }
        try { await api(`/labels/${l.id}/${d}`, { override }); say(`#${l.id}: ${text}`); loadLabels(); loadCards(); } catch (e) { say(e.message, true); }
      };
      row.append(b);
    }
    act.append(row);
    const tr = el("tr");
    tr.append(el("td", l.id), el("td", l.kind), el("td", l.proposed_by), check, content, act);
    body.append(tr);
  }
}

async function loadMutes() {
  const body = $("mutes"); body.replaceChildren();
  let rows; try { rows = await api("/mutes"); } catch (e) { return say(e.message, true); }
  if (!rows.length) { const tr = el("tr"); const td = el("td", "ماكو قواعد مسكتة", "muted"); td.colSpan = 6; tr.append(td); body.append(tr); }
  for (const m of rows) {
    const b = el("button", "إلغاء الإسكات"), act = el("td"), tr = el("tr");
    b.onclick = async () => { try { await api(`/mutes/${m.id}/cancel`, {}); say("القاعدة رجعت تنبّه"); loadMutes(); } catch (e) { say(e.message, true); } };
    act.append(b);
    tr.append(el("td", m.entity), el("td", m.signature, "domain"), el("td", m.created_by), el("td", time(m.expires_ts)),
      el("td", m.hits + (m.last_hit_ts ? ` (آخرها ${time(m.last_hit_ts)})` : "")), act);
    body.append(tr);
  }
}

const RISK = { high: "خطير", medium: "مشبوه", low: "انتباه", none: "ماكو مؤشر" };
// "انتباه" مو أخضر: الأخضر يوحي إن الموقع آمن
const riskBadge = (r) => { const b = el("span", RISK[r] || r, "sev " + ({ high: "high", medium: "medium", low: "warn" }[r] || "none")); return b; };
$("s-refresh").onclick = () => loadSites(); $("s-device").onchange = () => loadSites();
$("s-hours").onchange = () => loadSites(); $("s-risky").onchange = () => loadSites();
// المتصفح ممكن يبقى حافظ soc.html القديم (بدون المربع) ويا soc.js الجديد: ما نخلي هذا يوقف الصفحة كلها
const bgBox = () => $("s-bg") || { checked: false };
if ($("s-bg")) $("s-bg").onchange = () => loadSites();
const openSites = new Set();  // المجموعات اللي المستخدم فاتح أسماءها: تبقى مفتوحة ويا التحديث التلقائي

async function loadSites() {
  // سطر لكل تطبيق او موقع أصلي (cnn.com، Instagram) بدل كل اسم سيرفر، والخلفية مخفية الا إذا انطلب
  const q = new URLSearchParams({ hours: $("s-hours").value, limit: 500, group: "true", background: bgBox().checked });
  if ($("s-device").value) q.set("src_ip", $("s-device").value);
  if ($("s-risky").checked) q.set("risky", "true");
  let data; try { data = await api("/sites?" + q); } catch (e) { return say(e.message, true); }
  // الأجهزة: بطاقة لكل جهاز (تضغطها تشوف مواقعه بس)، والقائمة المنسدلة
  const pick = $("s-device"), chosen = pick.value, cards = $("s-devices");
  pick.replaceChildren(el("option", "كل الأجهزة")); pick.options[0].value = "";
  cards.replaceChildren();
  for (const d of data.devices) {
    const o = el("option", d.src_ip); o.value = d.src_ip; pick.append(o);
    const c = el("div", undefined, "card pick" + (d.risky ? " risky" : "") + (d.src_ip === chosen ? " sel" : ""));
    c.append(el("b", d.risky ? `${d.risky} ⚠` : d.sites), el("span", `${d.src_ip} · ${d.sites} موقع` + (d.risky ? ` · ${d.risky} بيها خطورة` : "")));
    c.onclick = () => { pick.value = d.src_ip === pick.value ? "" : d.src_ip; loadSites(); };
    cards.append(c);
  }
  pick.value = chosen;
  const body = $("sites"); body.replaceChildren();
  if (!data.sites.length) { const tr = el("tr"); const td = el("td", "ماكو مواقع بهذي الفترة (تأكد إن جامع Zeek شغال)", "muted"); td.colSpan = 6; tr.append(td); body.append(tr); }
  for (const s of data.sites) {
    const tr = el("tr", undefined, "click"); const r = el("td"); r.append(riskBadge(s.risk));
    const key = s.src_ip + "|" + (s.app || s.site);
    const who = el("td", undefined, "domain");
    who.append(el("b", s.app || s.site));
    if (s.app && !s.background) who.append(el("span", " · " + s.site, "muted"));
    const names = s.names || [];
    if (names.length > 1) who.append(el("span", ` (${names.length} اسم ▾)`, "muted"));
    tr.append(el("td", time(s.last_ts)), el("td", s.src_ip), who, r, el("td", s.visits),
      el("td", s.reasons.join(" · ") || "—", s.risk === "none" ? "muted" : ""));
    // تضغط السطر: تبين أسماء السيرفرات اللي داخله (edition.cnn.com، cdn.cnn.com ...)
    const sub = el("tr", undefined, openSites.has(key) ? "" : "hidden"); const td = el("td"); td.colSpan = 6;
    td.append(el("div", names.map(n => `${n.domain} ×${n.visits}` + (n.risk !== "none" ? ` ⚠ ${RISK[n.risk]}` : "")).join(" · "), "muted domain"));
    sub.append(td);
    tr.onclick = () => { sub.classList.toggle("hidden"); sub.classList.contains("hidden") ? openSites.delete(key) : openSites.add(key); };
    body.append(tr, sub);
  }
}

$("s-check-btn").onclick = async () => {
  const out = $("s-check-out"); out.replaceChildren();
  const name = $("s-check").value.trim(); if (!name) return;
  try {
    const r = await api("/sites/check?domain=" + encodeURIComponent(name));
    out.append(riskBadge(r.risk), el("span", ` ${r.domain} (${r.score}/100) `), el("span", r.reasons.join(" · ") || "ماكو علامة خطورة بالاسم ولا بالقوائم", "muted"));
  } catch (e) { out.append(el("span", e.message, "err")); }
};
$("s-check").onkeydown = (e) => { if (e.key === "Enter") $("s-check-btn").click(); };

async function loadBaseline() { try { $("baseline").textContent = JSON.stringify(await api("/baseline/status"), null, 2); } catch (e) { $("baseline").textContent = e.message; } }

async function loadAudit() {
  const body = $("audit"); body.replaceChildren();
  let rows; try { rows = await api("/audit?limit=200"); } catch (e) { return say(e.message, true); }
  for (const r of rows) { const tr = el("tr"); tr.append(el("td", time(r.ts)), el("td", `${r.user || "—"} (${r.role || "—"})`), el("td", `${r.method} ${r.path}`), el("td", r.status), el("td", r.ip)); body.append(tr); }
}
$("verify").onclick = async () => { try { const v = await api("/audit/verify");
  $("verify-out").textContent = v.ok ? `✓ السجل سليم (${v.checked} سطر)` : `✗ السجل انلعب بيه عند السطر #${v.broken_at_id}`;
  $("verify-out").className = v.ok ? "" : "err"; } catch (e) { say(e.message, true); } };

if (token) start();
