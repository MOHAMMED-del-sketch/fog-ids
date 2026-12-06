# -*- coding: utf-8 -*-
"""
مراقب سلوك الأجهزة: يكمل موديل الشبكة اللي يحكم على كل اتصال لوحده.

اتصال واحد بدون رد شي عادي، لكن جهاز يتصل بـ 50 عنوان مختلف بدقيقة واغلبهم ما يردون
هو فحص شبكة (scan) او بوتنت ينتشر (Mirai, Hide and Seek). هذا اللي ما يشوفه الموديل
لأنه ما يربط الاتصالات ببعض. نفس فكرة كشف الـ scan بـ Zeek.

يكشف:
  horizontal_scan / vertical_scan / flood   خلال دقيقة
  persistent_failed_connections             بوت يعيد المحاولة على سيرفر C&C (20 محاولة فاشلة بـ 10 دقايق)
  slow_scan                                 المهاجم الصبور: 100 عنوان مختلف ما ردوا خلال 24 ساعة (low-and-slow).
                                            ما تنحسب: multicast/broadcast، والعناوين اللي الجهاز سأل DNS عن اسمها
                                            (الموبايل يفتح اتصالات مسبقة لمواقع وما يكملها؛ الفاحص ما يسأل عن أسماء)
كل إنذار سلوك ينطلع مرة وحدة لكل (جهاز، نوع، هدف) كل 10 دقايق. العناوين اللي الجهاز سأل DNS عنها ما تدخل
بالفحص الأفقي/العمودي، والمحاولات الفاشلة على خدمة شركة معروفة (TikTok، Apple...) ما تعتبر بحث عن C&C.
(جربنا كشف الانتظام "beaconing" وما كشف C&C بـ IoT-23 وزاد الإنذار الكاذب، فما اعتمدناه.)

الحالة بالذاكرة افتراضياً، وبـ Redis لو انضبط FOG_REDIS_URL: تبقى بعد إعادة التشغيل وتتشارك بين السيرفرات
(شغّل Redis مع AOF حتى ما تضيع: redis-server --appendonly yes).
"""
import ipaddress
import json
import secrets
from collections import defaultdict, deque

WINDOW_SECONDS = 60
FANOUT_HOSTS = 30  # عناوين مختلفة بالدقيقة = فحص افقي (horizontal scan)
FANOUT_PORTS = 30  # منافذ مختلفة على نفس الجهاز = فحص عمودي (vertical scan)
FLOOD_CONNECTIONS = 500  # اتصالات بالدقيقة على نفس الهدف = DoS/flood
MIN_NO_REPLY = 0.7  # الفحص اغلبه ما يرد عليه
RETRY_WINDOW_SECONDS = 600
RETRY_ATTEMPTS = 20  # محاولات فاشلة بـ 10 دقايق على نفس العنوان والمنفذ
SLOW_WINDOW_SECONDS = 86400
SLOW_SCAN_HOSTS = 100  # عناوين مختلفة ما ردت خلال 24 ساعة
MAX_TRACKED = 5000  # حد للذاكرة لكل جهاز (المهاجم ما يقدر يستنزف الذاكرة بملايين العناوين)
# نفس السلوك (جهاز، نوع، هدف) ينذر مرة وحدة كل 10 دقايق، مو على كل اتصال بعد ما يعبر الحد
# (تطبيق TikTok طلّع 2054 إنذار "محاولات فاشلة" بحادثة وحدة)
ALERT_COOLDOWN_SECONDS = 600


class MemoryState:
    def __init__(self):
        self.events = defaultdict(deque)  # src -> (ts, dst, port, replied, named)
        self.failures = defaultdict(deque)  # (src, dst, port) -> اوقات المحاولات الفاشلة
        self.unanswered = defaultdict(dict)  # src -> {dst: آخر محاولة بدون رد}
        self.alerted = {}  # (src, behavior, target) -> وقت آخر إنذار

    def add_event(self, src, ts, dst, port, replied, named=False):
        q = self.events[src]
        q.append((ts, dst, port, replied, named))
        while q and (ts - q[0][0] > WINDOW_SECONDS or len(q) > MAX_TRACKED):
            q.popleft()
        return list(q)

    def cooldown_ok(self, key, ts):
        """True = ما انذرنا على هذا خلال 10 دقايق (ونسجل إنذار هسه)."""
        last = self.alerted.get(key)
        if last is not None and abs(ts - last) < ALERT_COOLDOWN_SECONDS:
            return False
        self.alerted[key] = ts
        if len(self.alerted) > 50_000:
            for k in [k for k, t in self.alerted.items() if ts - t > ALERT_COOLDOWN_SECONDS]:
                del self.alerted[k]
        return True

    def failure(self, key, ts, replied):
        q = self.failures[key]
        if replied:
            q.clear()
            return 0
        q.append(ts)
        while q and ts - q[0] > RETRY_WINDOW_SECONDS:
            q.popleft()
        return len(q)

    def unanswered_hosts(self, src, dst, ts, replied):
        """-> (عدد العناوين اللي ما ردت خلال 24 ساعة، هل هذا العنوان انضاف هسه لأول مرة)"""
        seen = self.unanswered[src]
        added = False
        if replied:
            seen.pop(dst, None)  # السيرفر رد: موجود فعلاً، مو هدف فحص
        else:
            added = dst not in seen
            seen[dst] = ts
        if len(seen) > MAX_TRACKED or (seen and min(seen.values()) < ts - SLOW_WINDOW_SECONDS):
            for d in [d for d, t in seen.items() if t < ts - SLOW_WINDOW_SECONDS]:
                del seen[d]
            while len(seen) > MAX_TRACKED:
                del seen[min(seen, key=seen.get)]
        return len(seen), added


class RedisState:
    """نفس الحالة بـ Redis sorted sets (score = الوقت)."""

    def __init__(self, client, prefix="fog:mon"):
        self.r, self.p = client, prefix

    def add_event(self, src, ts, dst, port, replied, named=False):
        key = f"{self.p}:ev:{src}"
        member = json.dumps([ts, dst, port, bool(replied), bool(named), secrets.token_hex(3)])
        pipe = self.r.pipeline()
        pipe.zadd(key, {member: ts})
        pipe.zremrangebyscore(key, "-inf", ts - WINDOW_SECONDS)
        pipe.zremrangebyrank(key, 0, -MAX_TRACKED - 1)
        pipe.expire(key, WINDOW_SECONDS * 5)
        pipe.zrange(key, 0, -1)
        rows = [json.loads(m) for m in pipe.execute()[-1]]
        # الصيغة القديمة (قبل named) بيها 5 عناصر آخرها نص عشوائي: نعتبرها named=False
        return [(e[0], e[1], e[2], e[3], e[4] is True) for e in rows]

    def cooldown_ok(self, key, ts):
        k = f"{self.p}:cd:" + "|".join(map(str, key))
        last = self.r.get(k)
        if last is not None and abs(ts - float(last)) < ALERT_COOLDOWN_SECONDS:
            return False
        self.r.set(k, ts, ex=ALERT_COOLDOWN_SECONDS * 2)
        return True

    def failure(self, key, ts, replied):
        k = f"{self.p}:fail:" + "|".join(map(str, key))
        if replied:
            self.r.delete(k)
            return 0
        pipe = self.r.pipeline()
        pipe.zadd(k, {f"{ts}:{secrets.token_hex(3)}": ts})
        pipe.zremrangebyscore(k, "-inf", ts - RETRY_WINDOW_SECONDS)
        pipe.expire(k, RETRY_WINDOW_SECONDS * 2)
        pipe.zcard(k)
        return pipe.execute()[-1]

    def unanswered_hosts(self, src, dst, ts, replied):
        k = f"{self.p}:slow:{src}"
        pipe = self.r.pipeline()
        if replied:
            pipe.zrem(k, dst)
        else:
            pipe.zadd(k, {dst: ts})  # يرجع 1 لو العنوان جديد، 0 لو كان موجود (بس تحدث وقته)
        pipe.zremrangebyscore(k, "-inf", ts - SLOW_WINDOW_SECONDS)
        pipe.zremrangebyrank(k, 0, -MAX_TRACKED - 1)
        pipe.expire(k, SLOW_WINDOW_SECONDS * 2)
        pipe.zcard(k)
        out = pipe.execute()
        return out[-1], (not replied) and out[0] == 1


class HostMonitor:
    def __init__(self, state=None):
        self.state = state or MemoryState()

    def update(self, src, dst, port, ts, replied, named=False, known=False):
        """named = الجهاز سأل DNS عن اسم ورجع له هذا العنوان. الفاحص يمشي على عناوين بدون أسماء، فهذا مو هدف فحص.
        known = named ويا خدمة شركة معروفة (TikTok، Instagram، Apple...): التطبيقات تفتح اتصالات ويا عشرات
        سيرفراتها سوا وتعيد على اللي ما يرد، وهذا مو بوت يدوّر على سيرفر تحكم (C&C على موقع مجهول يبقى ينكشف)."""
        found = []
        attempts = self.state.failure((src, dst, port), ts, replied)
        if attempts >= RETRY_ATTEMPTS and not known:
            found.append(((src, "retry", dst, port), {"behavior": "persistent_failed_connections",
                                                       "attempts": attempts, "target": f"{dst}:{port}"}))
        q = self.state.add_event(src, ts, dst, port, replied, named)
        slow, added = 0, False
        if replied or (scan_target(dst) and not named):
            slow, added = self.state.unanswered_hosts(src, dst, ts, replied)
        probes = [e for e in q if not e[4]]  # الفحص بس على العناوين اللي ما انسأل عنها DNS
        if len(probes) >= 10:
            hosts = {e[1] for e in probes}
            no_reply = sum(not e[3] for e in probes) / len(probes)
            if len(hosts) >= FANOUT_HOSTS and no_reply >= MIN_NO_REPLY:
                found.append(((src, "hscan"), {"behavior": "horizontal_scan", "distinct_hosts": len(hosts),
                                               "no_reply": round(no_reply, 2)}))
            ports = {e[2] for e in probes if e[1] == dst}
            if len(ports) >= FANOUT_PORTS and no_reply >= MIN_NO_REPLY:
                found.append(((src, "vscan", dst), {"behavior": "vertical_scan", "distinct_ports": len(ports),
                                                    "target": dst}))
        same_dst = [e for e in q if e[1] == dst]  # الإغراق ينحسب على كل الاتصالات، حتى لموقع معروف
        if len(same_dst) >= FLOOD_CONNECTIONS:
            found.append(((src, "flood", dst), {"behavior": "flood", "connections": len(same_dst), "target": dst}))
        for key, behavior in found:
            if self.state.cooldown_ok(key, ts):
                return behavior
        # إنذار مرة وحدة كل 100 عنوان جديد ما رد (100، 200، ...)، مو على كل اتصال بعد ما يعبر الحد:
        # قبل كان الجهاز يطلع مئات الإنذارات حتى على اتصالاته الناجحة
        if added and slow >= SLOW_SCAN_HOSTS and slow % SLOW_SCAN_HOSTS == 0:
            return {"behavior": "slow_scan", "unanswered_hosts_24h": slow}
        return None


def scan_target(dst):
    """عنوان ممكن يكون هدف فحص. multicast/broadcast (mDNS، SSDP، AirPlay) و link-local ما يردون بطبيعتهم."""
    try:
        ip = ipaddress.ip_address(str(dst))
    except ValueError:
        return True  # "?" او اسم: نحسبه مثل قبل
    return not (ip.is_multicast or ip.is_link_local or ip.is_unspecified or ip.is_loopback
                or str(ip) == "255.255.255.255")


def make_monitor():
    import security
    client = security.redis_client()
    return HostMonitor(RedisState(client) if client else MemoryState())
