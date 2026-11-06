# -*- coding: utf-8 -*-
"""
مراقب سلوك الأجهزة: يكمل موديل الشبكة اللي يحكم على كل اتصال لوحده.

اتصال واحد بدون رد شي عادي، لكن جهاز يتصل بـ 50 عنوان مختلف بدقيقة واغلبهم ما يردون
هو فحص شبكة (scan) او بوتنت ينتشر (Mirai, Hide and Seek). هذا اللي ما يشوفه الموديل
لأنه ما يربط الاتصالات ببعض. نفس فكرة كشف الـ scan بـ Zeek.

وكمان يكشف إصرار البوت على سيرفر المهاجم (C&C): مئات محاولات الاتصال الفاشلة بنفس
العنوان والمنفذ، لأن البوت يعيد المحاولة كل ثواني لحد ما يرد السيرفر. (جربنا كشف الانتظام
"beaconing" وما كشف C&C بـ IoT-23 وزاد الإنذار الكاذب، فما اعتمدناه.)

حدود معروفة: المهاجم اللي يفحص ببطء (اقل من الحد بالدقيقة) ما ينكشف هنا، والـ C&C اللي
يرد بسرعة ويتصل قليل يحتاج قوائم عناوين خبيثة (threat intelligence).
"""
from collections import defaultdict, deque

WINDOW_SECONDS = 60
FANOUT_HOSTS = 30  # عناوين مختلفة بالدقيقة = فحص افقي (horizontal scan)
FANOUT_PORTS = 30  # منافذ مختلفة على نفس الجهاز = فحص عمودي (vertical scan)
FLOOD_CONNECTIONS = 500  # اتصالات بالدقيقة على نفس الهدف = DoS/flood
MIN_NO_REPLY = 0.7  # الفحص اغلبه ما يرد عليه
RETRY_WINDOW_SECONDS = 600
RETRY_ATTEMPTS = 20  # محاولات فاشلة بـ 10 دقايق على نفس العنوان والمنفذ


class HostMonitor:
    def __init__(self):
        self.events = defaultdict(deque)  # src -> (ts, dst, port, replied)
        self.failures = defaultdict(deque)  # (src, dst, port) -> اوقات المحاولات الفاشلة

    def _persistent_failures(self, src, dst, port, ts, replied):
        q = self.failures[(src, dst, port)]
        if replied:
            q.clear()  # السيرفر رد، فهو شغال وما في إصرار على عنوان ميت
            return None
        q.append(ts)
        while q and ts - q[0] > RETRY_WINDOW_SECONDS:
            q.popleft()
        if len(q) >= RETRY_ATTEMPTS:
            return {"behavior": "persistent_failed_connections", "attempts": len(q), "target": f"{dst}:{port}"}
        return None

    def update(self, src, dst, port, ts, replied):
        retry = self._persistent_failures(src, dst, port, ts, replied)
        if retry:
            return retry
        q = self.events[src]
        q.append((ts, dst, port, replied))
        while q and ts - q[0][0] > WINDOW_SECONDS:
            q.popleft()
        if len(q) < 10:
            return None
        hosts = {e[1] for e in q}
        no_reply = sum(not e[3] for e in q) / len(q)
        if len(hosts) >= FANOUT_HOSTS and no_reply >= MIN_NO_REPLY:
            return {"behavior": "horizontal_scan", "distinct_hosts": len(hosts), "no_reply": round(no_reply, 2)}
        same_dst = [e for e in q if e[1] == dst]
        ports = {e[2] for e in same_dst}
        if len(ports) >= FANOUT_PORTS and no_reply >= MIN_NO_REPLY:
            return {"behavior": "vertical_scan", "distinct_ports": len(ports), "target": dst}
        if len(same_dst) >= FLOOD_CONNECTIONS:
            return {"behavior": "flood", "connections": len(same_dst), "target": dst}
        return None
