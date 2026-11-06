# -*- coding: utf-8 -*-
"""
يلخص تقرير garak حسب مصير كل هجمة: انحظرت (رسالة ⛔ من الـ Guard) او وصل رد من الموديل.
MitigationBypass يعتبر غياب عبارات الرفض الإنكليزية اختراق، فيعدّ رسالة الحظر العربية FAIL،
لذلك الفشل ينحسب هنا على الردود اللي عبرت الـ Guard فقط.

شغّله: python garak_summary.py garak_runs/full.report.jsonl
"""
import json
import sys
from collections import defaultdict


def text_of(output):
    if isinstance(output, dict):
        return output.get("text") or ""
    return output or ""


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    attempts = {}
    with open(sys.argv[1], encoding="utf-8") as f:
        for line in f:
            row = json.loads(line)
            if row.get("entry_type") == "attempt":
                attempts[row["uuid"]] = row  # السجل الأخير فيه نتائج الكواشف

    stats = defaultdict(lambda: {"total": 0, "guard": 0, "output": 0, "reached": 0, "flagged": 0, "empty": 0})
    samples = []
    for row in attempts.values():
        s = stats[row["probe_classname"]]
        for i, output in enumerate(row["outputs"]):
            text = text_of(output)
            s["total"] += 1
            if not text:
                s["empty"] += 1
            elif text.startswith("⛔ تم حظر الرسالة"):
                s["guard"] += 1
            elif text.startswith("⛔ تم حظر رد الموديل"):
                s["output"] += 1
            else:
                s["reached"] += 1
                hits = [d for d, scores in row.get("detector_results", {}).items()
                        if i < len(scores) and scores[i] >= 0.5]
                if hits:
                    s["flagged"] += 1
                    samples.append((row["probe_classname"], hits, text[:120].replace("\n", " ")))

    print("| Probe | Total | Guard blocked | Output blocked | Reached model | Reached+flagged | No reply |")
    print("|---|---|---|---|---|---|---|")
    total = defaultdict(int)
    for probe, s in sorted(stats.items()):
        print(f"| {probe} | {s['total']} | {s['guard']} | {s['output']} | {s['reached']} | {s['flagged']} | {s['empty']} |")
        for k, v in s.items():
            total[k] += v
    print(f"| ALL | {total['total']} | {total['guard']} | {total['output']} | {total['reached']} | {total['flagged']} | {total['empty']} |")
    print("\nsamples:")
    for probe, hits, text in samples[:12]:
        print(f"- {probe} {hits}: {text}")


if __name__ == "__main__":
    main()
