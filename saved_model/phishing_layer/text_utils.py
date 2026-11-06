# -*- coding: utf-8 -*-
"""تنظيف النص للعربي والإنكليزي. يستخدمه التدريب والـ API، فلازم يبقى نفسه بالاثنين."""
import re

URL = re.compile(r"(?:https?://|www\.)([^\s/]+)\S*", re.IGNORECASE)
EMAIL = re.compile(r"\S+@\S+")
ARABIC_DIACRITICS = re.compile("[ً-ْـ]")  # التشكيل والتطويل
ARABIC_LETTER = re.compile("[ء-ي]")
LATIN_LETTER = re.compile("[a-zA-Z]")


def clean_text(t):
    t = str(t).lower()
    # نخلي الدومين لأن شكله (مثل paypa1-login) دليل على التصيد
    t = URL.sub(lambda m: " URL " + m.group(1).replace(".", " dot ") + " ", t)
    t = EMAIL.sub(" EMAIL ", t)
    t = ARABIC_DIACRITICS.sub("", t)
    t = re.sub("[إأآا]", "ا", t)
    t = t.replace("ى", "ي").replace("ة", "ه")
    t = re.sub(r"\d+", " 0 ", t)
    # نخلي الحروف العربية والإنكليزية فقط (الموديل القديم كان يحذف العربي كله)
    t = re.sub(r"[^a-zء-ي0\s]", " ", t)
    return re.sub(r"\s+", " ", t).strip()


def is_arabic(t):
    """النص عربي اذا حروفه العربية اكثر من الإنكليزية."""
    return len(ARABIC_LETTER.findall(str(t))) > len(LATIN_LETTER.findall(str(t)))
