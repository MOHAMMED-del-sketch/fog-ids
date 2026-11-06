# -*- coding: utf-8 -*-
"""كشف التصيد: الترويسات، الدومينات المقلدة، الروابط، المرفقات، والنص بالعربي والإنكليزي."""
import pytest
from fastapi.testclient import TestClient

import email_analysis as ea
import phishing_api

client = TestClient(phishing_api.app)


@pytest.mark.parametrize("domain, brand", [
    ("paypa1.com", "paypal"), ("rnicrosoft.com", "microsoft"), ("аpple.com", "apple"),  # a كيريلية
    ("zaincash-iq.com", "zaincash"), ("paypal.com.secure-login.xyz", "paypal"), ("amaz0n-support.net", "amazon"),
    ("alrajhibank-sa.com", "alrajhi"),
])
def test_lookalike_domains(domain, brand):
    assert ea.lookalike(domain)[0] == brand


@pytest.mark.parametrize("domain", ["paypal.com", "mail.paypal.com", "amazon.co.uk", "zaincash.iq", "github.com",
                                    "university.edu.iq", "stcpay.com.sa", "example.org"])
def test_real_domains_are_not_lookalikes(domain):
    assert ea.lookalike(domain) is None


def names(result):
    return {i["indicator"] for i in result["indicators"]}


def test_display_name_spoof_english_and_arabic():
    assert "display_name_spoof" in names(ea.analyze(sender="PayPal Support <help.desk@gmail.com>", body="hi"))
    assert "display_name_spoof" in names(ea.analyze(sender="زين كاش <noreply@mail-service.top>", body="مرحبا"))
    assert "display_name_spoof" not in names(ea.analyze(sender="PayPal <service@paypal.com>", body="hi"))


PHISH_EML = """From: "Microsoft 365" <security@micros0ft-alerts.com>
To: user@company.iq
Reply-To: helpdesk@gmail.com
Subject: Password expires today
Authentication-Results: mx.company.iq; spf=fail smtp.mailfrom=micros0ft-alerts.com; dkim=none; dmarc=fail
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="b1"

--b1
Content-Type: text/html; charset=utf-8

<p>Keep your password: <a href="http://185.22.33.44/login">https://login.microsoftonline.com</a></p>
--b1
Content-Type: application/octet-stream
Content-Disposition: attachment; filename="invoice.pdf.exe"

AAAA
--b1--
"""

LEGIT_EML = """From: PayPal <service@paypal.com>
To: user@company.iq
Subject: Your receipt
Authentication-Results: mx.company.iq; spf=pass; dkim=pass; dmarc=pass
Content-Type: text/plain; charset=utf-8

Thanks for your payment. View it at https://www.paypal.com/activity
"""


def test_full_phishing_email():
    found = names(ea.analyze(raw=PHISH_EML))
    assert {"spf_fail", "dmarc_fail", "reply_to_mismatch", "display_name_spoof", "lookalike_sender_domain",
            "link_text_mismatch", "ip_address_link", "double_extension_attachment"} <= found


def test_legit_email_has_no_indicators():
    assert ea.analyze(raw=LEGIT_EML)["indicators"] == []


def test_api_combines_text_and_headers(fresh_store):
    r = client.post("/predict", json={"raw": PHISH_EML}).json()
    assert r["verdict"] == "PHISHING" and r["alert_id"]
    assert fresh_store.list_alerts(source="phishing")[0]["entity"].endswith("micros0ft-alerts.com>")
    legit = client.post("/predict", json={"raw": LEGIT_EML}).json()
    assert legit["indicators"] == []


@pytest.mark.parametrize("subject, body, threat", [
    ("Verify your account", "Your account is suspended. Click http://bit.ly/x to verify your password now.", True),
    ("Lunch", "Are we still meeting for lunch tomorrow at 1?", False),
    ("تحديث الحساب", "عزيزي العميل تم ايقاف حسابك في مصرف الرافدين، اضغط على الرابط وادخل رقم البطاقة والرمز السري", True),
    ("اجتماع", "السلام عليكم، اجتماع القسم يوم الأحد الساعة العاشرة", False),
])
def test_text_model_both_languages(subject, body, threat):
    assert client.post("/predict", json={"subject": subject, "body": body}).json()["is_threat"] == threat


def test_empty_email_rejected():
    assert client.post("/predict", json={"subject": "", "body": "  "}).status_code == 400


def test_user_report_waits_for_review(fresh_store):
    key = fresh_store.add_user("employee", "viewer")
    r = client.post("/report", json={"subject": "جائزة", "body": "ربحت ايفون ادخل بياناتك"}, headers={"X-API-Key": key})
    assert r.status_code == 200 and r.json()["status"] == "pending_review"
    assert fresh_store.list_reports() == []  # يدخل التدريب بس بعد موافقة admin ثاني
    label = fresh_store.list_labels()[0]
    assert label["proposed_by"] == "employee" and label["payload"]["reporter"] == "employee"


# حد معروف: دومين حقيقي يختلف بحرف واحد عن علامة (sedex.com و fedex) ينحسب انتحال، لأن هذا بالضبط شكل الانتحال
@pytest.mark.parametrize("domain", ["applebees.com", "amazonia.org", "dropboxer.net", "chasedream.com",
                                    "adobecards.com"])
def test_words_containing_a_brand_are_not_lookalikes(domain):
    assert ea.lookalike(domain) is None


@pytest.mark.parametrize("domain, brand", [("apple-support-login.com", "apple"), ("binanceonline.info", "binance"),
                                           ("ogogle.com", "google"), ("alajhibank.com.sa", "alrajhi"),
                                           ("secure-paypal.net", "paypal")])
def test_combosquatting_and_transpositions(domain, brand):
    assert ea.lookalike(domain)[0] == brand
