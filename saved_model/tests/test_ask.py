# -*- coding: utf-8 -*-
"""السؤال الفوري باللوحة (ui/ask.js): يطلع ويا كل إنذار جديد، والمتشابه بسؤال واحد، والجواب ينحفظ على الكل."""
import inspect
import json
import os
import shutil
import subprocess

import pytest
from fastapi.testclient import TestClient

import api
import suricata_collector
from conftest import DNS_CONNECTION

NODE = shutil.which("node")
SCRIPT = os.path.join(os.path.dirname(api.__file__), "ui", "ask.js")
needs_node = pytest.mark.skipif(NODE is None, reason="node is not installed")
client = TestClient(api.app)


def run_js(body):
    code = "const {AskQueue,ASK_QUIET_MS}=require(process.argv[1]);const q=new AskQueue();" + body
    run = subprocess.run([NODE, "-e", code, SCRIPT], capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert run.returncode == 0, run.stderr
    return json.loads(run.stdout)


@needs_node
def test_similar_alerts_are_one_question_and_serious_ones_first():
    groups = run_js("""
      const sig = {signature: "ET MALWARE x"};
      const a = (id, severity, kind, detail, domain) => ({id, source: "network", entity: "10.0.0.5", severity, kind, detail, domain});
      q.add([a(1, "medium", "ddos", {dst_ip: "1.1.1.1"}), a(2, "high", "signature_match", {signature: sig}, "google.com"),
             a(3, "high", "signature_match", {signature: sig}, "github.com"), a(4, "low", "ddos", {}),
             {...a(5, "high", "flood", {}), feedback: "true_positive"}], 0);
      q.add([a(3, "high", "signature_match", {signature: sig}, "github.com")], 0);
      console.log(JSON.stringify(q.ready(0).map(g => g.ids)))""")
    assert groups == [[2, 3], [1]]


@needs_node
def test_answer_keeps_later_alerts_and_asks_again_after_quiet_time():
    r = run_js("""
      const a = (id) => ({id, source: "api", entity: "1.2.3.4", severity: "high", kind: "brute_force_auth", detail: {path: "/auth/token"}});
      q.add([a(1)], 0); const key = q.ready(0)[0].key;
      q.add([a(2)], 0); q.done(key, [1], 0);
      console.log(JSON.stringify([q.ready(1000).length, q.ready(ASK_QUIET_MS).map(g => g.ids)]))""")
    assert r == [0, [[2]]]


def test_new_alerts_are_fetched_by_id(fresh_store):
    first = fresh_store.record_alert("api", "recon_api_docs", "medium", "1.1.1.1", {})["alert_id"]
    # وقت الحدث قديم (اتصال طويل Zeek سجله لما خلص): لازم يبين جديد لأن رقمه جديد
    second = fresh_store.record_alert("network", "ddos", "high", "1.1.1.2", {}, ts=1000.0)["alert_id"]
    fresh_store.record_alert("network", "ddos", "low", "1.1.1.3", {})
    rows = client.get(f"/alerts?after_id={first}&min_severity=medium").json()
    assert [a["id"] for a in rows] == [second]


def test_batch_answer_saves_all_but_proposes_one_sample(fresh_store):
    ids = [fresh_store.record_alert("network", "ddos", "medium", "10.0.0.5", {"connection": dict(DNS_CONNECTION)})["alert_id"]
           for _ in range(4)]
    r = client.post("/alerts/feedback/batch", json={"alert_ids": ids[:3], "label": "false_positive"}).json()
    assert r["count"] == 3 and r["status"] == "pending_review"
    assert len(fresh_store.list_labels("pending")) == 1
    assert [fresh_store.get_alert(i)["feedback"] for i in ids] == ["false_positive"] * 3 + [None]


def test_batch_answer_rejects_bad_input_and_viewers(secure, fresh_store):
    viewer = {"X-API-Key": fresh_store.add_user("looker", "viewer")}
    analyst = {"X-API-Key": fresh_store.add_user("worker", "analyst")}
    url, good = "/alerts/feedback/batch", {"alert_ids": [1], "label": "true_positive"}
    assert client.post(url, json=good, headers=viewer).status_code == 403
    assert client.post(url, json=good, headers=analyst).status_code == 404
    for ids in ([], list(range(501))):
        assert client.post(url, json={**good, "alert_ids": ids}, headers=analyst).status_code == 422


def test_page_loads_ask_panel_and_suricata_is_sent_within_a_second():
    html = client.get("/soc").text
    assert html.index("/static/explain.js") < html.index("/static/ask.js") < html.index("/static/soc.js") and 'id="ask"' in html
    assert "innerHTML" not in client.get("/static/ask.js").text
    assert inspect.signature(suricata_collector.run).parameters["flush_seconds"].default <= 1.0
