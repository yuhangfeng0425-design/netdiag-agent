"""Offline T10. Check charts against original S2 / T07 data, not display text alone."""
import json
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from agent import provider
from app import analysis, assistant_view, charts, diagnosis
from flow_samples import many_frames
from scripts.generate_pcap_fixtures import header
from test_s52_live import publication, publish
from test_s61_analysis import capture_bytes
from test_s61_ui import run, select

ROOT = Path(__file__).resolve().parents[1]


def test_distributions():
    b = analysis.analyze(memoryview(capture_bytes("MIX")))
    assert [(r["protocol"],r["count"],r["label"]) for r in charts.protocols(b)] == [
        ("TCP",3,"3 · 42.9%"),("UDP",2,"2 · 28.6%"),("ICMP",2,"2 · 28.6%")]
    rows = charts.directions(b.result.flows.flows)
    assert [(r["flow"],r["direction"],r["count"]) for r in rows] == [
        ("1","A → B",1),("1","B → A",1),("2","A → B",1),("2","B → A",1),("3","A → B",1)]
    assert not charts.protocols(analysis.analyze(memoryview(header())))
    data = header(magic=0xA1B23C4D) + b"".join(many_frames(300, True))
    flows = analysis.analyze(memoryview(data)).result.flows.flows
    assert {int(p["flow"]) for p in charts.directions(flows[100:])} == set(range(101,113))


def test_history(monkeypatch):
    archive = json.loads(analysis._HISTORY.read_bytes())
    ui = AppTest.from_file(str(ROOT/"app/main.py"),default_timeout=10).run()
    for stage, w in zip("ABC", archive["windows"], strict=True):
        ui.radio[0].set_value(stage).run()
        p = analysis.historical(stage)
        assert not ui.exception and list(p.preferred) == w["preferred"] and list(p.backup) == w["backup"]
        assert ui.dataframe[0].value.to_dict("records") == p.rows
        assert p.thresholds == (100,1,20)
        assert "、".join(p.preferred) in " ".join(x.value for x in ui.markdown)
        for r, raw in zip(p.points, w["links"], strict=True):
            assert (r["link"],r["state"]) == (raw["link"],raw["state"])
            assert (r["p95"],r["ratio"],r["jitter"]) == (
                raw["p95_ns"]/1e6, 100*raw["timeouts"]/raw["sent"],raw["jitter_ns"]/1e6)
    assert analysis.historical("B").points[2]["ratio"] == 9


def test_unknown_chart(publish,monkeypatch):
    p = analysis.current(publish[0](publication([["T"]*100,[10**6]*100,[10**6]*100])))
    assert p.points[0]["state"]=="UNKNOWN" and p.points[0]["p95"] is None
    calls = []
    monkeypatch.setattr(charts, "_chart", lambda rows,layers: calls.append((rows,layers)))
    from dataclasses import replace
    ui = AppTest.from_string("import streamlit as st\nfrom app.charts import quality\nquality(st.session_state.p)")
    ui.session_state.p = replace(p,thresholds=(50,2,10))
    ui.run()
    assert not ui.exception and len(calls)==3
    for (rows,layers),expected in zip(calls,[50,2,10],strict=True):
        assert [r["link"] for r in rows] == ["L2","L3"]
        assert layers[1]["encoding"]["y"]["datum"] == expected


def test_examples_and_offline(monkeypatch):
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    assert [provider.project_question(provider.check_question(q))["intent"]
            for q in assistant_view.EXAMPLES] == ["get_flow_stats","get_flow_stats","analyze_tcp","analyze_rtt"]
    a = AppTest.from_file(str(ROOT/"app/main.py"),default_timeout=10).run()
    run(a,capture_bytes("MIX"))
    assert not a.checkbox and not a.get("download_button")
    assert any("未配置凭据" in m.value for m in a.info)


def test_authorization_and_lifecycle(monkeypatch):
    invoked = []
    actual = diagnosis.run
    def track(*args,**kw):
        assert kw["test_guard"] and kw["approved"]
        invoked.append(1)
        return actual(*args,**kw)

    monkeypatch.setattr(diagnosis, "run",track)
    a = AppTest.from_file(str(ROOT/"tests/s62_browser.py"),default_timeout=12).run()
    run(a,capture_bytes("MIX"))
    assert a.button[0].disabled and not a.checkbox[0].value
    a.checkbox[0].check().run()
    a.text_input[0].set_value("分析RTT").run()
    assert a.button[0].disabled and not a.checkbox[0].value
    a.text_input[0].set_value(assistant_view.EXAMPLES[0]).run()
    a.checkbox[0].check().run()
    first = a.button[0].key
    a.button[0].click().run()
    assert not a.exception and a.button[0].disabled and first != a.button[0].key
    doc=a.session_state.capture_output
    audit=doc["audit"]
    assert audit["mode"]=="fake" and audit["status"]=="PASS"
    assert len(a.get("download_button"))==1 and not a.checkbox[0].value
    report=audit["report"]
    assert json.loads(assistant_view.report_bytes(report))==report
    assert doc["evidence"][a.selectbox[0].value]["packets"]==2
    a.radio[0].set_value("B").run()
    a.number_input(key="capture_packet").set_value(2).run()
    a.run()
    assert a.session_state.capture_output == doc and len(invoked)==1
    a.text_input[0].set_value("分析RTT").run()
    assert "capture_output" not in a.session_state and not a.get("download_button")
    a.checkbox[0].check().run()
    a.button[0].click().run()
    assert a.session_state.capture_output["audit"]["status"]=="INCOMPLETE"
    assert not a.get("download_button")
    a.text_input[0].set_value(assistant_view.EXAMPLES[0]).run()
    a.checkbox[0].check().run()
    a.button[0].click().run()
    assert a.get("download_button")
    select(a,capture_bytes("REUSE"))
    assert "capture_output" not in a.session_state and not a.get("download_button")
    run(a,capture_bytes("MIX"))
    a.checkbox[0].check().run()
    a.button[0].click().run()
    assert a.get("download_button")
    next(x for x in a.button if x.label=="清除会话").click().run()
    assert not a.exception and not a.get("download_button") and not a.selectbox
    assert len(invoked)==4 and "capture_output" not in a.session_state


def test_unavailable_supervision_keeps_offline_analysis(tmp_path):
    from test_s62_process import unavailable_guard

    guard = unavailable_guard(tmp_path, "missing")
    page = AppTest.from_string(
        f"from pathlib import Path\nfrom app.main import render\nrender(Path({str(guard)!r}))",
        default_timeout=10,
    ).run()
    run(page, capture_bytes("MIX"))
    page.checkbox[0].check().run()
    page.button[0].click().run()
    warnings = " ".join(item.value for item in page.warning)
    assert not page.exception and "AI 不可用" in warnings and "未发起模型请求" in warnings
    assert "/private/" not in warnings and "/proc/" not in warnings
    assert not page.get("download_button") and not page.checkbox[0].value
    assert [item.value for item in page.metric[:3]] == ["7", "3", "2"]
    page.number_input(key="capture_packet").set_value(2).run()
    assert not page.exception and not (tmp_path / "case.log").exists()
