"""AppTest drives real Streamlit widgets and S1/S2, without a server or model."""
from pathlib import Path
import tomllib

import pytest
from streamlit.testing.v1 import AppTest

from analyzer import ParserError
from app import analysis
from scripts.generate_pcap_fixtures import header
from test_s61_analysis import capture_bytes
from test_s52_live import publication, publish

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def ui(monkeypatch) -> AppTest:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    page = AppTest.from_file(str(ROOT / "app/main.py"), default_timeout=10).run()
    assert not page.exception
    return page


def select(ui: AppTest, data: bytes) -> None:
    ui.file_uploader[0].set_value(("same.pcap", data, "application/octet-stream")).run()
    assert not ui.exception and not ui.button[0].disabled


def run(ui: AppTest, data: bytes) -> None:
    select(ui, data)
    ui.button[0].click().run()
    assert not ui.exception


def counts(ui: AppTest) -> list:
    return [m.value for m in ui.metric]


def test_local_defaults() -> None:
    cfg = tomllib.loads((ROOT / ".streamlit/config.toml").read_text())
    s = cfg["server"]
    assert s["address"] == "127.0.0.1" and s["maxUploadSize"] == 50
    assert s["enableCORS"] and s["enableXsrfProtection"] and not s["enableStaticServing"]
    assert not cfg["browser"]["gatherUsageStats"] and cfg["client"]["showErrorDetails"] == "none"


def test_offline_and_history(ui) -> None:
    assert ui.button[0].disabled and counts(ui) == ["—"]*4
    assert [t.label for t in ui.tabs] == ["流量分析", "链路评估", "AI 诊断", "证据与报告"]
    assert any("AI 不可用" in t.value for t in ui.caption)
    assert any("现场评估不可用" in t.value for t in ui.info)
    assert any("历史摘要" in t.value for t in ui.caption)
    assert not ui.get("download_button")
    ui.radio[0].set_value("B").run()
    assert ui.dataframe[0].value.iloc[2]["超时 / 成功发送"] == "9 / 100"


def test_mix_and_reruns(ui, monkeypatch) -> None:
    calls = []
    load = analysis.load_capture

    def counted(path, *, limits):
        calls.append(path)
        return load(path, limits=limits)

    monkeypatch.setattr(analysis, "load_capture", counted)
    select(ui, capture_bytes("MIX"))
    assert not calls
    ui.button[0].click().run()
    assert counts(ui) == ["7", "3", "2", "0"]
    first, udp, _ = ui.dataframe[0].value.to_dict("records")
    assert first["报文"] == 2 and first["A → B"] == first["B → A"] == 1
    assert (udp["捕获 (B)"], udp["原始 (B)"], udp["截断"]) == (87, 89, 1)
    assert ui.dataframe[1].value.iloc[0]["均值 (ns)"] == "证据不足"
    assert any("零时间窗口" in t.value for t in ui.caption)
    ui.number_input(key="capture_packet").set_value(6).run()
    assert any("第 6 个报文 · truncated" in t.value for t in ui.caption)
    assert ui.dataframe[-1].value.iloc[0]["协议"] == "UDP"
    ui.number_input(key="capture_flow").set_value(2).run()
    ui.radio[0].set_value("C").run()
    ui.run()
    assert not ui.exception and len(calls) == 1
    ui.button[1].click().run()
    assert not ui.exception and not ui.number_input and ui.file_uploader[0].value is None
    assert counts(ui) == ["—"]*4 and "capture_batch" not in ui.session_state
    assert ui.button[0].disabled and len(calls) == 1


@pytest.mark.parametrize("case,column,expected", [
    ("RETX", "疑似重传", 1), ("ORDER", "疑似乱序", 1),
    ("REPEAT", "疑似重传", 0), ("DUPACK", "均值 (ns)", "53.00"),
])
def test_observations(ui, case, column, expected) -> None:
    run(ui, capture_bytes(case))
    assert ui.dataframe[1].value.iloc[0][column] == expected


def test_reuse_then_same_name_and_failure(ui) -> None:
    run(ui, capture_bytes("REUSE"))
    table = ui.dataframe[1].value
    assert list(table["握手"]) == ["complete", "complete"]
    assert list(table["RST 包号"]) == ["—", "10"]
    ui.number_input(key="capture_packet").set_value(10).run()
    select(ui, capture_bytes("MIX"))
    assert not ui.number_input and counts(ui) == ["—"]*4
    ui.button[0].click().run()
    assert counts(ui)[0] == "7" and ui.number_input(key="capture_packet").value == 1
    run(ui, capture_bytes("MIX")[:-1])
    assert "格式" in ui.error[0].value and counts(ui) == ["—"]*4
    assert not ui.number_input and "capture_batch" not in ui.session_state
    ui.file_uploader[0].clear().run()
    assert not ui.error and ui.button[0].disabled


def test_valid_empty(ui) -> None:
    run(ui, header())
    assert counts(ui) == ["0"]*4 and not ui.error and not ui.number_input
    assert any("合法空捕获" in t.value for t in ui.info)


def test_limits(ui, monkeypatch) -> None:
    monkeypatch.setattr(analysis, "MAX_UPLOAD", 10)
    run(ui, header())
    assert "50 MiB" in ui.error[0].value and "capture_batch" not in ui.session_state


@pytest.mark.parametrize("exc,hint", [(ParserError("timeout"), "超时"),
                                      (OSError("/private/canary"), "本地分析未完成")])
def test_reanalysis_error(ui, monkeypatch, exc, hint) -> None:
    run(ui, capture_bytes("MIX"))

    def fail(*args, **kwargs):
        raise exc

    monkeypatch.setattr(analysis, "load_capture", fail)
    ui.button[0].click().run()
    assert not ui.exception and hint in ui.error[0].value and "canary" not in ui.error[0].value
    assert counts(ui) == ["—"]*4 and not ui.number_input


def test_live_display_and_expiry(publish) -> None:
    bind, clock = publish
    live = bind(publication([["T"]*100, [10**6]*100, [10**6]*100]))
    page = AppTest.from_string("import streamlit as st\nfrom app.views import links\n"
                               "links(st.session_state.window)")
    page.session_state.window = live
    page.run()
    assert not page.exception and page.dataframe[0].value.iloc[0]["判定"] == "UNKNOWN"
    clock[0] += 300_000_000_000
    page.run()
    assert not page.exception and len(page.dataframe) == 1
    assert any("现场评估不可用" in t.value for t in page.info)


def test_exclusion_and_truncation(ui) -> None:
    run(ui, capture_bytes("GAP"))
    assert int(counts(ui)[-1]) > 0
    assert any("ipv4_fragment" in t.value for t in ui.warning)
    assert any("truncated" in t.value for t in ui.caption)
    assert any("TCP 未归属" in t.value for t in ui.caption)


def test_paging_and_isolation(ui) -> None:
    from flow_samples import many_frames
    run(ui, header(magic=0xA1B23C4D) + b"".join(many_frames(101, True)))
    assert counts(ui)[1] == "101" and len(ui.dataframe[0].value) == 100
    ui.number_input(key="capture_flows").set_value(2).run()
    assert list(ui.dataframe[0].value["流"]) == [101]
    second = AppTest.from_file(str(ROOT / "app/main.py"), default_timeout=10).run()
    assert counts(second) == ["—"]*4
    run(second, capture_bytes("MIX"))
    assert counts(second)[0] == "7"
    ui.run()
    assert counts(ui)[0] == "101" and list(ui.dataframe[0].value["流"]) == [101]


def test_missing_history_does_not_break_capture(ui, tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(analysis, "_HISTORY", tmp_path / "absent.json")
    run(ui, capture_bytes("MIX"))
    assert counts(ui) == ["7", "3", "2", "0"]
    assert any("历史摘要缺失" in t.value for t in ui.warning)
