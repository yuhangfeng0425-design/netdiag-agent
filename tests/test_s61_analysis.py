"""R06 offline boundaries. Only synthetic captures and simulated publications."""
from dataclasses import replace
import os
import stat
import struct

import pytest

from analyzer import ParserError, ParserLimits, SchemaError
from app import analysis
from scripts.generate_pcap_fixtures import header
from t04_cases import CASES
from test_s52_live import publication, publish


def capture_bytes(name: str) -> bytes:
    case = next(c for c in CASES if c.name == name)
    return header(magic=0xA1B23C4D) + b"".join(case.frames)


def test_mix() -> None:
    batch = analysis.analyze(memoryview(capture_bytes("MIX")))
    r = batch.result
    assert batch.protocols == {"TCP": 3, "UDP": 2, "ICMP": 2}
    assert batch.statuses == {"ok": 6, "truncated": 1}
    assert (r.summary.records, len(r.flows.flows), len(r.connections.connections)) == (7, 3, 2)
    assert (r.summary.port_packets, r.summary.icmp_packets, r.summary.excluded) == (5, 2, 0)
    first, udp, third = r.flows.flows
    assert (first.total.packets, first.a_to_b.packets, first.b_to_a.packets) == (2, 1, 1)
    assert (udp.total.captured_bytes, udp.total.original_bytes) == (87, 89)
    assert third.throughput_bps is None
    assert r.index.lookup(6).parse_status == "truncated"


@pytest.mark.parametrize("data", [
    b"", b"bad file", header()[:-1], header(link=101), b"\x0a\x0d\x0d\x0a" + bytes(20),
    capture_bytes("MIX")[:-1], header(snaplen=1048577) + struct.pack("<IIII", 0, 0, 1048577, 1048577),
])
def test_invalid(data: bytes) -> None:
    with pytest.raises(ParserError) as raised:
        analysis.analyze(memoryview(data))
    assert raised.value.reason == "format"
    assert "格式" in analysis.error_message(raised.value)


@pytest.mark.parametrize("reason", ["timeout", "record_limit", "input_changed", "launch",
                                    "schema", "unhandled", "success"])
def test_private_descriptor_and_cleanup(monkeypatch, reason) -> None:
    seen = []
    load = analysis.load_capture

    def check(path, *, limits):
        seen.append(path)
        info = path.stat()
        assert info.st_nlink == 0 and stat.S_IMODE(info.st_mode) == 0o600
        assert info.st_uid == os.getuid() and limits == ParserLimits()
        if reason == "schema":
            raise SchemaError("/private/canary")
        if reason == "unhandled":
            raise OSError("/private/canary")
        if reason != "success":
            raise ParserError(reason)
        return load(path, limits=limits)

    monkeypatch.setattr(analysis, "load_capture", check)
    if reason == "success":
        assert analysis.analyze(memoryview(header())).result.summary.records == 0
    else:
        with pytest.raises((ParserError, SchemaError, OSError)) as raised:
            analysis.analyze(memoryview(header()))
        assert "canary" not in analysis.error_message(raised.value)
    assert len(seen) == 1 and not seen[0].exists()


def test_upload_limit(monkeypatch) -> None:
    assert analysis.MAX_UPLOAD == 50 * 1024**2
    called = []

    def stop(**kwargs):
        called.append(True)
        raise OSError

    monkeypatch.setattr(analysis, "TemporaryFile", stop)
    data = memoryview(bytes(analysis.MAX_UPLOAD + 1))
    with pytest.raises(ParserError, match="upload_limit"):
        analysis.analyze(data)
    assert not called
    with pytest.raises(OSError):
        analysis.analyze(data[:-1])
    assert called == [True]


def test_archive(monkeypatch, tmp_path) -> None:
    panel = analysis.historical("B")
    assert panel.preferred == ("L1",) and panel.backup == ("L2",)
    assert panel.rows[2]["判定"] == "UNQUALIFIED"
    assert panel.rows[2]["超时 / 成功发送"] == "9 / 100"
    assert analysis.current(panel) is None
    assert analysis.current({"source": "live"}) is None
    assert analysis.current(None) is None
    bad = tmp_path / "archive.json"
    bad.write_bytes(analysis._HISTORY.read_bytes() + b" ")
    monkeypatch.setattr(analysis, "_HISTORY", bad)
    with pytest.raises(ValueError):
        analysis.historical("A")


def test_freshness_and_identity(publish) -> None:
    bind, clock = publish
    live = bind(publication())
    panel = analysis.current(live)
    assert panel.preferred == ("L1",) and panel.backup == ("L2",)
    assert analysis.current(replace(live, window=replace(live.window))) is None
    assert analysis.current(replace(live, publication=replace(live.publication))) is None
    clock[0] += 300_000_000_000
    assert analysis.current(live) is None


def test_unknown_and_tied(publish) -> None:
    fast, missing = [10**6]*100, ["T"]*100
    panel = analysis.current(publish[0](publication([fast, fast, missing])))
    assert panel.preferred == ("L1", "L2") and panel.backup == ()
    last = panel.rows[2]
    assert last["判定"] == "UNKNOWN" and last["p95 (ms)"] == "—"
    assert last["名次"] == "—" and "all_timeout" in last["依据"]


def test_corrupt_live_configuration(publish) -> None:
    assert analysis.current(publish[0](publication(bad=True))) is None
