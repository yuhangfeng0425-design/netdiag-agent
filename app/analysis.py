"""Bounded local import and display-only views over the accepted S2/S4 results."""
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryFile

from agent.live import LiveWindow
from analyzer import (AnalysisResult, ParserError, ParserLimits, SchemaError,
                      analyze_capture, load_capture)

MAX_UPLOAD = 50 * 1024 * 1024
_HISTORY = Path(__file__).resolve().parents[1] / "reports" / "S4_t07.json"
_T07_SHA = "fe49962a35bcf0bbc2a742e0bf004325787da7a68adecb6d282c8df4623bcc56"
_PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP", None: "不可识别"}


def protocol(number: int | None) -> str:
    return _PROTOCOLS.get(number, f"IP {number}")


@dataclass(frozen=True)
class Batch:
    result: AnalysisResult
    protocols: Counter[str]
    statuses: Counter[str]


def analyze(data: memoryview) -> Batch:
    if data.nbytes > MAX_UPLOAD:
        raise ParserError("upload_limit")
    # Linux TemporaryFile is anonymous or immediately unlinked. The importer
    # opens this process's regular file by descriptor, never by client name.
    with TemporaryFile(dir="/tmp") as f:
        f.write(data)
        f.flush()
        capture = load_capture(Path(f"/proc/self/fd/{f.fileno()}"), limits=ParserLimits())
    return Batch(analyze_capture(capture),
                 Counter(protocol(p.ip_proto) for p in capture.records),
                 Counter(p.parse_status for p in capture.records))


def error_message(exc: Exception) -> str:
    if isinstance(exc, SchemaError):
        return "解析输出未通过结构校验，已丢弃整批结果。"
    if isinstance(exc, ParserError):
        if exc.reason == "upload_limit":
            return "文件超过 50 MiB 上传上限。"
        if exc.reason in ("timeout", "reap_timeout"):
            return "解析或回收超时，未保留结果。"
        if exc.reason in ("format", "input_or_format"):
            return "文件损坏、为空或格式不支持。请选择经典 Ethernet PCAP，不支持 PCAPNG。"
        if exc.reason.endswith("_limit"):
            return "记录数或解析输出超过安全上限，已丢弃整批结果。"
        if exc.reason == "launch":
            return "解析器未能启动，请检查本地构建。"
        if exc.reason in ("size_mismatch", "input_changed"):
            return "文件完整性检查失败，已丢弃整批结果。"
        return "读取或解析失败，未保留结果。"
    return "本地分析未完成，请检查输入和可用资源。"


@dataclass(frozen=True)
class LinkPanel:
    rows: list[dict]
    preferred: tuple[str, ...]
    backup: tuple[str, ...]
    thresholds: tuple[float, float, float]
    points: list[dict]


def _point(link: str, state: str, p95: int | None, jitter: int | None, sent: int,
           timeouts: int, loss: int | None) -> dict:
    return dict(link=link, state=state, p95=None if p95 is None else p95/1e6,
                jitter=None if jitter is None else jitter/1e6,
                ratio=100*timeouts/sent if sent and loss is not None else None)


def _link_row(link: str, state: str, reasons: list | tuple, ranks: list | tuple,
              sent: int, errors: int, samples: int, timeouts: int,
              p95: int | None, jitter: int | None) -> dict:
    def ms(ns: int | None) -> str:
        return "—" if ns is None else f"{ns / 1_000_000:.6f}"

    return {"链路": link, "判定": state,
            "名次": next((str(i) for i, group in enumerate(ranks, 1) if link in group), "—"),
            "p95 (ms)": ms(p95), "抖动 (ms)": ms(jitter),
            "超时 / 成功发送": f"{timeouts} / {sent}" if sent else "—",
            "有效样本": samples, "发送错误": errors, "依据": " · ".join(reasons)}


def historical(stage: str) -> LinkPanel:
    """Only the fixed T07 summary. Its original source label grants no authority."""
    raw = _HISTORY.read_bytes()
    if sha256(raw).hexdigest() != _T07_SHA or stage not in ("A", "B", "C"):
        raise ValueError("archive")
    archive = json.loads(raw)
    p = archive["profile"]
    window = next(w for w in archive["windows"] if w["stage"] == stage)
    rows = [_link_row(m["link"], m["state"], m["reasons"], window["ranks"],
                      m["sent"], m["send_errors"], m["samples"], m["timeouts"],
                      m["p95_ns"], m["jitter_ns"]) for m in window["links"]]
    points = [_point(m["link"], m["state"], m["p95_ns"], m["jitter_ns"], m["sent"],
                     m["timeouts"], m["loss_millionths"]) for m in window["links"]]
    return LinkPanel(rows, tuple(window["preferred"]), tuple(window["backup"]),
                     (p["max_p95_ns"]/1e6,p["max_loss_ppm"]/10000,p["max_jitter_ns"]/1e6), points)


def current(live: LiveWindow | None) -> LinkPanel | None:
    """Trusted host input only. Never cache the rendered snapshot or accept a replay."""
    if type(live) is not LiveWindow:
        return None
    try:
        decision = live.evaluate()
        live.evidence(decision)
        rows, points = [], []
        for link in decision.links:
            m = link.metrics
            points.append(_point(link.link_id, link.state, m.p95_ns, m.jitter_ns, m.sent,
                                 m.timeouts, m.loss_millionths))
            rows.append(_link_row(link.link_id, link.state, link.reasons, decision.ranks,
                                  m.sent, m.send_errors, m.samples, m.timeouts,
                                  m.p95_ns, m.jitter_ns))
        live.check_fresh(decision)
        p = decision.profile
        return LinkPanel(rows, decision.preferred, decision.backup,
                         (p.max_p95_ns/1e6, p.max_loss_ppm/10000, p.max_jitter_ns/1e6), points)
    except (ValueError, TypeError, KeyError, AttributeError, IndexError, OSError):
        return None
