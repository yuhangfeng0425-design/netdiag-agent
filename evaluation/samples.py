"""Local S7.1 fixtures. Requires the project's tests/ helpers on the import path."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from agent import provider
from agent.session import DiagnosticSession
from analyzer import ParserLimits, analyze_capture, load_capture
from flow_samples import frame
from scripts.generate_pcap_fixtures import header
from t04_cases import CASES, OPEN, SYN

ROOT = Path(__file__).resolve().parents[1]
HISTORY = ("E06", "E07", "E08")
IDS = tuple(f"E{i:02}" for i in (*range(1, 6), 13, 14, 15, *range(9, 13)))


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def source(key: str) -> bytes:
    """Return only local source bytes. Never used as a model input."""
    if key in HISTORY:
        return (ROOT / "reports/S4_t07.json").read_bytes()
    t04 = {c.name: c.frames for c in CASES}
    frames = {
        "E01": (frame(protocol=17), frame(protocol=17, reverse=True, ts=1)),
        "E02": OPEN,
        "E03": t04["WRAP"],
        "E04": (frame(protocol=17), frame(protocol=17, sport=1001, ts=1)),
        "E05": (SYN, frame(reverse=True, flags=20, seq=0, ack=101, ts=1)),
        "E13": OPEN + (frame(reverse=True, flags=20, seq=501, ack=101, ts=2),),
        "E14": t04["RETX"],
        "E15": OPEN + (frame(sport=1001, flags=2, seq=120, ack=0),
                       frame(sport=1001, reverse=True, flags=20, seq=0, ack=121, ts=1)),
        "E09": t04["GAP"], "E10": t04["ORDER"], "E11": t04["RETX"],
        "E12": t04["DUPACK"][:3],
    }[key]
    return header(magic=0xA1B23C4D) + b"".join(frames)


def history_table(raw: bytes) -> dict:
    """Local pointers only. They are NOT session handles or input to compare_links."""
    return {f"{w['stage']}/{row['link']}":
            {k: row[k] for k in ("sent", "timeouts", "p50_ns", "p95_ns", "jitter_ns")}
            for w in json.loads(raw)["windows"] for row in w["links"]}


def normalized(raw: bytes) -> dict:
    """Fingerprint only. Never send normalized names or use them for resolution."""
    ids: dict[str, str] = {}

    def name(match: re.Match) -> str:
        alias = match[0]
        return ids.setdefault(alias, f"{match[1]}#{len(ids)+1}")

    return json.loads(re.sub(r'"(pkt|sum|flow|ip|port)_[A-Za-z0-9_-]{16}"',
                             lambda m: '"' + name(m) + '"', raw.decode("ascii")))


def prepare(key: str, path: Path) -> DiagnosticSession:
    """Derive a fresh local session, never import a session or alias table."""
    from .protocol import cases, require
    case = cases()[key]
    raw = source(key)
    require(sha(raw) == case["sha256"], "input drift")
    with path.open("xb") as stream:
        stream.write(raw)
    session = DiagnosticSession(analyze_capture(load_capture(path, limits=ParserLimits())))
    try:
        provider.check_question(case["question"], session=session)
        context = provider._Initial(session)
        require(normalized(context.content.encode()) == case["summary"], "projection drift")
        return session
    except BaseException:
        session.close()
        raise
