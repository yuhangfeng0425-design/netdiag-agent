"""Private single-use worker, called by guard.py under the same absolute deadline."""
import ctypes
import hashlib
import os
import signal
from pathlib import Path
import re
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agent import loop, provider
from agent.session import DiagnosticSession
from agent.tools import Summary
from analyzer import Coverage, Overlap, PacketRecord
from app.analysis import MAX_UPLOAD, analyze
from app.diagnosis import AUDIT, check, encode, remaining, validate


def resolve(session: DiagnosticSession, ref: str) -> dict:
    obj = session.resolve(ref, ref.partition("_")[0])
    if isinstance(obj, PacketRecord):
        return dict(source="packet", protocol=obj.ip_proto, captured_bytes=obj.captured_len,
                    original_bytes=obj.original_len)
    check(type(obj) is Summary)
    if obj.scope == "flow":
        t = obj.flow.total
        return dict(source="flow", protocol=obj.flow.key.protocol, packets=t.packets,
                    captured_bytes=t.captured_bytes, original_bytes=t.original_bytes)
    if obj.scope == "connection":
        conn, tcp = obj.source
        return dict(source="connection", packets=tcp.packet_count, handshake=conn.handshake.state.value,
                    rst=int(conn.rst_id is not None),
                    suspected_retransmission=sum(e.overlap is Overlap.RETRANSMISSION for e in tcp.events),
                    out_of_order=sum(e.kind is Coverage.FILL for e in tcp.events))
    check(obj.scope == "rtt")
    summary = obj.source[0]
    return dict(source="rtt", samples=summary.count, minimum_ns=summary.min_ns,
                maximum_ns=summary.max_ns,
                mean_fraction_ns=str(summary.mean_ns) if summary.mean_ns is not None else None)


def main(transport=None) -> None:
    # Refuse to start if the guardian died during interpreter startup.
    check(ctypes.CDLL(None).prctl(1, signal.SIGKILL, 0, 0, 0) == 0)
    check(os.getppid() == int(sys.argv[2]))
    end = int(sys.argv[1])
    mode = "fake" if transport is not None else "live"
    line = sys.stdin.buffer.readline(8193)
    check(len(line) <= 8192 and line.endswith(b"\n"))
    doc = provider.strict_json(line.decode())
    check(set(doc) == {"type", "identity", "size", "question", "mode"}
          and doc["type"] == "diagnose" and doc["mode"] == mode
          and type(doc["size"]) is int and 24 <= doc["size"] <= MAX_UPLOAD)
    identity = doc["identity"]
    check(set(identity) == {"run", "sha256"} and re.fullmatch("[a-f0-9]{32}", identity["run"]))
    data = sys.stdin.buffer.read(doc["size"] + 1)
    check(len(data) == doc["size"] and hashlib.sha256(data).hexdigest() == identity["sha256"])
    remaining(end)
    session = DiagnosticSession(analyze(memoryview(data)).result)
    del data
    try:
        remaining(end)
        audit = loop.diagnose(session, doc["question"], transport, approved=transport is None)
        remaining(end)
        check(audit["error"] != "audit_unsafe")
        public = {k: audit[k] for k in AUDIT}
        evidence = {}
        if audit["status"] == "PASS":
            for ref in audit["report"]["evidence_ids"]:
                remaining(end)
                evidence[ref] = resolve(session, ref)
        else:
            public["report"] = None
        raw = encode(dict(type="result", identity=identity, audit=public, evidence=evidence))
        validate(raw, identity, mode)
    finally:
        session.close()
    remaining(end)
    sys.stdout.buffer.write(raw)


if __name__ == "__main__":
    main()
