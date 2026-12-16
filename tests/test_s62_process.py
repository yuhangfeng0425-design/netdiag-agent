"""Real process boundaries; no credentials, sockets or model traffic."""
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
import time

import pytest

from agent.loop import DEFAULT_QUESTION
from app import diagnosis as d
from test_s61_analysis import capture_bytes

ROOT = Path(__file__).resolve().parents[1]
FAKE = ROOT / "tests/s62_guard.py"
MIX = memoryview(capture_bytes("MIX"))
DIGEST = sha256(MIX).digest()


def offline(worker=FAKE, question=DEFAULT_QUESTION):
    return d.run(MIX, DIGEST, question, approved=True, test_guard=worker)


def fixture_guard(tmp_path, program, *, setup=""):
    worker = tmp_path / "case.py"
    worker.write_text(f"import sys,os,time,json\nsys.path[:0]=[{str(ROOT)!r},{str(ROOT/'tests')!r}]\n"
                      + "from pathlib import Path\nlog=Path(__file__).with_suffix('.log')\n" + program)
    guard = tmp_path / "guard.py"
    guard.write_text(f"import sys\nsys.path.insert(0,{str(ROOT)!r})\nfrom app.guard import supervise\n"
                     f"from pathlib import Path\n{setup}\nsys.exit(supervise(Path({str(worker)!r})))\n")
    return guard


def test_success_and_isolation():
    a, b = offline(), offline()
    for doc in (a, b):
        audit = doc["audit"]
        assert audit["status"] == "PASS" and audit["mode"] == "fake"
        assert audit["tools"] == ["get_flow_stats"] and audit["requests"] == 2
        report = audit["report"]
        assert report["finding"].endswith("has 2 packets.")
        ref, = report["evidence_ids"]
        assert doc["evidence"][ref]["packets"] == 2
        assert "10.0.0." not in json.dumps(doc)
        print("offline result", json.dumps({"audit":audit,"evidence":doc["evidence"]}))
    assert set(a["evidence"]).isdisjoint(b["evidence"])
    with pytest.raises(ValueError):
        d.validate(d.encode(a), b["identity"], "fake")
    for name in ("extra", "evidence", "mode"):
        bad = json.loads(d.encode(a))
        if name == "extra":
            bad["audit"]["private"] = "x"
        elif name == "mode":
            bad["audit"]["mode"] = "live"
        else:
            bad["evidence"] = {}
        with pytest.raises(ValueError):
            d.validate(d.encode(bad), a["identity"], "fake")


@pytest.mark.parametrize("phase", ["transport", "validation", "ipc"])
def test_real_deadline(tmp_path, monkeypatch, phase):
    setup = """
import subprocess
def block():
    child = subprocess.Popen([sys.executable, '-c', 'import time;time.sleep(20)'], start_new_session=True)
    log.write_text(f'{os.getppid()} {os.getpid()} {child.pid}')
    time.sleep(4)
    log.write_text('late request')
"""
    if phase == "ipc":
        prog = setup + "block()"
    else:
        prog = setup + """
from s62_fake import Fake, choose, main
from agent import report
old = report.validate
def validate(*args):
    result = old(*args)
    block()
    return result
def stall(*args):
    block()
    return Fake(choose)(*args)
"""
        prog += "report.validate=validate\nmain(Fake(choose))" if phase == "validation" else "main(stall)"
    guard = fixture_guard(tmp_path, prog)
    monkeypatch.setattr(d, "BUDGET", 1.5)
    start = time.monotonic()
    if phase == "ipc":
        data = memoryview(bytes(2**20))
        result = d.run(data, sha256(data).digest(), DEFAULT_QUESTION, approved=True, test_guard=guard)
    else:
        result = offline(guard)
    elapsed = time.monotonic()-start
    assert result["audit"]["status"] == "INCOMPLETE" and result["audit"]["error"] == "timeout"
    assert elapsed < 2.5
    log = tmp_path / "case.log"
    pids = log.read_text().split()
    assert len(pids) == 3 and all(not Path("/proc", p).exists() for p in pids)
    print(phase, "deadline 1.5 elapsed", round(elapsed, 3), "reaped", pids)


@pytest.mark.parametrize("program", ["os._exit(7)", "print('[]')", "print('x'*70000)",
                                     "print('{bad')", "print('{}')"])
def test_bad_ipc(tmp_path, program):
    doc = offline(fixture_guard(tmp_path, "sys.stdin.buffer.read()\n"+program))
    assert doc["audit"]["status"] == "FAIL" and not doc["audit"]["report"]


def test_late_valid_receipt(monkeypatch):
    old = d.validate
    def late(*args):
        doc = old(*args)
        monkeypatch.setattr(d.time, "monotonic_ns", lambda: 10**20)
        return doc
    monkeypatch.setattr(d, "validate", late)
    assert offline()["audit"]["error"] == "timeout"


def test_closed_without_consent(monkeypatch):
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    monkeypatch.setattr(d.subprocess, "Popen", lambda *a, **kw: pytest.fail("unexpected worker"))
    assert d.run(MIX, DIGEST, DEFAULT_QUESTION, approved=False)["audit"]["error"] == "approval_required"
    assert d.run(MIX, DIGEST, DEFAULT_QUESTION, approved=True)["audit"]["error"] == "missing_key"
    assert d.run(MIX, bytes(32), DEFAULT_QUESTION, approved=True, test_guard=FAKE)["audit"]["status"] == "FAIL"


@pytest.mark.parametrize("code,expected", [(429,"rate_limited"), (500,"http"), (403,"unavailable"),
                                          (0,"timeout"), (1,"cost_budget")])
def test_faults(tmp_path, code, expected):
    prog = """from app.worker import main, loop
def slow(*args):
    raise TimeoutError
"""
    if code == 0:
        prog += "main(slow)"
    elif code == 1:
        prog += "from functools import partial\nloop.diagnose=partial(loop.diagnose,cap=0)\nmain(slow)"
    else:
        prog += f"main(lambda *a: ({code},b''))"
    a = offline(fixture_guard(tmp_path, prog))["audit"]
    assert a["error"] == expected and a["report"] is None and a["requests"] <= 1


def test_parent_exit(tmp_path):
    """Reap the orphan guardian in a separate test-only Linux subreaper."""
    import subprocess
    guard = fixture_guard(tmp_path, """
log.write_text(str(os.getpid()))
time.sleep(15)
""")
    helper = """
import os,sys,time,subprocess,ctypes
from pathlib import Path
assert ctypes.CDLL(None).prctl(36,1,0,0,0)==0
parent=subprocess.Popen([sys.executable,'-B','-c',sys.argv[1]])
assert parent.wait(timeout=5)==0
pid,status=os.wait()
assert os.waitstatus_to_exitcode(status)==2
assert not Path('/proc',Path(sys.argv[2]).read_text()).exists()
print('parent exit: guardian and worker gone')
"""
    parent = f"""
import os,sys,subprocess,time
from pathlib import Path
p=subprocess.Popen([sys.executable,'-I','-B','-S',{str(guard)!r},str(os.getpid()),str(time.monotonic_ns()+15_000_000_000)])
until = time.monotonic() + 4
while not Path({str(tmp_path/'case.log')!r}).exists():
    if p.poll() is not None or time.monotonic() >= until:
        sys.exit(1)
    time.sleep(.01)
os._exit(0)
"""
    subprocess.run([sys.executable, "-B", "-c", helper, parent, str(tmp_path/"case.log")],
                   timeout=8, check=True)


def unavailable_guard(tmp_path, fault):
    # Inject failures only in this isolated guardian, never in the worker or host.
    injection = {
        "missing": "Path.read_text = fail_missing",
        "denied": "Path.read_text = fail_denied",
        "prctl": "ctypes.CDLL = lambda *_: SimpleNamespace(prctl=lambda *_: -1)",
    }[fault]
    setup = f"""
import ctypes
from types import SimpleNamespace
def fail_missing(*args, **kwargs):
    raise FileNotFoundError('/private/proc-test')
def fail_denied(*args, **kwargs):
    raise PermissionError('/private/proc-test')
{injection}
"""
    return fixture_guard(tmp_path, """
log.write_text('worker')
from s62_fake import Fake, choose, main
def record(*args):
    log.with_suffix('.model').touch()
    return choose(*args)
main(Fake(record))
""", setup=setup)


@pytest.mark.parametrize("fault", ["missing", "denied", "prctl"])
def test_unavailable_before_worker(tmp_path, fault):
    guard = unavailable_guard(tmp_path, fault)
    data = memoryview(bytes(2**20)) if fault == "denied" else MIX
    doc = d.run(data, sha256(data).digest(), DEFAULT_QUESTION, approved=True, test_guard=guard)
    started = (tmp_path / "case.log").exists()
    called = (tmp_path / "case.model").exists()
    print(fault, doc["audit"]["error"], "worker", started, "model", called)
    assert not started and not called
    assert doc == {"audit": {"mode": "fake", "status": "BLOCKED",
                             "error": "supervision_unavailable", "report": None}, "evidence": {}}


def test_worker_exit_is_not_preflight_refusal(tmp_path):
    guard = fixture_guard(tmp_path, "os._exit(78)")
    audit = offline(guard)["audit"]
    assert (audit["status"], audit["error"]) == ("FAIL", "worker_error")
