"""T06-02. Fail each shaping transition without touching the network."""
import json
from types import SimpleNamespace

import pytest

from scripts import s4_lab as lab, s4_lab_test as fixture, s4_window as matrix


@pytest.mark.parametrize("target", ["fixed", "loss", "variation"])
@pytest.mark.parametrize("failure", ["add", "unconfirmed_add", "readback", "del", "restore"])
def test_queue_failure_boundary(monkeypatch, tmp_path, target, failure):
    store, kernel = fixture.built()
    control = lab.Lifecycle(store, kernel)
    journal = tmp_path / "events"
    monkeypatch.setattr(matrix, "Path", lambda _: journal)
    module = SimpleNamespace(**vars(lab))
    module._deployment = lambda: (SimpleNamespace(name="nd4." + fixture.TAG), fixture.VERSION)
    module.secure = lambda *_: None
    active = {}
    changes = []
    faulted = False

    def fail(point, kind):
        nonlocal faulted
        if not faulted and (point, kind) == (failure, target):
            faulted = True
            raise lab.Blocked("test_" + point)

    def change(module, ep, deadline, action, kind):
        deadline.left()
        assert ep.role.value == "s"
        changes.append((action, kind))
        fail(action, kind)
        if action == "add":
            assert ep.link not in active
            active[ep.link] = kind
            fail("unconfirmed_add", kind)
        else:
            assert active.pop(ep.link) == kind

    def inspect(module, ctl, book, link, kind, deadline):
        deadline.left()
        assert active.get(link, "plain") == kind
        if changes and changes[-1] == ("add", kind):
            fail("readback", kind)
        if changes and changes[-1] == ("del", target) and kind == "plain":
            fail("restore", target)
        return ["plain", kind]

    monkeypatch.setattr(matrix, "_tc", change)
    monkeypatch.setattr(matrix, "_pair_state", inspect)
    monkeypatch.setattr(matrix, "_three", lambda *_: {})
    with pytest.raises(lab.Blocked, match="^test_" + failure + "$"):
        matrix.matrix(module, control, store.load(), lab.budget(5), 1,
                      tuple((w, ()) for w in "ABC"), ("", ""))
    events = [json.loads(line)["event"] for line in journal.read_bytes().splitlines()]
    assert faulted and "end" not in events
    # A command with ambiguous outcome or a failed deletion must never be
    # reported as clean. Undo independently confirmed siblings even on error.
    assert list(active.values()) == ([target] if failure in ("unconfirmed_add", "del") else [])
    assert changes.count(("del", target)) == int(failure not in ("add", "unconfirmed_add"))
    assert events.count("del_ok") == sum(a == "del" for a, _ in changes) - int(
        failure in ("del", "restore"))
